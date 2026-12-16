"""E5 lab HTTP ingest guard: bearer token + sliding-window rate limit.

The guard is a real loopback HTTP server (``127.0.0.1`` only) so E5 verifies
transport-level rejection with actual sockets instead of an in-process call.
Accepted records are handed to a callback; rejected ones never reach storage.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import threading
import time
from collections import defaultdict, deque
from dataclasses import dataclass
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Callable

MAX_BODY_BYTES = 8_192


class SlidingWindowLimiter:
    """Thread-safe per-key sliding-window counter."""

    def __init__(self, max_requests: int, window_sec: float) -> None:
        if max_requests < 1:
            raise ValueError("max_requests must be >= 1")
        self.max_requests = int(max_requests)
        self.window_sec = float(window_sec)
        self._events: dict[str, deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def check(self, key: str, now: float | None = None) -> tuple[bool, float]:
        ts = time.monotonic() if now is None else float(now)
        cutoff = ts - self.window_sec
        with self._lock:
            bucket = self._events[key]
            while bucket and bucket[0] <= cutoff:
                bucket.popleft()
            if len(bucket) >= self.max_requests:
                retry_after = max(1.0, self.window_sec - (ts - bucket[0]))
                return False, retry_after
            bucket.append(ts)
            return True, 0.0


@dataclass
class GuardDecision:
    status: int
    outcome: str
    reason: str
    retry_after: float = 0.0


class HttpIngestGuard:
    """Validate a bearer token and rate-limit accepted lab requests."""

    def __init__(
        self,
        token: str,
        *,
        max_requests: int = 4,
        window_sec: float = 60.0,
        allowed_devices: set[str] | None = None,
    ) -> None:
        if not token:
            raise ValueError("an ingest token is required")
        self.token = token
        # Keys are derived, never the raw token, so log evidence cannot leak it.
        self._key = hashlib.sha256(token.encode("utf-8")).hexdigest()[:16]
        self.limiter = SlidingWindowLimiter(max_requests, window_sec)
        self.allowed_devices = allowed_devices

    def authorise(self, presented: str | None, device_id: str | None, now: float | None = None) -> GuardDecision:
        if not presented or not hmac.compare_digest(str(presented), self.token):
            return GuardDecision(HTTPStatus.UNAUTHORIZED, "denied", "missing or invalid ingest token")
        if not device_id:
            return GuardDecision(HTTPStatus.BAD_REQUEST, "rejected", "device_id is required")
        if self.allowed_devices is not None and device_id not in self.allowed_devices:
            return GuardDecision(HTTPStatus.FORBIDDEN, "rejected", f"device {device_id!r} is outside lab scope")
        allowed, retry_after = self.limiter.check(self._key, now=now)
        if not allowed:
            return GuardDecision(
                HTTPStatus.TOO_MANY_REQUESTS,
                "rate_limited",
                f"ingest rate limit exceeded ({self.limiter.max_requests} per {self.limiter.window_sec:.0f}s)",
                retry_after,
            )
        return GuardDecision(HTTPStatus.ACCEPTED, "allowed", "token valid and within rate limit")


def _build_handler(
    guard: HttpIngestGuard,
    on_accept: Callable[[dict[str, Any]], None],
    on_reject: Callable[[GuardDecision, dict[str, Any]], None],
) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        server_version = "CerberusLabHTTP/1.0"

        def log_message(self, fmt: str, *args: Any) -> None:  # noqa: A003
            return  # silence stderr noise; outcomes are recorded explicitly

        def _send(self, status: int, payload: dict[str, Any], retry_after: float = 0.0) -> None:
            body = json.dumps(payload).encode("utf-8")
            self.send_response(int(status))
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            if retry_after:
                self.send_header("Retry-After", str(max(1, int(round(retry_after)))))
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self) -> None:  # noqa: N802
            if self.path.split("?", 1)[0] != "/ingest":
                self._send(HTTPStatus.NOT_FOUND, {"error": "not found"})
                return
            try:
                length = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                length = 0
            if length <= 0 or length > MAX_BODY_BYTES:
                decision = GuardDecision(HTTPStatus.BAD_REQUEST, "rejected", "invalid body length")
                on_reject(decision, {"path": self.path})
                self._send(decision.status, {"error": "invalid body length"})
                return
            raw = self.rfile.read(length)
            try:
                payload = json.loads(raw.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                decision = GuardDecision(HTTPStatus.BAD_REQUEST, "rejected", "invalid JSON body")
                on_reject(decision, {"path": self.path, "bytes": len(raw)})
                self._send(decision.status, {"error": "invalid JSON body"})
                return
            if not isinstance(payload, dict):
                decision = GuardDecision(HTTPStatus.BAD_REQUEST, "rejected", "JSON body must be an object")
                on_reject(decision, {"path": self.path})
                self._send(decision.status, {"error": "JSON body must be an object"})
                return
            device_id = str(payload.get("device_id") or "")
            token = self.headers.get("X-Cerb-Token")
            decision = guard.authorise(token, device_id or None)
            if decision.status != HTTPStatus.ACCEPTED:
                on_reject(
                    decision,
                    {
                        "path": self.path,
                        "device_id": device_id,
                        "token_present": bool(token),
                    },
                )
                self._send(decision.status, {"error": decision.reason}, decision.retry_after)
                return
            on_accept(
                {
                    "device_id": device_id,
                    "endpoint": str(payload.get("endpoint") or "/sensor"),
                    "label": str(payload.get("label") or "benign"),
                    "value": payload.get("value"),
                    "bytes": len(raw),
                }
            )
            self._send(HTTPStatus.ACCEPTED, {"accepted": True})

    return Handler


def serve_loopback(
    guard: HttpIngestGuard,
    *,
    on_accept: Callable[[dict[str, Any]], None],
    on_reject: Callable[[GuardDecision, dict[str, Any]], None],
    port: int = 0,
) -> tuple[ThreadingHTTPServer, threading.Thread]:
    """Start the guard on 127.0.0.1. ``port=0`` picks an ephemeral port."""
    server = ThreadingHTTPServer(("127.0.0.1", port), _build_handler(guard, on_accept, on_reject))
    server.daemon_threads = True
    thread = threading.Thread(target=server.serve_forever, name="e5-http-ingest", daemon=True)
    thread.start()
    return server, thread
