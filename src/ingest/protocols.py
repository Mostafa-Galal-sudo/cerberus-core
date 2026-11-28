"""E4 lab ingestion for HTTP, CoAP and DNS.

Every event produced here is deterministic, locally generated and labelled. The
parsers normalise raw telemetry records into the shape consumed by
``src.storage.db.save_protocol_event``; they never write to ``mqtt_events``.
"""
from __future__ import annotations

import json
import math
from collections import Counter
from datetime import datetime, timedelta, timezone
from typing import Any, Callable

SUPPORTED_PROTOCOLS = ("http", "coap", "dns")

_DEVICE_TYPES = {
    "http": "climate",
    "coap": "plug",
    "dns": "motion",
}
_DEVICES = {
    "http": "esp32_temp_01",
    "coap": "esp32_plug_01",
    "dns": "esp32_motion_01",
}

# scenario -> (protocol, label, event count, step seconds)
SCENARIO_SPECS: dict[str, tuple[str, str, int, float]] = {
    "http_benign": ("http", "benign", 6, 10.0),
    "http_credential_stuffing": ("http", "attack", 18, 3.0),
    "http_request_flood": ("http", "attack", 24, 2.0),
    "coap_benign": ("coap", "benign", 6, 10.0),
    "coap_message_replay": ("coap", "attack", 18, 3.0),
    "coap_resource_enumeration": ("coap", "attack", 24, 2.0),
    "dns_benign": ("dns", "benign", 6, 10.0),
    "dns_exfiltration": ("dns", "attack", 18, 3.0),
    "dns_nxdomain_flood": ("dns", "attack", 24, 2.0),
}

ATTACK_SCENARIOS = tuple(name for name, spec in SCENARIO_SPECS.items() if spec[1] == "attack")
BENIGN_SCENARIOS = {protocol: f"{protocol}_benign" for protocol in SUPPORTED_PROTOCOLS}


def _entropy(values: list[str]) -> float:
    n = len(values)
    if n <= 1:
        return 0.0
    counts = Counter(values)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def _as_int(value: Any, default: int = 0) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _as_float(value: Any, default: float = 0.0) -> float:
    try:
        return float(value)
    except (TypeError, ValueError):
        return default


def _as_bool(value: Any) -> bool:
    if isinstance(value, str):
        return value.strip().lower() in {"1", "true", "yes", "y", "nxdomain"}
    return bool(value)


def _details(raw: dict[str, Any]) -> dict[str, Any]:
    value = raw.get("details_json") or raw.get("details")
    if isinstance(value, dict):
        return dict(value)
    if isinstance(value, str):
        try:
            parsed = json.loads(value)
            if isinstance(parsed, dict):
                return parsed
        except (TypeError, ValueError):
            pass
    return {}


def _ts(raw: dict[str, Any]) -> str:
    value = raw.get("ts_utc") or raw.get("ts") or raw.get("timestamp")
    if isinstance(value, datetime):
        return value.astimezone(timezone.utc).isoformat(timespec="milliseconds")
    return str(value or datetime.now(timezone.utc).isoformat(timespec="milliseconds"))


def build_event(
    protocol: str,
    *,
    device_id: str,
    endpoint: str,
    ts_utc: str | datetime | None = None,
    device_type: str | None = None,
    method: str | None = None,
    status: str | int | None = None,
    direction: str = "request",
    payload_size: int = 0,
    label: str = "unknown",
    scenario: str | None = None,
    correlation_id: str | None = None,
    injector_id: str | None = None,
    details: dict[str, Any] | str | None = None,
) -> dict[str, Any]:
    """Create one normalised E4 event dict ready for ``save_protocol_event``."""
    protocol = str(protocol).lower()
    if protocol not in SUPPORTED_PROTOCOLS:
        raise ValueError(f"unsupported E4 protocol: {protocol!r}")
    detail_map = _details({"details": details}) if details is not None else {}
    if isinstance(details, str):
        detail_map = _details({"details_json": details})
    return {
        "ts_utc": _ts({"ts_utc": ts_utc}),
        "protocol": protocol,
        "device_id": str(device_id),
        "device_type": str(device_type or _DEVICE_TYPES[protocol]),
        "endpoint": str(endpoint),
        "method": method,
        "status": None if status is None else str(status),
        "direction": direction,
        "payload_size": int(payload_size),
        "payload_preview": json.dumps(detail_map, sort_keys=True)[:500],
        "correlation_id": correlation_id,
        "injector_id": injector_id,
        "label": str(label),
        "scenario": scenario,
        "details_json": json.dumps(detail_map, sort_keys=True),
    }


def parse_http(raw: dict[str, Any]) -> dict[str, Any]:
    details = _details(raw)
    endpoint = str(raw.get("endpoint") or raw.get("path") or details.get("path") or "/")
    status = raw.get("status", details.get("status", 200))
    method = raw.get("method", details.get("method", "GET"))
    body_size = _as_int(raw.get("payload_size", details.get("body_size", 180)), 180)
    detail_map = {
        "status": _as_int(status, 0),
        "method": str(method).upper(),
        "path": endpoint,
        "body_size": body_size,
        "auth_failed": _as_bool(raw.get("auth_failed", details.get("auth_failed", False))),
        "uri_entropy": round(
            _entropy([endpoint]) if raw.get("derive_uri_entropy") else _as_float(
                raw.get("uri_entropy", details.get("uri_entropy", 0.7)), 0.7
            ),
            4,
        ),
    }
    return build_event(
        "http",
        device_id=str(raw.get("device_id") or _DEVICES["http"]),
        device_type=raw.get("device_type") or _DEVICE_TYPES["http"],
        endpoint=endpoint,
        ts_utc=_ts(raw),
        method=detail_map["method"],
        status=status,
        direction=raw.get("direction", "request"),
        payload_size=body_size,
        label=raw.get("label", "unknown"),
        scenario=raw.get("scenario"),
        correlation_id=raw.get("correlation_id"),
        injector_id=raw.get("injector_id"),
        details=detail_map,
    )


def parse_coap(raw: dict[str, Any]) -> dict[str, Any]:
    details = _details(raw)
    endpoint = str(raw.get("endpoint") or raw.get("uri") or details.get("uri") or "/lab/resource")
    detail_map = {
        "uri": endpoint,
        "msg_type": str(raw.get("msg_type", details.get("msg_type", "CON"))),
        "code": str(raw.get("code", details.get("code", "2.05"))),
        "message_id": _as_int(raw.get("message_id", details.get("message_id", 0)), 0),
        "token": str(raw.get("token", details.get("token", ""))),
        "options": list(raw.get("options", details.get("options", []))),
        "option_entropy": _as_float(
            raw.get("option_entropy", details.get("option_entropy", 0.4)), 0.4
        ),
        "duplicate": _as_bool(raw.get("duplicate", details.get("duplicate", False))),
    }
    return build_event(
        "coap",
        device_id=str(raw.get("device_id") or _DEVICES["coap"]),
        device_type=raw.get("device_type") or _DEVICE_TYPES["coap"],
        endpoint=endpoint,
        ts_utc=_ts(raw),
        method=detail_map["msg_type"],
        status=detail_map["code"],
        direction=raw.get("direction", "request"),
        payload_size=_as_int(raw.get("payload_size", details.get("payload_size", 96)), 96),
        label=raw.get("label", "unknown"),
        scenario=raw.get("scenario"),
        correlation_id=raw.get("correlation_id"),
        injector_id=raw.get("injector_id"),
        details=detail_map,
    )


def parse_dns(raw: dict[str, Any]) -> dict[str, Any]:
    details = _details(raw)
    qname = str(raw.get("endpoint") or raw.get("qname") or details.get("qname") or "lab.local")
    qtype = str(raw.get("qtype", details.get("qtype", "A"))).upper()
    rcode = str(raw.get("rcode", details.get("rcode", "NOERROR"))).upper()
    detail_map = {
        "qname": qname,
        "qtype": qtype,
        "rcode": rcode,
        "label_entropy": _as_float(
            raw.get("label_entropy", details.get("label_entropy", 1.1)), 1.1
        ),
        "label_count": _as_int(raw.get("label_count", details.get("label_count", len(qname.split(".")))), 1),
        "unique_domain": _as_bool(raw.get("unique_domain", details.get("unique_domain", False))),
    }
    return build_event(
        "dns",
        device_id=str(raw.get("device_id") or _DEVICES["dns"]),
        device_type=raw.get("device_type") or _DEVICE_TYPES["dns"],
        endpoint=qname,
        ts_utc=_ts(raw),
        method=qtype,
        status=rcode,
        direction=raw.get("direction", "query"),
        payload_size=_as_int(raw.get("payload_size", details.get("payload_size", 140)), 140),
        label=raw.get("label", "unknown"),
        scenario=raw.get("scenario"),
        correlation_id=raw.get("correlation_id"),
        injector_id=raw.get("injector_id"),
        details=detail_map,
    )


_PARSERS: dict[str, Callable[[dict[str, Any]], dict[str, Any]]] = {
    "http": parse_http,
    "coap": parse_coap,
    "dns": parse_dns,
}


def normalise_event(raw: dict[str, Any]) -> dict[str, Any]:
    """Normalise a raw lab record using the parser for its declared protocol."""
    protocol = str(raw.get("protocol") or "").lower()
    parser = _PARSERS.get(protocol)
    if parser is None:
        raise ValueError(f"unsupported E4 protocol: {protocol!r}")
    return parser(raw)


def _scenario_details(scenario: str, index: int) -> dict[str, Any]:
    if scenario == "http_benign":
        return {
            "path": "/api/v1/telemetry",
            "method": "GET",
            "status": 200,
            "body_size": 180 + (index % 3),
            "auth_failed": False,
            "uri_entropy": 0.7,
        }
    if scenario == "http_credential_stuffing":
        return {
            "path": "/api/v1/login",
            "method": "POST",
            "status": 401,
            "body_size": 210 + (index % 5),
            "auth_failed": True,
            "uri_entropy": 1.1,
        }
    if scenario == "http_request_flood":
        return {
            "path": f"/api/v1/telemetry?seq={index % 5}",
            "method": "POST",
            "status": 429 if index % 2 == 0 else 200,
            "body_size": 320 + (index % 7),
            "auth_failed": False,
            "uri_entropy": 2.0,
        }
    if scenario == "coap_benign":
        return {
            "uri": "/lab/room1/climate",
            "msg_type": "CON",
            "code": "2.05",
            "message_id": 1000 + index,
            "token": f"tok{index % 4}",
            "options": ["uri-path", "observe"],
            "option_entropy": 0.4,
            "duplicate": False,
        }
    if scenario == "coap_message_replay":
        return {
            "uri": "/lab/room1/power",
            "msg_type": "CON",
            "code": "4.01",
            "message_id": 4242,
            "token": "replay-token",
            "options": ["uri-path", "observe", "if-match", "accept", "uri-query"],
            "option_entropy": 2.4,
            "duplicate": True,
        }
    if scenario == "coap_resource_enumeration":
        return {
            "uri": f"/lab/.well-known/core?res={index % 12}",
            "msg_type": "NON",
            "code": "4.04",
            "message_id": 5000 + index,
            "token": f"enum{index % 3}",
            "options": ["uri-path", "uri-query", "accept", "block2"],
            "option_entropy": 2.1,
            "duplicate": False,
        }
    if scenario == "dns_benign":
        return {
            "qname": f"sensor-{index % 3}.lab.local",
            "qtype": "A",
            "rcode": "NOERROR",
            "label_entropy": 1.1,
            "label_count": 4,
            "unique_domain": False,
        }
    if scenario == "dns_exfiltration":
        chunk = f"{index * 7919 % 65536:04x}"
        return {
            "qname": f"exfil-{index:02d}-{chunk}.lab.local",
            "qtype": "TXT",
            "rcode": "NOERROR",
            "label_entropy": 4.2,
            "label_count": 5,
            "unique_domain": True,
        }
    if scenario == "dns_nxdomain_flood":
        return {
            "qname": f"missing-{index}.lab.local",
            "qtype": "A",
            "rcode": "NXDOMAIN",
            "label_entropy": 2.8,
            "label_count": 4,
            "unique_domain": True,
        }
    raise ValueError(f"unknown E4 lab scenario: {scenario!r}")


def generate_lab_events(
    scenario: str,
    *,
    count: int | None = None,
    start_utc: str | datetime | None = None,
    device_id: str | None = None,
    correlation_id: str | None = None,
    injector_id: str | None = None,
) -> list[dict[str, Any]]:
    """Generate deterministic, labelled events for one local lab scenario."""
    spec = SCENARIO_SPECS.get(scenario)
    if spec is None:
        raise ValueError(f"unknown E4 lab scenario: {scenario!r}")
    protocol, label, default_count, step_seconds = spec
    total = default_count if count is None else int(count)
    if total <= 0:
        return []
    if isinstance(start_utc, datetime):
        base = start_utc.astimezone(timezone.utc)
    elif start_utc:
        base = datetime.fromisoformat(str(start_utc).replace("Z", "+00:00"))
        if base.tzinfo is None:
            base = base.replace(tzinfo=timezone.utc)
        base = base.astimezone(timezone.utc)
    else:
        base = datetime(2026, 1, 1, tzinfo=timezone.utc)

    events: list[dict[str, Any]] = []
    for index in range(total):
        details = _scenario_details(scenario, index)
        endpoint = str(
            details.get("path") or details.get("uri") or details.get("qname") or "/"
        )
        raw = {
            "protocol": protocol,
            "ts_utc": (base + timedelta(seconds=step_seconds * index)).isoformat(
                timespec="milliseconds"
            ),
            "device_id": device_id or _DEVICES[protocol],
            "device_type": _DEVICE_TYPES[protocol],
            "endpoint": endpoint,
            "label": label,
            "scenario": scenario,
            "details": details,
            "correlation_id": (
                f"{correlation_id}-{index:04d}" if correlation_id else None
            ),
            "injector_id": injector_id,
        }
        events.append(normalise_event(raw))
    return events
