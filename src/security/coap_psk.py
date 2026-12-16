"""E5 CoAP PSK check - modelled, not on-wire DTLS.

Windows does not ship a verified DTLS 1.2 PSK stack in this project, so this
module evaluates the *authorisation logic* (PSK identity lookup, truncated
HMAC-SHA256 proof, replay counter) without claiming a DTLS handshake. Every
result carries ``on_wire_dtls=False`` so reports cannot mistake it for a real
cryptographic handshake.
"""
from __future__ import annotations

import hashlib
import hmac
from dataclasses import dataclass


@dataclass(frozen=True)
class ModelledPskResult:
    accepted: bool
    reason: str
    on_wire_dtls: bool = False
    psk_id: str = ""


def derive_lab_psk(psk_id: str) -> bytes:
    """Deterministic lab PSK; never a production secret."""
    return hashlib.sha256(f"cerberus-lab-psk:{psk_id}".encode("utf-8")).digest()


def make_psk_mac(psk_id: str, message: bytes, *, key: bytes | None = None) -> str:
    secret = key if key is not None else derive_lab_psk(psk_id)
    return hmac.new(secret, message, hashlib.sha256).hexdigest()[:32]


def verify_psk(
    psk_id: str,
    message: bytes,
    presented_mac: str,
    *,
    keys: dict[str, bytes] | None = None,
    last_counter: int | None = None,
    counter: int | None = None,
) -> ModelledPskResult:
    """Evaluate a modelled CoAP PSK proof. Rejects unknown id, bad MAC, replay."""
    if not psk_id:
        return ModelledPskResult(False, "missing PSK identity", psk_id=psk_id)
    if keys is not None and psk_id not in keys:
        return ModelledPskResult(False, f"unknown PSK identity {psk_id!r}", psk_id=psk_id)
    expected = make_psk_mac(psk_id, message, key=(keys or {}).get(psk_id))
    if not presented_mac or not hmac.compare_digest(str(presented_mac), expected):
        return ModelledPskResult(False, "PSK proof mismatch", psk_id=psk_id)
    if last_counter is not None and counter is not None and counter <= last_counter:
        return ModelledPskResult(False, "replayed PSK counter", psk_id=psk_id)
    return ModelledPskResult(True, "PSK proof accepted (modelled)", psk_id=psk_id)
