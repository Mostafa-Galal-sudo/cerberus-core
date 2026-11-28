"""E4 per-protocol window features.

These features intentionally reuse the MQTT window builder's shape but never
read ``mqtt_events``. Each protocol has its own rule and fingerprint feature
set, so E4 cannot shift any existing MQTT threshold.
"""
from __future__ import annotations

import json
import sqlite3
from collections import defaultdict
from datetime import datetime, timezone
from statistics import mean, pstdev

from src.detection.features import _entropy, _intervals
from src.ingest.protocols import SUPPORTED_PROTOCOLS

SHARED_FEATURES = (
    "event_count",
    "rate_per_sec",
    "payload_mean",
    "payload_std",
    "payload_max",
    "gap_mean",
    "gap_std",
    "gap_cv",
    "endpoint_count",
    "endpoint_entropy",
    "size_diversity",
)

HTTP_FEATURES = SHARED_FEATURES + (
    "http_error_share",
    "http_auth_fail_share",
    "http_uri_entropy",
    "http_body_max",
)
COAP_FEATURES = SHARED_FEATURES + (
    "coap_nack_share",
    "coap_duplicate_share",
    "coap_option_entropy",
    "coap_udp_rate",
)
DNS_FEATURES = SHARED_FEATURES + (
    "dns_label_entropy",
    "dns_txt_share",
    "dns_nxdomain_share",
    "dns_unique_domain_churn",
)

PROTOCOL_FEATURES: dict[str, tuple[str, ...]] = {
    "http": HTTP_FEATURES,
    "coap": COAP_FEATURES,
    "dns": DNS_FEATURES,
}


def _detail(row: dict[str, object]) -> dict[str, object]:
    raw = row.get("details_json")
    if isinstance(raw, dict):
        return dict(raw)
    try:
        parsed = json.loads(str(raw or "{}"))
        return parsed if isinstance(parsed, dict) else {}
    except (TypeError, ValueError):
        return {}


def _status_code(value: object) -> int:
    text = str(value or "")
    head = text.split(".", 1)[0]
    try:
        return int(head)
    except ValueError:
        return 0


def protocol_feature_row(
    device_id: str,
    window_start: str,
    window: list[tuple[float, dict[str, object]]],
    window_sec: float,
    protocol: str,
) -> dict[str, object]:
    """Build one labelled or unlabelled feature row from a protocol window."""
    protocol = str(protocol).lower()
    if protocol not in PROTOCOL_FEATURES:
        raise ValueError(f"unsupported E4 protocol: {protocol!r}")
    times = [t for t, _ in window]
    items = [item for _, item in window]
    gaps = _intervals(times)
    sizes = [int(item.get("payload_size", 0)) for item in items]
    endpoints = [str(item.get("endpoint", "")) for item in items]
    details = [_detail(item) for item in items]
    labels = {str(item.get("label", "unknown")) for item in items}
    scenarios = {str(item.get("scenario") or "") for item in items if item.get("scenario")}

    gap_mean = mean(gaps) if gaps else 0.0
    gap_std = pstdev(gaps) if len(gaps) > 1 else 0.0
    row: dict[str, object] = {
        "protocol": protocol,
        "device_id": device_id,
        "window_start": window_start,
        "event_count": len(items),
        "rate_per_sec": len(items) / window_sec,
        "payload_mean": mean(sizes) if sizes else 0.0,
        "payload_std": pstdev(sizes) if len(sizes) > 1 else 0.0,
        "payload_max": max(sizes) if sizes else 0,
        "gap_mean": gap_mean,
        "gap_std": gap_std,
        "gap_cv": (gap_std / gap_mean) if gap_mean else 0.0,
        "endpoint_count": len(set(endpoints)),
        "endpoint_entropy": _entropy(endpoints),
        "size_diversity": len(set(sizes)) / len(items) if items else 0.0,
        "label": labels.pop() if len(labels) == 1 else "mixed",
        "scenario": scenarios.pop() if len(scenarios) == 1 else "mixed",
    }

    if protocol == "http":
        codes = [_status_code(d.get("status")) for d in details]
        uri_entropies = [float(d.get("uri_entropy", 0.0)) for d in details]
        row.update({
            "http_error_share": sum(1 for code in codes if code >= 400) / len(items),
            "http_auth_fail_share": sum(
                1 for d in details if str(d.get("auth_failed", "")).lower() in {"1", "true", "yes"}
            ) / len(items),
            "http_uri_entropy": max(uri_entropies) if uri_entropies else 0.0,
            "http_body_max": max(sizes) if sizes else 0,
        })
    elif protocol == "coap":
        codes = [str(d.get("code", "")) for d in details]
        message_ids = [str(d.get("message_id", "")) for d in details]
        repeated_ids = len(message_ids) - len(set(message_ids))
        flagged = sum(
            1 for d in details if str(d.get("duplicate", "")).lower() in {"1", "true", "yes"}
        )
        row.update({
            "coap_nack_share": sum(1 for code in codes if code[:1] in {"4", "5"}) / len(items),
            "coap_duplicate_share": (flagged + repeated_ids) / len(items),
            "coap_option_entropy": max(
                (float(d.get("option_entropy", 0.0)) for d in details), default=0.0
            ),
            "coap_udp_rate": len(items) / window_sec,
        })
    elif protocol == "dns":
        qtypes = [str(d.get("qtype", "")).upper() for d in details]
        rcodes = [str(d.get("rcode", "")).upper() for d in details]
        row.update({
            "dns_label_entropy": max(
                (float(d.get("label_entropy", 0.0)) for d in details), default=0.0
            ),
            "dns_txt_share": sum(1 for qtype in qtypes if qtype == "TXT") / len(items),
            "dns_nxdomain_share": sum(1 for rcode in rcodes if rcode == "NXDOMAIN") / len(items),
            "dns_unique_domain_churn": len(set(endpoints)) / len(items),
        })
    return row


def protocol_device_windows(
    conn: sqlite3.Connection,
    protocol: str,
    *,
    window_sec: float = 60.0,
    step_sec: float = 60.0,
    min_events: int = 2,
) -> list[dict[str, object]]:
    """Build non-overlapping E4 windows from ``protocol_events`` only."""
    protocol = str(protocol).lower()
    if protocol not in SUPPORTED_PROTOCOLS:
        raise ValueError(f"unsupported E4 protocol: {protocol!r}")
    rows = conn.execute(
        "SELECT ts_utc, protocol, device_id, details_json, endpoint, method, status, "
        "direction, payload_size, label, scenario, correlation_id, injector_id "
        "FROM protocol_events WHERE protocol = ? ORDER BY device_id, ts_utc, id",
        (protocol,),
    ).fetchall()
    by_device: dict[str, list[tuple[float, dict[str, object]]]] = defaultdict(list)
    for row in rows:
        item = dict(row)
        by_device[str(item["device_id"])].append(
            (datetime.fromisoformat(str(item["ts_utc"]).replace("Z", "+00:00")).timestamp(), item)
        )

    result: list[dict[str, object]] = []
    for device_id, events in by_device.items():
        times = [t for t, _ in events]
        start = times[0]
        end = times[-1]
        def append_window(t0: float, span: float) -> None:
            window = [(t, item) for t, item in events if t0 <= t < t0 + span]
            if len(window) >= min_events:
                result.append(
                    protocol_feature_row(
                        device_id,
                        datetime.fromtimestamp(t0, tz=timezone.utc).isoformat(
                            timespec="milliseconds"
                        ),
                        window,
                        span,
                        protocol,
                    )
                )

        while start + window_sec <= end + 1e-9:
            append_window(start, window_sec)
            start += step_sec
        if start < end:
            # A final scenario block can be shorter than one full window; it is
            # still a real window and must not be silently dropped.
            append_window(start, max(end - start, 1e-6))
    return result


def protocol_frame(rows: list[dict[str, object]], protocol: str):
    """Return a DataFrame with only the declared protocol's numeric features."""
    import pandas as pd

    names = PROTOCOL_FEATURES[protocol]
    frame = pd.DataFrame(
        [{name: row.get(name, 0.0) for name in names} for row in rows]
    )
    frame["device_id"] = [str(row.get("device_id", "")) for row in rows]
    frame["window_start"] = [str(row.get("window_start", "")) for row in rows]
    return frame
