"""Opt-in E4 lab ingestion and detection for the live demo.

This writer is separate from the MQTT subscriber: it only writes
``protocol_events``. Detection for each protocol uses that protocol's own
feature set, rules and fingerprint. Incidents still go through PolicyGate.
"""
from __future__ import annotations

import argparse
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable

from src.detection.fingerprint import DeviceFingerprint
from src.detection.hybrid import HybridDetector
from src.detection.protocol_features import (
    PROTOCOL_FEATURES,
    protocol_device_windows,
    protocol_frame,
)
from src.incidents import IncidentStore
from src.ingest.protocols import (
    ATTACK_SCENARIOS,
    BENIGN_SCENARIOS,
    SUPPORTED_PROTOCOLS,
    generate_lab_events,
)
from src.policy import PolicyGate
from src.storage.db import open_db, save_protocol_events, utc_now

_WIN_SEC = 60.0
_STEP_SEC = 60.0


def utc_log(message: str, emit: Callable[[str], None] = print) -> None:
    emit(f"[{utc_now()}] {message}")


def _seed_events(base: datetime, benign_windows: int) -> list[dict[str, Any]]:
    batch: list[dict[str, Any]] = []
    offset = 0
    for _ in range(benign_windows):
        for protocol in SUPPORTED_PROTOCOLS:
            batch.extend(
                generate_lab_events(
                    BENIGN_SCENARIOS[protocol],
                    start_utc=base + timedelta(seconds=offset),
                )
            )
        offset += int(_STEP_SEC * 10)
    for scenario in ATTACK_SCENARIOS:
        batch.extend(
            generate_lab_events(
                scenario,
                start_utc=base + timedelta(seconds=offset),
                correlation_id=f"E4-{scenario}",
                injector_id="e4-lab",
            )
        )
        offset += int(_STEP_SEC * 10)
    return batch


def run_protocol_ingest(
    db_path: str | Path,
    *,
    benign_windows: int = 6,
    emit: Callable[[str], None] = print,
) -> dict[str, Any]:
    """Write labelled E4 events, run per-protocol detectors, open incidents."""
    if benign_windows < 5:
        raise ValueError("benign_windows must be at least 5 for a per-device fingerprint")
    utc_log("[protocol_ingest] ready", emit)
    conn = open_db(db_path)
    gate = PolicyGate(conn=conn)
    incidents = IncidentStore(conn)
    started = utc_now()
    summary: dict[str, Any] = {
        "started_utc": started,
        "events": 0,
        "incidents": 0,
        "per_protocol": {},
    }
    try:
        base = datetime.now(timezone.utc) - timedelta(seconds=benign_windows * 600 + 600)
        events = _seed_events(base, benign_windows)
        summary["events"] = save_protocol_events(conn, events)

        for protocol in SUPPORTED_PROTOCOLS:
            windows = protocol_device_windows(
                conn, protocol, window_sec=_WIN_SEC, step_sec=_STEP_SEC
            )
            benign = sorted(
                (w for w in windows if w["label"] == "benign"),
                key=lambda w: str(w["window_start"]),
            )
            attacks = [w for w in windows if w["label"] == "attack"]
            names = PROTOCOL_FEATURES[protocol]
            fingerprint = DeviceFingerprint(feature_names=names, min_windows=5).fit(benign)
            detector = HybridDetector(
                feature_set=protocol, fingerprint=fingerprint
            ).fit(protocol_frame(benign, protocol))
            _, fp_scores, _ = fingerprint.predict(attacks)
            output = detector.predict(
                protocol_frame(attacks, protocol),
                fp_scores=fp_scores,
                fp_limit=fingerprint.threshold_,
            )
            fired = 0
            for index, (row, prediction) in enumerate(zip(attacks, output.to_dict("records"))):
                if not int(prediction.get("alert", 0)):
                    continue
                scenario = str(row.get("scenario") or protocol)
                detection_ref = f"E4-{protocol}-{scenario}-{index:04d}"
                inc = incidents.create_incident(
                    device_id=str(row["device_id"]),
                    severity="medium",
                    detection_ref=detection_ref,
                    reasoning_summary=str(prediction.get("explanation") or "E4 protocol alert"),
                    decision="log_alert",
                    action="log_alert",
                    outcome="logged",
                    initial_evidence={
                        "protocol": protocol,
                        "scenario": scenario,
                        "window_start": row["window_start"],
                        "confidence": float(prediction.get("confidence", 0.0)),
                        "rule_hits": int(prediction.get("rule_hits", 0)),
                    },
                    gate=gate,
                    actor="defense",
                )
                incidents.append_event(
                    inc.id,
                    kind="detection",
                    actor="e4_detector",
                    summary=f"{protocol} {scenario} window alert",
                    details={
                        "protocol": protocol,
                        "rule_hits": int(prediction.get("rule_hits", 0)),
                        "confidence": float(prediction.get("confidence", 0.0)),
                    },
                )
                fired += 1
            summary["per_protocol"][protocol] = {
                "benign_windows": len(benign),
                "attack_windows": len(attacks),
                "alerts": fired,
            }
            summary["incidents"] += fired
        utc_log(
            "[protocol_ingest] complete "
            f"events={summary['events']} incidents={summary['incidents']} "
            f"protocols={','.join(summary['per_protocol'])}",
            emit,
        )
        return summary
    finally:
        conn.close()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", required=True)
    parser.add_argument("--benign-windows", type=int, default=6)
    args = parser.parse_args()
    result = run_protocol_ingest(args.db, benign_windows=args.benign_windows)
    return 0 if result["incidents"] > 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
