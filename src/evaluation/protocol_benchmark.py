"""Leakage-free E4 benchmark over labelled HTTP/CoAP/DNS lab telemetry.

All events are generated in-process. Training uses benign windows only; testing
uses later benign windows plus labelled attack windows. No MQTT row is written.
"""
from __future__ import annotations

import argparse
import json
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import numpy as np

from src.detection.fingerprint import DeviceFingerprint
from src.detection.hybrid import HybridDetector
from src.detection.protocol_features import (
    PROTOCOL_FEATURES,
    protocol_device_windows,
    protocol_frame,
)
from src.evaluation.benchmark import metrics
from src.ingest.protocols import (
    ATTACK_SCENARIOS,
    BENIGN_SCENARIOS,
    SUPPORTED_PROTOCOLS,
    generate_lab_events,
)
from src.storage.db import open_db, save_protocol_events

BASE_UTC = datetime(2026, 1, 1, tzinfo=timezone.utc)
BENIGN_WINDOWS = 12
ATTACK_WINDOWS = 8
MIN_RECALL = 0.90
MAX_FPR = 0.10


def build_lab_db(
    path: str | Path,
    *,
    benign_windows: int = BENIGN_WINDOWS,
    attack_windows: int = ATTACK_WINDOWS,
) -> Path:
    """Persist deterministic, labelled E4 events into a fresh SQLite file."""
    path = Path(path)
    # Reusing --db must not append duplicate windows with identical
    # window_start values; that would break the leakage gate on a second run.
    for suffix in ("", "-wal", "-shm"):
        sidecar = Path(f"{path}{suffix}")
        if sidecar.exists():
            sidecar.unlink()
    conn = open_db(path)
    offset = 0
    try:
        for _ in range(benign_windows * 2):
            batch = []
            for protocol in SUPPORTED_PROTOCOLS:
                batch.extend(
                    generate_lab_events(
                        BENIGN_SCENARIOS[protocol],
                        start_utc=BASE_UTC + timedelta(seconds=offset),
                    )
                )
            save_protocol_events(conn, batch)
            offset += 600
        for scenario in ATTACK_SCENARIOS:
            for _ in range(attack_windows):
                save_protocol_events(
                    conn,
                    generate_lab_events(
                        scenario,
                        start_utc=BASE_UTC + timedelta(seconds=offset),
                    ),
                )
                offset += 600
    finally:
        conn.close()
    return path


def _windows_for(conn: sqlite3.Connection, protocol: str) -> list[dict[str, Any]]:
    return protocol_device_windows(conn, protocol, window_sec=60.0, step_sec=60.0)


def evaluate_protocol(conn: sqlite3.Connection, protocol: str) -> dict[str, Any]:
    windows = _windows_for(conn, protocol)
    benign = sorted(
        (w for w in windows if w["label"] == "benign"),
        key=lambda w: str(w["window_start"]),
    )
    attacks = [w for w in windows if w["label"] == "attack"]
    if len(benign) < BENIGN_WINDOWS * 2 or not attacks:
        raise ValueError(
            f"insufficient {protocol} windows: benign={len(benign)} attack={len(attacks)}"
        )
    train = benign[:BENIGN_WINDOWS]
    test = benign[BENIGN_WINDOWS:] + attacks
    names = PROTOCOL_FEATURES[protocol]

    fingerprint = DeviceFingerprint(feature_names=names, min_windows=5).fit(train)
    detector = HybridDetector(feature_set=protocol, fingerprint=fingerprint).fit(
        protocol_frame(train, protocol)
    )
    test_frame = protocol_frame(test, protocol)
    _, fp_scores, _ = fingerprint.predict(test)
    output = detector.predict(
        test_frame, fp_scores=fp_scores, fp_limit=fingerprint.threshold_
    )

    truth = np.asarray([1 if row["label"] == "attack" else 0 for row in test], dtype=int)
    preds = output["alert"].to_numpy(dtype=int)
    result = metrics(preds, truth)
    attack_hits = output["rule_hits"].to_numpy()[truth == 1]
    result.update({
        "protocol": protocol,
        "train_windows": len(train),
        "test_windows": len(test),
        "test_benign_windows": int((truth == 0).sum()),
        "test_attack_windows": int(truth.sum()),
        "attack_rule_hit_mean": round(float(attack_hits.mean()) if len(attack_hits) else 0.0, 3),
        "fingerprint_threshold": round(float(fingerprint.threshold_), 3),
        "baseline_limit": round(float(detector.baseline.limit_), 3),
        "split_disjoint": not (
            {row["window_start"] for row in train} & {row["window_start"] for row in test}
        ),
        "train_attack_free": all(row["label"] == "benign" for row in train),
    })
    return result


def evaluate(path: str | Path | None = None) -> dict[str, Any]:
    """Build the lab DB and evaluate all three protocols independently."""
    owns_db = path is None
    db_path = Path(path) if path is not None else Path("data/lab/protocol_benchmark.db")
    if owns_db:
        db_path.parent.mkdir(parents=True, exist_ok=True)
    build_lab_db(db_path)
    conn = open_db(db_path)
    try:
        per_protocol = {
            protocol: evaluate_protocol(conn, protocol) for protocol in SUPPORTED_PROTOCOLS
        }
        labels = {
            row[0]: row[1]
            for row in conn.execute(
                "SELECT protocol, COUNT(*) FROM protocol_events WHERE label='attack' GROUP BY protocol"
            )
        }
        benign_counts = {
            row[0]: row[1]
            for row in conn.execute(
                "SELECT protocol, COUNT(*) FROM protocol_events WHERE label='benign' GROUP BY protocol"
            )
        }
        mqtt_rows = int(conn.execute("SELECT COUNT(*) FROM mqtt_events").fetchone()[0])
    finally:
        conn.close()

    gates: dict[str, bool] = {}
    for protocol, result in per_protocol.items():
        gates[f"{protocol}_recall"] = result["recall"] >= MIN_RECALL
        gates[f"{protocol}_fpr"] = result["fpr"] <= MAX_FPR
        gates[f"{protocol}_rules_active"] = result["attack_rule_hit_mean"] >= 1.0
        gates[f"{protocol}_leak_free"] = (
            result["split_disjoint"] and result["train_attack_free"]
        )
        gates[f"{protocol}_labelled"] = labels.get(protocol, 0) > 0 and benign_counts.get(protocol, 0) > 0
    gates["mqtt_events_untouched"] = mqtt_rows == 0

    return {
        "per_protocol": per_protocol,
        "attack_events": labels,
        "benign_events": benign_counts,
        "mqtt_events": mqtt_rows,
        "gates": gates,
    }


def render(result: dict[str, Any]) -> str:
    lines = [
        "# CERBERUS E4 protocol benchmark",
        "",
        "Generated from deterministic in-process HTTP/CoAP/DNS lab events.",
        "",
        "| Protocol | Recall | FPR | F1 | Rule hits (attack) | Train | Test |",
        "|---|---:|---:|---:|---:|---:|---:|",
    ]
    for protocol, row in result["per_protocol"].items():
        lines.append(
            f"| {protocol} | {row['recall']:.3f} | {row['fpr']:.3f} | {row['f1']:.3f} | "
            f"{row['attack_rule_hit_mean']:.2f} | {row['train_windows']} | {row['test_windows']} |"
        )
    lines.extend([
        "",
        f"Attack events: `{json.dumps(result['attack_events'], sort_keys=True)}`",
        f"Benign events: `{json.dumps(result['benign_events'], sort_keys=True)}`",
        f"MQTT rows written: {result['mqtt_events']}",
        "",
        "## Gates",
        "",
    ])
    for gate, ok in result["gates"].items():
        lines.append(f"- {gate}: {'PASS' if ok else 'FAIL'}")
    lines.append("")
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", default="data/lab/protocol_benchmark.db")
    parser.add_argument("--out", default="results/PROTOCOL_BENCHMARK.md")
    args = parser.parse_args()
    result = evaluate(args.db)
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(render(result), encoding="utf-8")
    for protocol, row in result["per_protocol"].items():
        print(
            f"[protocol] {protocol}: recall={row['recall']:.3f} fpr={row['fpr']:.3f} "
            f"rule_hits={row['attack_rule_hit_mean']:.2f}",
            flush=True,
        )
    failures = [gate for gate, ok in result["gates"].items() if not ok]
    print(f"[protocol] report: {out}")
    if failures:
        print(f"[protocol] FAILED gates: {', '.join(failures)}")
        return 1
    print("[protocol] all gates PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
