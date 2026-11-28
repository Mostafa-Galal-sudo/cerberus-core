from __future__ import annotations

import json
from pathlib import Path

from fastapi.testclient import TestClient

from src.dashboard import create_app
from src.detection.features import FEATURE_NAMES, device_windows
from src.detection.fingerprint import DeviceFingerprint
from src.detection.protocol_features import (
    PROTOCOL_FEATURES,
    protocol_device_windows,
    protocol_frame,
)
from src.detection.rules_engine import MQTT_RULES, RULE_SETS, RuleEngine
from src.evaluation.protocol_benchmark import build_lab_db, evaluate
from src.ingest import SUPPORTED_PROTOCOLS
from src.ingest.protocols import (
    generate_lab_events,
    normalise_event,
    parse_coap,
    parse_dns,
    parse_http,
)
from src.live.protocol_ingest import run_protocol_ingest
from src.storage.db import (
    open_db,
    protocol_counts,
    save_event,
    save_protocol_event,
    save_protocol_events,
)


def test_e4_parsers_normalise_each_protocol():
    http = parse_http({
        "protocol": "http", "device_id": "esp32_temp_01", "endpoint": "/api/v1/login",
        "status": "401", "method": "POST", "auth_failed": True,
        "details": {"uri_entropy": 1.2},
    })
    coap = parse_coap({
        "protocol": "coap", "endpoint": "/lab/room1/power",
        "code": "4.01", "message_id": 4242, "duplicate": True,
    })
    dns = parse_dns({
        "protocol": "dns", "qname": "exfil.lab.local",
        "qtype": "TXT", "rcode": "NOERROR", "label_entropy": 4.2,
    })
    assert http["protocol"] == "http" and json.loads(http["details_json"])["auth_failed"] is True
    assert coap["protocol"] == "coap" and json.loads(coap["details_json"])["message_id"] == 4242
    assert dns["protocol"] == "dns" and json.loads(dns["details_json"])["qtype"] == "TXT"
    assert normalise_event({"protocol": "http", "endpoint": "/"})["protocol"] == "http"


def test_generated_lab_events_are_deterministic_and_labelled():
    first = generate_lab_events("dns_exfiltration", start_utc="2026-01-01T00:00:00Z")
    second = generate_lab_events("dns_exfiltration", start_utc="2026-01-01T00:00:00Z")
    assert first == second
    assert len(first) == 18
    assert {event["label"] for event in first} == {"attack"}
    assert {event["protocol"] for event in first} == {"dns"}
    assert first[0]["correlation_id"] is None


def test_protocol_events_are_separate_from_mqtt_events(tmp_path):
    conn = open_db(tmp_path / "storage.db")
    try:
        saved = save_protocol_events(
            conn,
            generate_lab_events("http_benign", start_utc="2026-01-01T00:00:00Z"),
        )
        save_event(conn, {
            "ts_utc": "2026-01-01T00:00:00.000+00:00",
            "device_id": "esp32_temp_01",
            "device_type": "climate",
            "topic": "lab/room1/climate",
            "qos": 0,
            "payload_size": 180,
            "payload_preview": "{}",
            "direction": "publish",
        })
        assert saved == 6
        assert conn.execute("SELECT COUNT(*) FROM mqtt_events").fetchone()[0] == 1
        assert protocol_counts(conn) == {"http": 6}
        assert conn.execute("SELECT protocol FROM mqtt_events").fetchone()[0] == "mqtt"
        assert conn.execute(
            "SELECT COUNT(*) FROM protocol_events WHERE label='benign'"
        ).fetchone()[0] == 6
    finally:
        conn.close()


def test_protocol_windows_expose_protocol_specific_features(tmp_path):
    db_path = build_lab_db(tmp_path / "features.db", benign_windows=6, attack_windows=2)
    conn = open_db(db_path)
    try:
        for protocol in SUPPORTED_PROTOCOLS:
            windows = protocol_device_windows(conn, protocol)
            assert windows
            frame = protocol_frame(windows, protocol)
            assert set(PROTOCOL_FEATURES[protocol]) <= set(frame.columns)
            assert "device_id" in frame.columns
            assert all(row["protocol"] == protocol for row in windows)
    finally:
        conn.close()


def test_protocol_rules_flag_attacks_and_stay_quiet_on_benign(tmp_path):
    db_path = build_lab_db(tmp_path / "rules.db", benign_windows=6, attack_windows=2)
    conn = open_db(db_path)
    try:
        for protocol in SUPPORTED_PROTOCOLS:
            windows = protocol_device_windows(conn, protocol)
            benign = protocol_frame([w for w in windows if w["label"] == "benign"], protocol)
            attacks = protocol_frame([w for w in windows if w["label"] == "attack"], protocol)
            engine = RuleEngine(feature_set=protocol).fit(benign)
            benign_preds, _, _ = engine.predict(benign)
            attack_preds, hits, reasons = engine.predict(attacks)
            assert benign_preds.sum() == 0
            assert attack_preds.min() == 1
            assert hits.min() >= 1
            assert reasons
    finally:
        conn.close()


def test_protocol_fingerprint_accepts_its_own_feature_set(tmp_path):
    db_path = build_lab_db(tmp_path / "fingerprint.db", benign_windows=6, attack_windows=2)
    conn = open_db(db_path)
    try:
        rows = protocol_device_windows(conn, "dns")
        names = PROTOCOL_FEATURES["dns"]
        fingerprint = DeviceFingerprint(feature_names=names, min_windows=5).fit(rows)
        preds, scores, drivers = fingerprint.predict(rows)
        assert fingerprint.feature_names == names
        assert len(preds) == len(rows) == len(scores) == len(drivers)
        assert DeviceFingerprint().feature_names == FEATURE_NAMES
    finally:
        conn.close()


def test_protocol_benchmark_db_build_is_reproducible(tmp_path):
    db_path = tmp_path / "repeat.db"
    first = build_lab_db(db_path)
    conn = open_db(first)
    try:
        first_counts = protocol_counts(conn)
    finally:
        conn.close()
    second = build_lab_db(db_path)
    conn = open_db(second)
    try:
        assert protocol_counts(conn) == first_counts
        assert conn.execute("SELECT COUNT(*) FROM mqtt_events").fetchone()[0] == 0
    finally:
        conn.close()


def test_e4_benchmark_passes_recall_fpr_and_leakage_gates(tmp_path):
    result = evaluate(tmp_path / "bench.db")
    assert result["mqtt_events"] == 0
    assert all(result["gates"].values()), result["gates"]
    for protocol in SUPPORTED_PROTOCOLS:
        row = result["per_protocol"][protocol]
        assert row["recall"] >= 0.90
        assert row["fpr"] <= 0.10
        assert row["split_disjoint"] is True
        assert row["train_attack_free"] is True


def test_dashboard_protocol_endpoint_reads_the_same_db(tmp_path):
    db_path = tmp_path / "dash.db"
    conn = open_db(db_path)
    try:
        save_protocol_event(conn, generate_lab_events("coap_benign")[0])
        save_protocol_event(conn, generate_lab_events("dns_exfiltration")[0])
    finally:
        conn.close()
    app = create_app(db_path=db_path)
    with TestClient(app) as client:
        protocols = client.get("/api/protocols").json()
        health = client.get("/api/health").json()
        overview = client.get("/api/overview").json()
    assert protocols["counts"] == {"coap": 1, "dns": 1}
    assert protocols["attack_labels"] == {"dns": 1}
    assert health["protocol_events"] == protocols["counts"]
    assert health["total_events"] == 0
    assert overview["protocols"] == protocols


def test_live_protocol_ingest_opens_policy_bounded_incidents(tmp_path):
    db_path = tmp_path / "live_e4.db"
    result = run_protocol_ingest(db_path, emit=lambda _message: None)
    conn = open_db(db_path)
    try:
        refs = [row[0] for row in conn.execute("SELECT detection_ref FROM incidents")]
        denies = conn.execute(
            "SELECT COUNT(*) FROM policy_audit WHERE verdict='DENY'"
        ).fetchone()[0]
        assert result["events"] == 234
        assert result["incidents"] == 6
        assert len(refs) == 6
        assert all(ref.startswith("E4-") for ref in refs)
        assert denies == 0
        assert conn.execute("SELECT COUNT(*) FROM mqtt_events").fetchone()[0] == 0
    finally:
        conn.close()


def test_launcher_adds_e4_without_removing_defaults():
    script = (Path(__file__).resolve().parents[1] / "demo.ps1").read_text(encoding="utf-8")
    assert "[switch]$ProtocolIngest" in script
    assert "[int]$ProtocolBaselineWindows" in script
    assert "src.live.protocol_ingest" in script
    assert "/api/protocols" in script
    assert "if ($ProtocolIngest -and -not $Live)" in script
    assert "lp.run(cycles=3, interval=0.5, attack_count=20)" in script
    assert "-ProtocolIngest requires -Live" in script


def test_mqtt_detector_contract_is_unchanged(tmp_path):
    expected_features = (
        "event_count", "rate_per_sec", "payload_mean", "payload_std", "payload_max",
        "payload_min", "gap_mean", "gap_std", "gap_cv", "topic_count",
        "topic_entropy", "qos_mean", "publish_share", "size_diversity",
    )
    assert FEATURE_NAMES == expected_features
    assert tuple(RULE_SETS["mqtt"]) == tuple(MQTT_RULES)
    assert set(RULE_SETS) >= {"ciciot", "mqtt", "http", "coap", "dns"}

    conn = open_db(tmp_path / "mqtt.db")
    try:
        for i in range(6):
            save_event(conn, {
                "ts_utc": f"2026-01-01T00:00:{i * 10:02d}.000+00:00",
                "device_id": "esp32_temp_01",
                "device_type": "climate",
                "topic": "lab/room1/climate",
                "qos": 0,
                "payload_size": 180,
                "payload_preview": "{}",
                "direction": "publish",
            })
        save_protocol_event(conn, generate_lab_events("dns_exfiltration")[0])
        windows = device_windows(conn)
        assert windows and all("dns_label_entropy" not in row for row in windows)
    finally:
        conn.close()
