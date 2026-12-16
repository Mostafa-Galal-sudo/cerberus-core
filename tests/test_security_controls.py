"""E5 tests: real loopback mTLS broker, HTTP guard, modelled PSK, event pairing.

The MQTT tests need a local Mosquitto binary and OpenSSL, so they skip when the
tooling is absent. Everything else runs without a broker.
"""
from __future__ import annotations

import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from src.dashboard import create_app
from src.policy import PolicyGate
from src.security import controls as controls_module
from src.security.certs import DEFAULT_CERT_DIR
from src.security.coap_psk import derive_lab_psk, make_psk_mac, verify_psk
from src.security.controls import run_security_controls
from src.security.events import list_security_events, security_summary
from src.security.http_guard import HttpIngestGuard, SlidingWindowLimiter
from src.security.mqtt_tls import (
    MqttLabUnavailable,
    find_mosquitto,
    write_acl,
    write_broker_config,
)
from src.storage.db import open_db, protocol_counts, utc_now


def _run(tmp_path: Path, *, mqtt: bool = False) -> tuple[dict, Path]:
    db_path = tmp_path / "e5.db"
    result = run_security_controls(
        db_path, cert_dir=tmp_path / "certs", enable_mqtt=mqtt
    )
    return result, db_path


def test_http_guard_rejects_missing_and_wrong_token(tmp_path):
    result, db_path = _run(tmp_path)
    http = result["metrics"]["http"]
    assert http["statuses"]["missing_token"] == 401
    assert http["statuses"]["wrong_token"] == 401
    assert http["statuses"]["accepted"] == [202, 202, 202, 202]
    assert http["statuses"]["rate_limited"] == 429
    assert http["statuses"]["malformed_json"] == 400
    assert http["statuses"]["unknown_device"] == 403
    assert http["retry_after_present"] is True


def test_http_rejections_never_become_telemetry(tmp_path):
    result, db_path = _run(tmp_path)
    http = result["metrics"]["http"]
    assert http["protocol_http_rows"] == http["accepted"] == 4
    conn = open_db(db_path)
    try:
        scenario_rows = conn.execute(
            "SELECT COUNT(*) FROM protocol_events WHERE scenario = 'e5_http_ingest'"
        ).fetchone()[0]
    finally:
        conn.close()
    assert scenario_rows == 4


def test_every_denial_is_paired_with_a_policy_verdict(tmp_path):
    result, db_path = _run(tmp_path)
    assert result["gates"]["every_denial_has_policy_verdict"] is True
    conn = open_db(db_path)
    try:
        summary = security_summary(conn)
        assert summary["unpaired_denials"] == 0
        denied = list_security_events(conn, control="http_ingest", limit=50)
        paired = [row for row in denied if row["outcome"] in {"denied", "rate_limited", "rejected"}]
        assert paired, "expected at least one HTTP denial"
        assert all(row["policy_verdict"] in {"ALLOW", "DENY"} for row in paired)
    finally:
        conn.close()


def test_e5_never_creates_an_isolation(tmp_path):
    result, db_path = _run(tmp_path)
    assert result["metrics"]["isolations_created"] == 0
    assert result["gates"]["no_privileged_action_executed"] is True
    conn = open_db(db_path)
    try:
        assert conn.execute("SELECT COUNT(*) FROM isolations").fetchone()[0] == 0
    finally:
        conn.close()


def test_concurrent_defense_isolation_does_not_fail_the_e5_gate(tmp_path, monkeypatch):
    """A live worker may isolate while E5 runs; only unattributed rows fail the gate."""
    original_http = controls_module.run_http_guard_checks

    def with_concurrent_isolation(conn, gate, **kwargs):
        result = original_http(conn, gate, **kwargs)
        # The defense worker isolates through an incident, exactly like live mode.
        conn.execute(
            "INSERT INTO isolations "
            "(device_id, status, reason, actor, started_utc, expires_utc, incident_id) "
            "VALUES ('esp32_temp_01', 'active', 'live detection', 'defense', ?, NULL, "
            "'inc-live-test')",
            (utc_now(),),
        )
        conn.commit()
        return result

    monkeypatch.setattr(controls_module, "run_http_guard_checks", with_concurrent_isolation)
    db_path = tmp_path / "e5-concurrent.db"
    result = controls_module.run_security_controls(
        db_path, cert_dir=tmp_path / "certs", enable_mqtt=False
    )

    assert result["gates"]["no_privileged_action_executed"] is True
    assert result["metrics"]["isolations_created"] == 1
    assert result["metrics"]["unattributed_isolation_ids"] == []
    assert result["metrics"]["concurrent_isolations"][0]["device_id"] == "esp32_temp_01"


def test_coap_psk_is_modelled_and_enforced():
    psk_id = "coap-esp32_temp_01"
    message = b"GET /sensors/temp counter=7"
    mac = make_psk_mac(psk_id, message)
    keys = {psk_id: derive_lab_psk(psk_id)}

    assert verify_psk(psk_id, message, mac, keys=keys).accepted is True
    assert verify_psk(psk_id, message, mac, keys=keys).on_wire_dtls is False
    assert verify_psk(psk_id, message + b"x", mac, keys=keys).accepted is False
    assert verify_psk("unknown", message, mac, keys=keys).accepted is False
    assert verify_psk(psk_id, message, mac, keys={psk_id: b"0" * 32}).accepted is False
    replay = verify_psk(psk_id, message, mac, keys=keys, last_counter=9, counter=7)
    assert replay.accepted is False and "replay" in replay.reason


def test_coap_results_are_labelled_not_dtls(tmp_path):
    result, _ = _run(tmp_path)
    coap = result["metrics"]["coap_modelled"]
    assert coap["valid_psk_accepted"]["accepted"] is True
    assert all(row["on_wire_dtls"] is False for row in coap.values())
    assert result["gates"]["coap_labelled_modelled_not_dtls"] is True


def test_sliding_window_limiter_is_deterministic():
    limiter = SlidingWindowLimiter(max_requests=2, window_sec=10.0)
    assert limiter.check("k", now=0.0)[0] is True
    assert limiter.check("k", now=1.0)[0] is True
    allowed, retry_after = limiter.check("k", now=2.0)
    assert allowed is False and retry_after > 0
    assert limiter.check("k", now=11.0)[0] is True


def test_http_guard_hashes_the_token_for_rate_limit_keys():
    guard = HttpIngestGuard("secret-token", max_requests=1, window_sec=5.0)
    assert "secret-token" not in guard._key
    assert guard.authorise("secret-token", "esp32_temp_01").status == 202
    assert guard.authorise("secret-token", "esp32_temp_01").status == 429


def test_broker_config_and_acl_are_lab_only(tmp_path):
    from src.security.certs import LabCerts

    certs = LabCerts(
        directory=tmp_path,
        ca_crt=tmp_path / "ca.crt",
        ca_key=tmp_path / "ca.key",
        server_crt=tmp_path / "server.crt",
        server_key=tmp_path / "server.key",
    )
    acl = write_acl(tmp_path / "acl", ["esp32_temp_01", "esp32_plug_01"])
    config = write_broker_config(
        tmp_path / "broker.conf", certs=certs, acl_path=acl, port=8883
    )
    text = config.read_text(encoding="utf-8")
    assert "listener 8883 127.0.0.1" in text
    assert "1883" not in text
    assert "require_certificate true" in text
    assert "use_identity_as_username true" in text

    acl_text = acl.read_text(encoding="utf-8")
    assert "user esp32_temp_01" in acl_text
    assert "topic readwrite lab/room1/climate" in acl_text
    # Another device's publish topic must not be granted to this identity.
    assert "topic readwrite lab/room1/power" not in acl_text.split("user esp32_plug_01")[0]


def test_dashboard_reads_e5_security_events(tmp_path):
    result, db_path = _run(tmp_path)
    app = create_app(db_path=db_path)
    with TestClient(app) as client:
        api = client.get("/api/security").json()
        health = client.get("/api/health").json()
        overview = client.get("/api/overview").json()

    conn = open_db(db_path)
    try:
        summary = security_summary(conn)
    finally:
        conn.close()

    assert api["summary"]["by_control"] == summary["by_control"]
    assert len(api["events"]) == summary["total"] > 0
    assert health["security_events"] == summary["by_control"]
    assert overview["security"]["by_control"] == summary["by_control"]
    assert overview["kpis"]["total_events"] == 0


def test_benchmark_section_shape_without_mqtt(tmp_path, monkeypatch):
    """The stress-benchmark section must still gate everything it can."""
    from src.evaluation import stress_benchmark

    original = controls_module.run_security_controls

    def _no_mqtt(db_path, **kwargs):
        kwargs["enable_mqtt"] = False
        return original(db_path, **kwargs)

    monkeypatch.setattr(
        "src.security.controls.run_security_controls", _no_mqtt
    )
    section = stress_benchmark.security_section()
    assert section.get("skipped") is not True
    assert section["gates"]["dashboard_lists_security_events"] is True
    assert section["gates"]["mqtt_acl_scenarios_all_pass"] is False
    assert section["metrics"]["mqtt_scenarios"] == {}


@pytest.mark.skipif(
    not Path(DEFAULT_CERT_DIR).is_dir(), reason="lab certificates are not generated yet"
)
def test_mqtt_tls_scenarios_when_tooling_present(tmp_path):
    try:
        find_mosquitto()
    except MqttLabUnavailable:
        pytest.skip("mosquitto is not installed")
    try:
        result = run_security_controls(
            tmp_path / "e5-mqtt.db", cert_dir=tmp_path / "certs", enable_mqtt=True
        )
    except MqttLabUnavailable as exc:
        pytest.skip(f"mqtt lab unavailable: {exc}")

    mqtt = result["metrics"]["mqtt"]
    if not mqtt.get("available"):
        # Broker tooling is installed but the local listener could not be started
        # (transient port/process conflict during a full suite run). Do not claim a
        # security-control pass when the broker never ran.
        pytest.skip(f"mqtt lab unavailable: {mqtt.get('reason', 'unknown')}")
    by_name = {row["name"]: row for row in mqtt["scenarios"]}
    assert by_name["client_certificate_required"]["passed"] is True
    assert by_name["plaintext_rejected"]["passed"] is True
    assert by_name["authorized_publish_delivered"]["passed"] is True
    assert by_name["cross_device_publish_blocked"]["passed"] is True
    assert by_name["retained_poison_blocked"]["passed"] is True
    assert result["gates"]["mqtt_legacy_listener_untouched"] is True
    assert result["metrics"]["isolations_created"] == 0
