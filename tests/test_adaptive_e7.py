"""E7 tests: deterministic adaptation, PolicyGate verdicts and chain reopen."""
from __future__ import annotations

import threading
import time
from pathlib import Path

from fastapi.testclient import TestClient

from src.dashboard import create_app
from src.live.adaptive import (
    ADAPTATION_ORDER,
    adaptation_summary,
    latest_adaptation_seq,
    list_adaptations,
    next_scenario,
    record_adaptation,
)
from src.policy import PolicyGate
from src.response import IsolationRegistry
from src.storage.db import open_db


def test_rotation_is_deterministic():
    assert next_scenario("flood") == "bloat"
    assert next_scenario("bloat") == "rogue"
    assert next_scenario("rogue") == "flood"
    assert next_scenario(ADAPTATION_ORDER[0]) == ADAPTATION_ORDER[1]
    assert next_scenario("unknown") == "flood"


def _isolate(conn, gate, device_id):
    decision = gate.require(
        "defense", "isolate_device", device_id, context={"test": "e7"}
    )
    registry = IsolationRegistry(conn)
    return registry.activate(
        device_id, decision=decision, reason="test isolation", actor="defense", ttl_sec=300
    )


def test_adaptation_is_paired_with_policy_gate_verdict(tmp_path):
    conn = open_db(tmp_path / "e7.db")
    try:
        gate = PolicyGate(conn=conn)
        chain = "E7-test-chain"
        _isolate(conn, gate, "esp32_temp_01")
        row = record_adaptation(
            conn,
            gate,
            correlation_id=chain,
            injector_id="e7-inj-1",
            device_id="esp32_temp_01",
            previous_scenario="flood",
            new_scenario="bloat",
            topic="lab/room1/climate",
        )
        assert row["policy_verdict"] in {"ALLOW", "DENY"}
        assert row["outcome"] == "reopened"
        assert latest_adaptation_seq(conn, chain) == 1
        assert list_adaptations(conn, correlation_id=chain)[0]["id"] == row["id"]
        assert adaptation_summary(conn)["unpaired_decisions"] == 0
    finally:
        conn.close()


def test_adaptation_cooldown_rate_limit_is_audited(tmp_path):
    conn = open_db(tmp_path / "e7.db")
    try:
        gate = PolicyGate(conn=conn)
        _isolate(conn, gate, "esp32_temp_01")
        # attack_* allows 3 per 60s; the fourth rotation must be blocked and
        # still leave an auditable adaptation row.
        outcomes = []
        for _index in range(4):
            row = record_adaptation(
                conn,
                gate,
                correlation_id="E7-rate-chain",
                injector_id="e7-inj-1",
                device_id="esp32_temp_01",
                previous_scenario="flood",
                new_scenario="bloat",
                topic="lab/room1/climate",
            )
            outcomes.append(row["policy_verdict"])
        assert outcomes == ["ALLOW", "ALLOW", "ALLOW", "DENY"]
        denies = conn.execute(
            "SELECT COUNT(*) FROM policy_audit WHERE verdict = 'DENY'"
        ).fetchone()[0]
        assert denies >= 1
    finally:
        conn.close()


def test_dashboard_reads_adaptation_events(tmp_path):
    conn = open_db(tmp_path / "e7.db")
    try:
        gate = PolicyGate(conn=conn)
        chain = "E7-dashboard-chain"
        _isolate(conn, gate, "esp32_temp_01")
        record_adaptation(
            conn, gate, correlation_id=chain, injector_id="e7-inj-1",
            device_id="esp32_temp_01", previous_scenario="flood",
            new_scenario="bloat", topic="lab/room1/climate",
        )
        expected = adaptation_summary(conn)
    finally:
        conn.close()

    app = create_app(db_path=tmp_path / "e7.db")
    with TestClient(app) as client:
        api = client.get("/api/adaptation").json()
        scoped = client.get("/api/adaptation", params={"correlation_id": chain}).json()
        health = client.get("/api/health").json()
        overview = client.get("/api/overview").json()

    assert api["summary"]["by_scenario"] == expected["by_scenario"]
    assert len(api["events"]) == expected["total"] == 1
    assert len(scoped["events"]) == 1
    assert scoped["events"][0]["correlation_id"] == chain
    assert health["adaptation_events"] == 1
    assert overview["adaptation"]["total"] == 1


def test_stress_adaptation_section_gates_pass():
    from src.evaluation.stress_benchmark import adaptation_section

    section = adaptation_section()
    assert section.get("skipped") is not True
    assert all(section["gates"].values()), section["gates"]
    assert section["metrics"]["adaptation_seq"] >= 1
    assert section["metrics"]["incidents_after_second"] == (
        section["metrics"]["incidents_after_first"] + 1
    )


def test_injector_adaptive_keeps_chain_and_rotates(tmp_path, monkeypatch):
    from src.live import injector

    class FakeClient:
        def __init__(self, *_args, **_kwargs):
            self.published = []

        def connect(self, *_args, **_kwargs):
            return None

        def loop_start(self):
            return None

        def loop_stop(self):
            return None

        def disconnect(self):
            return None

        def publish(self, topic, payload, qos=0):
            self.published.append((topic, bytes(payload)))

            class _Info:
                def wait_for_publish(self, timeout=None):
                    return True

            return _Info()

    monkeypatch.setattr(injector.mqtt, "Client", FakeClient)
    db_path = tmp_path / "e7-injector.db"
    conn = open_db(db_path)
    try:
        _isolate(conn, PolicyGate(conn=conn), "esp32_temp_01")
    finally:
        conn.close()

    stop = threading.Event()
    timer = threading.Thread(target=lambda: (time.sleep(0.9), stop.set()), daemon=True)
    timer.start()
    injector.run_injector(
        str(db_path),
        interval=0.15,
        count=2,
        scenario="flood",
        target="esp32_temp_01",
        topic="lab/room1/climate",
        injector_id="e7-inj-test",
        run_tag="E7",
        adaptive=True,
        chain_id="E7-injector-chain",
        stop_event=stop,
    )
    timer.join(timeout=3)

    conn = open_db(db_path)
    try:
        rows = list_adaptations(conn, correlation_id="E7-injector-chain", limit=50)
        attack_contexts = [
            str(row[0] or "")
            for row in conn.execute(
                "SELECT context_json FROM policy_audit WHERE actor = 'attack'"
            )
        ]
    finally:
        conn.close()

    assert len(rows) >= 2, "expected repeated rotation while the victim is isolated"
    chronological = list(reversed(rows))
    assert [row["new_scenario"] for row in chronological[:3]] == ["bloat", "rogue", "flood"]
    assert all(row["policy_verdict"] == "ALLOW" for row in chronological[:3])
    assert attack_contexts and all("E7-injector-chain" in ctx for ctx in attack_contexts)
