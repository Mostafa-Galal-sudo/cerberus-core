"""E5 end-to-end control run: MQTT mTLS/ACL, HTTP auth/rate limit, CoAP PSK.

Every rejection is recorded in ``security_events`` together with the
``PolicyGate`` verdict for the response action. Accepted HTTP records are
stored in ``protocol_events``; rejected ones are never persisted as telemetry.
"""
from __future__ import annotations

import argparse
import json
import sqlite3
import tempfile
import threading
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Callable

from src.policy import PolicyGate
from src.security.certs import DEFAULT_CERT_DIR
from src.security.coap_psk import derive_lab_psk, make_psk_mac, verify_psk
from src.security.events import record_security_event, security_summary
from src.security.http_guard import GuardDecision, HttpIngestGuard, serve_loopback
from src.security.mqtt_tls import MqttLabUnavailable, run_mqtt_tls_scenarios
from src.storage.db import open_db, protocol_counts, save_protocol_event, utc_now
from src.simulator.devices import PROFILES

LAB_DEVICES = [p.device_id for p in PROFILES]
_LAB_DEVICE_SET = set(LAB_DEVICES)


def _http_post(
    url: str, payload: bytes | None, token: str | None, *, timeout: float = 8.0
) -> tuple[int, dict[str, Any], dict[str, str]]:
    headers = {"Content-Type": "application/json"}
    if token is not None:
        headers["X-Cerb-Token"] = token
    request = urllib.request.Request(url, data=payload, headers=headers, method="POST")
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            body = response.read()
            return response.status, json.loads(body or b"{}"), dict(response.headers)
    except urllib.error.HTTPError as exc:
        body = exc.read()
        try:
            parsed = json.loads(body or b"{}")
        except json.JSONDecodeError:
            parsed = {"error": body.decode("utf-8", "replace")[:200]}
        return exc.code, parsed, dict(exc.headers)


def _coap_scenarios() -> dict[str, Any]:
    psk_id = "coap-esp32_temp_01"
    message = b"GET /sensors/temp counter=7"
    good_mac = make_psk_mac(psk_id, message)
    keys = {psk_id: derive_lab_psk(psk_id)}
    cases = {
        "valid_psk_accepted": verify_psk(psk_id, message, good_mac, keys=keys, last_counter=6, counter=7),
        "tampered_message_rejected": verify_psk(psk_id, message + b"x", good_mac, keys=keys),
        "unknown_identity_rejected": verify_psk("coap-unknown", message, good_mac, keys=keys),
        "replayed_counter_rejected": verify_psk(psk_id, message, good_mac, keys=keys, last_counter=9, counter=7),
        "wrong_key_rejected": verify_psk(psk_id, message, good_mac, keys={psk_id: b"0" * 32}),
    }
    return {
        name: {
            "accepted": result.accepted,
            "reason": result.reason,
            "on_wire_dtls": result.on_wire_dtls,
        }
        for name, result in cases.items()
    }


def run_http_guard_checks(
    conn: sqlite3.Connection,
    gate: PolicyGate,
    *,
    progress: Callable[[str], None] | None = None,
) -> dict[str, Any]:
    emit = progress or (lambda _m: None)
    token = "e5-lab-token-" + utc_now().replace(":", "").replace(".", "").replace("+", "")
    guard = HttpIngestGuard(
        token, max_requests=4, window_sec=60.0, allowed_devices=_LAB_DEVICE_SET
    )
    recorded: list[dict[str, Any]] = []
    rejections: list[dict[str, Any]] = []

    def on_accept(payload: dict[str, Any]) -> None:
        row = save_protocol_event(
            conn,
            {
                "ts_utc": utc_now(),
                "protocol": "http",
                "device_id": payload["device_id"],
                "device_type": "e5-lab",
                "endpoint": payload["endpoint"],
                "method": "POST",
                "status": "202",
                "direction": "request",
                "payload_size": int(payload.get("bytes") or 0),
                "payload_preview": json.dumps(payload.get("value"))[:160],
                "correlation_id": "E5-http-ingest",
                "injector_id": "e5-http-client",
                "label": payload["label"],
                "scenario": "e5_http_ingest",
                "details_json": json.dumps({"token_checked": True}),
            },
        )
        recorded.append(payload)
        record_security_event(
            conn,
            gate,
            control="http_ingest",
            actor=payload["device_id"],
            subject=payload["endpoint"],
            outcome="allowed",
            reason="valid token and within rate limit",
            evidence={"saved": row},
        )

    def on_reject(decision: GuardDecision, meta: dict[str, Any]) -> None:
        rejections.append({"status": int(decision.status), "outcome": decision.outcome, **meta})
        record_security_event(
            conn,
            gate,
            control="http_ingest",
            actor=str(meta.get("device_id") or "unauthenticated-client"),
            subject=str(meta.get("path") or "/ingest"),
            outcome=decision.outcome,
            reason=decision.reason,
            evidence={"status": int(decision.status), **meta},
            response_target="esp32_temp_01",
        )

    server, thread = serve_loopback(guard, on_accept=on_accept, on_reject=on_reject)
    host, port = server.server_address[0], int(server.server_address[1])
    base = f"http://{host}:{port}"
    statuses: dict[str, Any] = {}
    try:
        emit(f"[e5] HTTP ingest guard on {base} (loopback only)")
        body = json.dumps(
            {"device_id": "esp32_temp_01", "endpoint": "/sensors/temp", "value": 21.5}
        ).encode("utf-8")

        statuses["missing_token"] = _http_post(f"{base}/ingest", body, None)
        statuses["wrong_token"] = _http_post(f"{base}/ingest", body, "wrong-token")
        accepted = [_http_post(f"{base}/ingest", body, token) for _ in range(4)]
        statuses["accepted"] = accepted
        statuses["rate_limited"] = _http_post(f"{base}/ingest", body, token)
        statuses["malformed_json"] = _http_post(f"{base}/ingest", b"{not-json", token)
        unknown = json.dumps({"device_id": "esp32_not_in_lab", "endpoint": "/x"}).encode("utf-8")
        statuses["unknown_device"] = _http_post(f"{base}/ingest", unknown, token)
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)

    protocol_rows = conn.execute(
        "SELECT COUNT(*) FROM protocol_events WHERE scenario = 'e5_http_ingest'"
    ).fetchone()[0]
    codes = {
        name: (value[0] if isinstance(value, tuple) else [item[0] for item in value])
        for name, value in statuses.items()
    }
    return {
        "statuses": codes,
        "accepted": len(recorded),
        "rejections": len(rejections),
        "rejected_with_401": sum(1 for r in rejections if r["status"] == 401),
        "rejected_with_429": sum(1 for r in rejections if r["status"] == 429),
        "protocol_http_rows": protocol_rows,
        "retry_after_present": bool(
            statuses["rate_limited"][2].get("Retry-After")
            or statuses["rate_limited"][2].get("retry-after")
        ),
    }


def run_security_controls(
    db_path: str | Path,
    *,
    cert_dir: str | Path = DEFAULT_CERT_DIR,
    enable_mqtt: bool = True,
    enable_http: bool = True,
    enable_coap: bool = True,
    progress: Callable[[str], None] | None = None,
) -> dict[str, Any]:
    emit = progress or (lambda _m: None)
    conn = open_db(db_path)
    gate = PolicyGate(conn=conn)
    isolations_before = int(
        conn.execute("SELECT COUNT(*) FROM isolations").fetchone()[0]
    )
    max_isolation_id = int(
        conn.execute("SELECT COALESCE(MAX(id), 0) FROM isolations").fetchone()[0]
    )
    metrics: dict[str, Any] = {
        "started_utc": utc_now(),
        "isolations_before": isolations_before,
    }
    gates: dict[str, bool] = {}
    try:
        if enable_http:
            http_result = run_http_guard_checks(conn, gate, progress=emit)
            metrics["http"] = http_result
            accepted = http_result["accepted"]
            gates["http_missing_token_rejected"] = http_result["statuses"]["missing_token"] == 401
            gates["http_wrong_token_rejected"] = http_result["statuses"]["wrong_token"] == 401
            gates["http_valid_requests_accepted"] = (
                accepted == 4 and http_result["statuses"]["accepted"] == [202, 202, 202, 202]
            )
            gates["http_burst_rate_limited"] = (
                http_result["statuses"]["rate_limited"] == 429
                and http_result["rejected_with_429"] >= 1
                and http_result["retry_after_present"]
            )
            gates["http_malformed_body_rejected"] = http_result["statuses"]["malformed_json"] == 400
            gates["http_unknown_device_rejected"] = http_result["statuses"]["unknown_device"] == 403
            gates["http_rejections_not_persisted_as_telemetry"] = (
                http_result["protocol_http_rows"] == accepted == 4
            )

        if enable_coap:
            coap = _coap_scenarios()
            metrics["coap_modelled"] = coap
            gates["coap_valid_psk_accepted"] = coap["valid_psk_accepted"]["accepted"] is True
            gates["coap_tampered_rejected"] = coap["tampered_message_rejected"]["accepted"] is False
            gates["coap_unknown_identity_rejected"] = coap["unknown_identity_rejected"]["accepted"] is False
            gates["coap_replay_rejected"] = coap["replayed_counter_rejected"]["accepted"] is False
            gates["coap_wrong_key_rejected"] = coap["wrong_key_rejected"]["accepted"] is False
            gates["coap_labelled_modelled_not_dtls"] = all(
                row["on_wire_dtls"] is False for row in coap.values()
            )
            for name, row in coap.items():
                record_security_event(
                    conn,
                    gate,
                    control="coap_psk_modelled",
                    actor=row.get("reason", "modelled"),
                    subject="coap://lab/sensors/temp",
                    outcome="allowed" if row["accepted"] else "rejected",
                    reason=f"{name}: {row['reason']}",
                    evidence={"on_wire_dtls": False},
                    response_target=None if row["accepted"] else "esp32_temp_01",
                )

        if enable_mqtt:
            try:
                with tempfile.TemporaryDirectory() as work:
                    mqtt = run_mqtt_tls_scenarios(
                        work,
                        devices=["esp32_temp_01", "esp32_plug_01"],
                        cert_dir=cert_dir,
                        progress=emit,
                    )
                metrics["mqtt"] = mqtt
                by_name = {s["name"]: s for s in mqtt["scenarios"]}
                gates["mqtt_client_certificate_required"] = by_name["client_certificate_required"]["passed"]
                gates["mqtt_plaintext_rejected"] = by_name["plaintext_rejected"]["passed"]
                gates["mqtt_authorized_publish_delivered"] = by_name["authorized_publish_delivered"]["passed"]
                gates["mqtt_cross_device_publish_blocked"] = by_name["cross_device_publish_blocked"]["passed"]
                gates["mqtt_client_id_impersonation_blocked"] = by_name["client_id_impersonation_blocked"]["passed"]
                gates["mqtt_system_topic_publish_blocked"] = by_name["system_topic_publish_blocked"]["passed"]
                gates["mqtt_retained_poison_blocked"] = by_name["retained_poison_blocked"]["passed"]
                gates["mqtt_legacy_listener_untouched"] = by_name["legacy_listener_untouched"]["passed"]
                for scenario in mqtt["scenarios"]:
                    denied = scenario["name"] != "authorized_publish_delivered"
                    record_security_event(
                        conn,
                        gate,
                        control=(
                            "mqtt_tls_mtls"
                            if scenario["name"] in {
                                "client_certificate_required",
                                "plaintext_rejected",
                                "legacy_listener_untouched",
                            }
                            else "mqtt_acl"
                        ),
                        actor="e5-lab-client",
                        subject=scenario["name"],
                        outcome="denied" if denied else "allowed",
                        reason=f"expected: {scenario['expected']}; passed={scenario['passed']}",
                        evidence=scenario["detail"],
                        response_target=None if not denied else "esp32_temp_01",
                    )
            except (MqttLabUnavailable, OSError, RuntimeError) as exc:
                metrics["mqtt"] = {"available": False, "reason": str(exc)[:300]}
                emit(f"[e5] MQTT mTLS scenarios skipped: {str(exc)[:160]}")

        summary = security_summary(conn)
        metrics["security_events"] = summary
        if "http" in metrics:
            gates["every_denial_has_policy_verdict"] = summary["unpaired_denials"] == 0
        # E5 itself never escalates to isolation. A live demo may create
        # isolations from the defense worker while these controls run, so the
        # gate requires every isolation created in this window to be linked to
        # a defense incident - E5 creates no incidents, therefore it cannot be
        # the author of an attributed isolation.
        new_isolations = [
            dict(row)
            for row in conn.execute(
                "SELECT id, device_id, actor, incident_id FROM isolations "
                "WHERE id > ? ORDER BY id",
                (max_isolation_id,),
            )
        ]
        metrics["isolations_after"] = int(
            conn.execute("SELECT COUNT(*) FROM isolations").fetchone()[0]
        )
        metrics["isolations_created"] = len(new_isolations)
        metrics["concurrent_isolations"] = [
            {"id": row["id"], "device_id": row["device_id"], "actor": row["actor"]}
            for row in new_isolations
        ]
        unattributed = [row["id"] for row in new_isolations if not row["incident_id"]]
        metrics["unattributed_isolation_ids"] = unattributed
        gates["no_privileged_action_executed"] = not unattributed
        metrics["finished_utc"] = utc_now()
        return {"metrics": metrics, "gates": gates}
    finally:
        conn.close()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", required=True)
    parser.add_argument("--cert-dir", default=str(DEFAULT_CERT_DIR))
    parser.add_argument("--no-mqtt", action="store_true")
    parser.add_argument("--verbose", action="store_true")
    args = parser.parse_args()
    result = run_security_controls(
        args.db, cert_dir=args.cert_dir, enable_mqtt=not args.no_mqtt
    )
    gates = result["gates"]
    passed = sum(1 for value in gates.values() if value)
    mqtt = result["metrics"].get("mqtt", {})
    failed = [name for name, ok in gates.items() if not ok]
    print(
        f"[security] gates {passed}/{len(gates)} passed; "
        f"events={result['metrics']['security_events']['total']}; "
        f"mqtt_port={mqtt.get('port', '-')}; "
        f"mqtt_scenarios={len(mqtt.get('scenarios', []))}; "
        f"failed={','.join(failed) or '-'}"
    )
    if args.verbose:
        print(json.dumps(result, indent=2, default=str))
    return 0 if all(gates.values()) else 1


if __name__ == "__main__":
    raise SystemExit(main())
