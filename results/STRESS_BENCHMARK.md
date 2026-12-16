# CERBERUS acceptance stress benchmark

Generated 2026-12-04T02:50:28+00:00 · simulation-only · no external targets

| Section | Gate | Result |
|---|---|---|
| adapter | all_failures_handled | PASS |
| adapter | no_uncaught_exception | PASS |
| adapter | retry_is_bounded | PASS |
| adapter | circuit_opens_and_blocks | PASS |
| adapter | budget_never_exceeded | PASS |
| adapter | no_secret_leak | PASS |
| adapter | ab_uses_both_and_is_stable | PASS |
| ollama | all_requests_completed | PASS |
| ollama | json_validity_at_least_90pct | PASS |
| ollama | tool_calls_at_least_90pct | PASS |
| ollama | p95_latency_under_30s | PASS |
| dataset | benchmark_completed | PASS |
| dataset | hybrid_f1_at_least_0_85 | PASS |
| dataset | hybrid_fpr_at_most_0_10 | PASS |
| protocol | all_protocol_gates_pass | PASS |
| protocol | each_protocol_detects_attacks | PASS |
| protocol | each_protocol_fpr_within_limit | PASS |
| protocol | mqtt_events_untouched | PASS |
| protocol | mqtt_detector_contract_unchanged | PASS |
| protocol | dashboard_reads_same_protocol_counts | PASS |
| protocol | mqtt_kpi_not_redefined | PASS |
| security | http_missing_token_rejected | PASS |
| security | http_wrong_token_rejected | PASS |
| security | http_valid_requests_accepted | PASS |
| security | http_burst_rate_limited | PASS |
| security | http_malformed_body_rejected | PASS |
| security | http_unknown_device_rejected | PASS |
| security | http_rejections_not_persisted_as_telemetry | PASS |
| security | coap_valid_psk_accepted | PASS |
| security | coap_tampered_rejected | PASS |
| security | coap_unknown_identity_rejected | PASS |
| security | coap_replay_rejected | PASS |
| security | coap_wrong_key_rejected | PASS |
| security | coap_labelled_modelled_not_dtls | PASS |
| security | mqtt_client_certificate_required | PASS |
| security | mqtt_plaintext_rejected | PASS |
| security | mqtt_authorized_publish_delivered | PASS |
| security | mqtt_cross_device_publish_blocked | PASS |
| security | mqtt_client_id_impersonation_blocked | PASS |
| security | mqtt_system_topic_publish_blocked | PASS |
| security | mqtt_retained_poison_blocked | PASS |
| security | mqtt_legacy_listener_untouched | PASS |
| security | every_denial_has_policy_verdict | PASS |
| security | no_privileged_action_executed | PASS |
| security | dashboard_reads_same_security_counts | PASS |
| security | dashboard_lists_security_events | PASS |
| security | mqtt_acl_scenarios_all_pass | PASS |
| security | coap_no_dtls_overclaim | PASS |
| live | launcher_started | PASS |
| live | exit_code_zero | PASS |
| live | db_integrity_ok | PASS |
| live | no_error_markers | PASS |
| live | events_and_incidents_present | PASS |
| live | correlations_at_least_95pct | PASS |
| live | no_duplicate_incident_chains | PASS |
| capture | launcher_started_capture | PASS |
| capture | exit_code_zero | PASS |
| capture | pcap_and_sheets_exist | PASS |
| capture | metadata_status_complete | PASS |
| capture | sha256_matches_pcap | PASS |
| capture | packets_present | PASS |
| capture | lab_only_endpoints | PASS |
| capture | dashboard_reads_same_pcap | PASS |
| adaptation | adaptation_recorded_once | PASS |
| adaptation | adaptation_has_policy_verdict | PASS |
| adaptation | every_adaptation_has_verdict | PASS |
| adaptation | scenario_rotated_deterministically | PASS |
| adaptation | victim_was_isolated | PASS |
| adaptation | first_poll_opened_incident | PASS |
| adaptation | chain_reopened_after_adaptation | PASS |
| adaptation | no_duplicate_without_new_telemetry | PASS |
| adaptation | same_chain_in_both_incidents | PASS |
| adaptation | second_incident_marked_adaptation | PASS |

## Measured values

### adapter

```json
{
  "scenarios": 7,
  "handled": 7,
  "uncaught": 0,
  "attempts_total": 11,
  "expected_attempts": 11,
  "circuit_opened": true,
  "circuit_blocked": true,
  "half_open_probe_ok": true,
  "budget_violations": 0,
  "secret_leaks": 0,
  "ab_unique_providers": 2,
  "ab_stable": true
}
```

### ollama

```json
{
  "models_available": [
    "qwen3-vl:4b-instruct"
  ],
  "requests": 20,
  "json_valid": 20,
  "json_valid_rate": 1.0,
  "tool_requests": 4,
  "tool_success": 4,
  "tool_success_rate": 1.0,
  "fallbacks": 0,
  "tokens": 1500,
  "latency_ms_p50": 2423.14,
  "latency_ms_p95": 7508.79,
  "latency_ms_max": 37680.38
}
```

### dataset

```json
{
  "sampled_rows_per_file": 200,
  "train_rows": 400,
  "test_rows": 61400,
  "hybrid_f1": 0.9793,
  "hybrid_fpr": 0.06,
  "rules_f1": 0.9789,
  "elapsed_s": 242.73
}
```

### protocol

```json
{
  "per_protocol": {
    "http": {
      "recall": 1.0,
      "fpr": 0.0,
      "f1": 1.0,
      "rule_hits": 5.0
    },
    "coap": {
      "recall": 1.0,
      "fpr": 0.0,
      "f1": 1.0,
      "rule_hits": 5.0
    },
    "dns": {
      "recall": 1.0,
      "fpr": 0.0,
      "f1": 1.0,
      "rule_hits": 5.0
    }
  },
  "attack_events": {
    "coap": 336,
    "dns": 336,
    "http": 336
  },
  "benign_events": {
    "coap": 144,
    "dns": 144,
    "http": 144
  },
  "mqtt_events_written": 0,
  "dashboard_protocol_counts": {
    "coap": 480,
    "dns": 480,
    "http": 480
  },
  "dashboard_attack_labels": {
    "coap": 336,
    "dns": 336,
    "http": 336
  },
  "health_protocol_counts": {
    "coap": 480,
    "dns": 480,
    "http": 480
  },
  "health_total_events": 0
}
```

### security

```json
{
  "http_statuses": {
    "missing_token": 401,
    "wrong_token": 401,
    "accepted": [
      202,
      202,
      202,
      202
    ],
    "rate_limited": 429,
    "malformed_json": 400,
    "unknown_device": 403
  },
  "http_accepted": 4,
  "http_rejections": 5,
  "http_protocol_rows": 4,
  "coap_modelled": {
    "valid_psk_accepted": {
      "accepted": true,
      "on_wire_dtls": false
    },
    "tampered_message_rejected": {
      "accepted": false,
      "on_wire_dtls": false
    },
    "unknown_identity_rejected": {
      "accepted": false,
      "on_wire_dtls": false
    },
    "replayed_counter_rejected": {
      "accepted": false,
      "on_wire_dtls": false
    },
    "wrong_key_rejected": {
      "accepted": false,
      "on_wire_dtls": false
    }
  },
  "mqtt_scenarios": {
    "authorized_publish_delivered": true,
    "cross_device_publish_blocked": true,
    "client_id_impersonation_blocked": true,
    "system_topic_publish_blocked": true,
    "retained_poison_blocked": true,
    "client_certificate_required": true,
    "plaintext_rejected": true,
    "legacy_listener_untouched": true
  },
  "mqtt_port": 8883,
  "security_events": {
    "total": 22,
    "by_control": {
      "coap_psk_modelled": {
        "allowed": 1,
        "rejected": 4
      },
      "http_ingest": {
        "allowed": 4,
        "denied": 2,
        "rate_limited": 1,
        "rejected": 2
      },
      "mqtt_acl": {
        "allowed": 1,
        "denied": 4
      },
      "mqtt_tls_mtls": {
        "denied": 3
      }
    },
    "unpaired_denials": 0
  },
  "isolations_created": 0,
  "dashboard_event_count": 22,
  "dashboard_by_control": {
    "coap_psk_modelled": {
      "allowed": 1,
      "rejected": 4
    },
    "http_ingest": {
      "allowed": 4,
      "denied": 2,
      "rate_limited": 1,
      "rejected": 2
    },
    "mqtt_acl": {
      "allowed": 1,
      "denied": 4
    },
    "mqtt_tls_mtls": {
      "denied": 3
    }
  },
  "health_security_events": {
    "coap_psk_modelled": {
      "allowed": 1,
      "rejected": 4
    },
    "http_ingest": {
      "allowed": 4,
      "denied": 2,
      "rate_limited": 1,
      "rejected": 2
    },
    "mqtt_acl": {
      "allowed": 1,
      "denied": 4
    },
    "mqtt_tls_mtls": {
      "denied": 3
    }
  }
}
```

### live

```json
{
  "injectors": 5,
  "stop_after_seconds": 90,
  "exit_code": 0,
  "elapsed_s": 168.89,
  "db_path": "F:\\UserData\\Downloads\\Cerberus\\cerberus-core\\data\\lab\\live_traffic_20261204_044503.db",
  "events": 466,
  "incidents": 22,
  "events_per_s": 2.76,
  "incidents_per_s": 0.13,
  "attack_correlations": 19,
  "matched_correlations": 19,
  "correlation_completeness": 1.0,
  "duplicate_incident_correlations": 0,
  "denies": 12,
  "llm_modes": {
    "fallback": 22
  },
  "integrity_check": "ok",
  "detection_to_incident_ms_p50": 10125.0,
  "detection_to_incident_ms_p95": 22981.0,
  "error_markers": [],
  "log_tail": "  [OK] Dashboard live (E2 concurrent simulated SOC) -- total_events=136  open_incidents=0\n    [OK] Release token (X-Cerberus-Token): [REDACTED]\n\n============================================================\n  Cerberus SOC Dashboard:  http://127.0.0.1:8000\n\n  API endpoints:\n    /api/health      -- system health + KPIs\n    /api/overview    -- device grid + KPIs\n    /api/incidents   -- all incidents\n    /api/isolations  -- isolation registry\n    /api/audit       -- policy audit log\n    /api/capture     -- E6 pcap-backed capture status\n    /api/protocols   -- E4 per-protocol event counts\n    /api/stream      -- SSE live feed\n\n  Live DB: F:\\UserData\\Downloads\\Cerberus\\cerberus-core\\data\\lab\\live_traffic_20261204_044503.db\n  Component logs: C:\\Users\\mosta\\AppData\\Local\\Temp\\cerberus_live_*.out.log\n  Press Ctrl+C to stop the entire simulated SOC.\n============================================================\n\n    [!!] StopAfterSeconds=90 reached; draining injected attacks through the worker\n  Live run summary: events=466 incidents=22 open_incidents=12 active_isolations=4 denies=12 attacks=19 event_correlations=19 audit_correlations=19 event_injectors=5 audit_injectors=5\n\nDashboard stopped.\n\n"
}
```

### capture

```json
{
  "exit_code": 0,
  "elapsed_s": 156.34,
  "pcap": "F:\\UserData\\Downloads\\Cerberus\\cerberus-core\\data\\lab\\captures\\cerberus_lab_20261204T024753Z.pcap",
  "metadata_sheet": "F:\\UserData\\Downloads\\Cerberus\\cerberus-core\\data\\lab\\captures\\cerberus_lab_20261204T024753Z.meta.json",
  "markdown_sheet": "F:\\UserData\\Downloads\\Cerberus\\cerberus-core\\data\\lab\\captures\\cerberus_lab_20261204T024753Z.meta.md",
  "artifacts_exist": true,
  "status": "complete",
  "filter": "tcp port 1883 or tcp port 8000 or udp port 1883",
  "sha256": "7d7cfa00188bd3cdb2278e4fa6c78a44ba70a011ad0fcec65d52c8b712ef9d1a",
  "sha256_matches_pcap": true,
  "packets": 1850,
  "protocols": {
    "TCP": 966,
    "MQTT": 874,
    "HTTP": 5,
    "HTTP/JSON": 5
  },
  "outside_endpoints": [],
  "lab_only": true,
  "dashboard_source": "pcap",
  "dashboard_same_traffic": true,
  "dashboard_packets": 1850,
  "log_tail": " Press Ctrl+C to stop the entire simulated SOC.\n============================================================\n\n    [!!] StopAfterSeconds=90 reached; draining injected attacks through the worker\n\n==> Finalizing E6 lab capture\n  [capture] started F:\\UserData\\Downloads\\Cerberus\\cerberus-core\\data\\lab\\captures\\cerberus_lab_20261204T024753Z.pcap\n  [capture] metadata F:\\UserData\\Downloads\\Cerberus\\cerberus-core\\data\\lab\\captures\\cerberus_lab_20261204T024753Z.meta.json\n  {\"status\": \"complete\", \"pcap\": \"F:\\\\UserData\\\\Downloads\\\\Cerberus\\\\cerberus-core\\\\data\\\\lab\\\\captures\\\\cerberus_lab_20261204T024753Z.pcap\", \"metadata\": \"F:\\\\UserData\\\\Downloads\\\\Cerberus\\\\cerberus-core\\\\data\\\\lab\\\\captures\\\\cerberus_lab_20261204T024753Z.meta.json\", \"packets\": 1850, \"lab_only\": true}\n    [OK] Capture artifacts: F:\\UserData\\Downloads\\Cerberus\\cerberus-core\\data\\lab\\captures\\cerberus_lab_20261204T024753Z.pcap ; F:\\UserData\\Downloads\\Cerberus\\cerberus-core\\data\\lab\\captures\\cerberus_lab_20261204T024753Z.meta.md\n  Live run summary: events=400 incidents=19 open_incidents=9 active_isolations=5 denies=9 attacks=16 event_correlations=16 audit_correlations=16 event_injectors=5 audit_injectors=5\n\nDashboard stopped.\n\n"
}
```

### adaptation

```json
{
  "chain": "E7-bench-chain",
  "adaptation_seq": 1,
  "adaptation_rows": [
    {
      "id": 1,
      "ts_utc": "2026-12-04T02:50:28.835+00:00",
      "correlation_id": "E7-bench-chain",
      "injector_id": "e7-inj-1",
      "device_id": "esp32_temp_01",
      "previous_scenario": "flood",
      "new_scenario": "bloat",
      "trigger": "victim_isolated",
      "outcome": "reopened",
      "policy_verdict": "ALLOW",
      "details_json": "{\"action\": \"attack_bloat\", \"reason\": \"rate limit ok\", \"seq\": 1, \"topic\": \"lab/room1/climate\"}"
    }
  ],
  "adaptation_summary": {
    "total": 1,
    "chains": 1,
    "by_scenario": {
      "bloat": {
        "reopened": 1
      }
    },
    "unpaired_decisions": 0
  },
  "chain_event_incidents": [
    "inc-6ea07edb432b",
    "inc-36c719b1d8cb"
  ],
  "first_dispatch": 1,
  "second_dispatch": 1,
  "third_dispatch": 0,
  "incidents_after_first": 1,
  "incidents_after_second": 2,
  "incidents_after_third": 2,
  "detection_refs": [
    "[REDACTED-LAB-ID]",
    "[REDACTED-LAB-ID]"
  ],
  "chain_in_evidence": [
    true,
    true
  ],
  "isolation_executed": true,
  "adaptation_verdict": "ALLOW"
}
```

## Protocol

- Adapter section uses injected failures only; no provider key is required.
- Ollama section calls the real local OpenAI-compatible endpoint when reachable.
- Dataset section samples CICIoT2023 at file level and never trains on attack rows.
- Protocol section generates labelled HTTP/CoAP/DNS events, checks recall/FPR per protocol, and confirms MQTT rows and detector contracts are unchanged.
- Live section runs `demo.ps1 -Live` against a fresh SQLite DB and inspects it afterwards.
- Capture section runs `demo.ps1 -Live -Capture` and checks the pcap, sheet, and dashboard read-back.
- Long `live-...` lab incident identifiers are deterministic references, not credentials; the report writes them as `[REDACTED-LAB-ID]` because their shape trips host secret scanners. Full identifiers remain in the local lab SQLite DB.
- CLI: `src/evaluation/stress_benchmark.py --sections adapter,ollama,dataset,protocol,security,live,capture,adaptation --ollama-requests 20 --dataset-rows 200 --live-injectors 5 --live-seconds 90 --capture-seconds 150`

**Overall:** PASS
