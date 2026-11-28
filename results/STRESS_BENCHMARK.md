# CERBERUS acceptance stress benchmark

Generated 2026-11-28T13:46:18+00:00 · simulation-only · no external targets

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
  "latency_ms_p50": 2775.16,
  "latency_ms_p95": 9704.36,
  "latency_ms_max": 45438.54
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
  "elapsed_s": 378.41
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

### live

```json
{
  "injectors": 5,
  "stop_after_seconds": 90,
  "exit_code": 0,
  "elapsed_s": 165.29,
  "db_path": "F:\\UserData\\Downloads\\Cerberus\\cerberus-core\\data\\lab\\live_traffic_20261128_154057.db",
  "events": 494,
  "incidents": 23,
  "events_per_s": 2.99,
  "incidents_per_s": 0.139,
  "attack_correlations": 20,
  "matched_correlations": 20,
  "correlation_completeness": 1.0,
  "duplicate_incident_correlations": 0,
  "denies": 13,
  "llm_modes": {
    "fallback": 23
  },
  "integrity_check": "ok",
  "detection_to_incident_ms_p50": 2288.0,
  "detection_to_incident_ms_p95": 7342.0,
  "error_markers": [],
  "log_tail": "  [OK] Dashboard live (E2 concurrent simulated SOC) -- total_events=157  open_incidents=3\n    [OK] Release token (X-Cerberus-Token): [REDACTED]\n\n============================================================\n  Cerberus SOC Dashboard:  http://127.0.0.1:8000\n\n  API endpoints:\n    /api/health      -- system health + KPIs\n    /api/overview    -- device grid + KPIs\n    /api/incidents   -- all incidents\n    /api/isolations  -- isolation registry\n    /api/audit       -- policy audit log\n    /api/capture     -- E6 pcap-backed capture status\n    /api/protocols   -- E4 per-protocol event counts\n    /api/stream      -- SSE live feed\n\n  Live DB: F:\\UserData\\Downloads\\Cerberus\\cerberus-core\\data\\lab\\live_traffic_20261128_154057.db\n  Component logs: C:\\Users\\mosta\\AppData\\Local\\Temp\\cerberus_live_*.out.log\n  Press Ctrl+C to stop the entire simulated SOC.\n============================================================\n\n    [!!] StopAfterSeconds=90 reached; draining injected attacks through the worker\n  Live run summary: events=494 incidents=23 open_incidents=13 active_isolations=5 denies=13 attacks=20 event_correlations=20 audit_correlations=20 event_injectors=5 audit_injectors=5\n\nDashboard stopped.\n\n"
}
```

### capture

```json
{
  "exit_code": 0,
  "elapsed_s": 158.11,
  "pcap": "F:\\UserData\\Downloads\\Cerberus\\cerberus-core\\data\\lab\\captures\\cerberus_lab_20261128T134340Z.pcap",
  "metadata_sheet": "F:\\UserData\\Downloads\\Cerberus\\cerberus-core\\data\\lab\\captures\\cerberus_lab_20261128T134340Z.meta.json",
  "markdown_sheet": "F:\\UserData\\Downloads\\Cerberus\\cerberus-core\\data\\lab\\captures\\cerberus_lab_20261128T134340Z.meta.md",
  "artifacts_exist": true,
  "status": "complete",
  "filter": "tcp port 1883 or tcp port 8000 or udp port 1883",
  "sha256": "a953a1bf5379d416bb351a740155a26b2b77f2aac71f348e934194d3eef88016",
  "sha256_matches_pcap": true,
  "packets": 2195,
  "protocols": {
    "TCP": 1137,
    "MQTT": 1048,
    "HTTP": 5,
    "HTTP/JSON": 5
  },
  "outside_endpoints": [],
  "lab_only": true,
  "dashboard_source": "pcap",
  "dashboard_same_traffic": true,
  "dashboard_packets": 2195,
  "log_tail": "ress Ctrl+C to stop the entire simulated SOC.\n============================================================\n\n    [!!] StopAfterSeconds=90 reached; draining injected attacks through the worker\n\n==> Finalizing E6 lab capture\n  [capture] started F:\\UserData\\Downloads\\Cerberus\\cerberus-core\\data\\lab\\captures\\cerberus_lab_20261128T134340Z.pcap\n  [capture] metadata F:\\UserData\\Downloads\\Cerberus\\cerberus-core\\data\\lab\\captures\\cerberus_lab_20261128T134340Z.meta.json\n  {\"status\": \"complete\", \"pcap\": \"F:\\\\UserData\\\\Downloads\\\\Cerberus\\\\cerberus-core\\\\data\\\\lab\\\\captures\\\\cerberus_lab_20261128T134340Z.pcap\", \"metadata\": \"F:\\\\UserData\\\\Downloads\\\\Cerberus\\\\cerberus-core\\\\data\\\\lab\\\\captures\\\\cerberus_lab_20261128T134340Z.meta.json\", \"packets\": 2195, \"lab_only\": true}\n    [OK] Capture artifacts: F:\\UserData\\Downloads\\Cerberus\\cerberus-core\\data\\lab\\captures\\cerberus_lab_20261128T134340Z.pcap ; F:\\UserData\\Downloads\\Cerberus\\cerberus-core\\data\\lab\\captures\\cerberus_lab_20261128T134340Z.meta.md\n  Live run summary: events=486 incidents=23 open_incidents=13 active_isolations=5 denies=13 attacks=20 event_correlations=20 audit_correlations=20 event_injectors=5 audit_injectors=5\n\nDashboard stopped.\n\n"
}
```

## Protocol

- Adapter section uses injected failures only; no provider key is required.
- Ollama section calls the real local OpenAI-compatible endpoint when reachable.
- Dataset section samples CICIoT2023 at file level and never trains on attack rows.
- Protocol section generates labelled HTTP/CoAP/DNS events, checks recall/FPR per protocol, and confirms MQTT rows and detector contracts are unchanged.
- Live section runs `demo.ps1 -Live` against a fresh SQLite DB and inspects it afterwards.
- Capture section runs `demo.ps1 -Live -Capture` and checks the pcap, sheet, and dashboard read-back.
- CLI: `src/evaluation/stress_benchmark.py --sections adapter,ollama,dataset,protocol,live,capture --ollama-requests 20 --dataset-rows 200 --live-injectors 5 --live-seconds 90 --capture-seconds 150`

**Overall:** PASS
