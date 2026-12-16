# PROGRESS — weekly log

One entry per checkpoint: what shipped, evidence, what slipped.
The task-level plan lives in `CERBERUS_WEEKLY_CHECKPOINTS_TASKS.md`.

## Checkpoint 1 — Foundation & Data Pipeline (16–22 Nov) — ✅ COMPLETE 17 Nov

| Task | Result | Evidence |
|------|--------|----------|
| C1-T01 repo scaffold | structure + `.gitignore` (data/, secrets excluded) | commit `499d151` |
| C1-T02 README + ARCHITECTURE | 5-layer pipeline, invariants, runbook | `README.md`, `docs/ARCHITECTURE.md` |
| C1-T03 Mosquitto | broker 2.1.2 on :1883, pub/sub verified by hand | live run, `mosquitto.conf` |
| C1-T04 device profiles | 5 ESP32 profiles (BME280/DHT22/PIR/ACS712/reed), rooms, MACs, QoS | `src/simulator/devices.py` |
| C1-T05 traffic generator | live run vs local broker, 262 events in 120 s | `src/simulator/traffic_gen.py` |
| C1-T06 storage | SQLite `mqtt_events`, UTC ISO8601, 3 indexes, WAL | `src/storage/db.py` |
| C1-T07 tests | 10/10 passing | commit `d2c4579` |
| C1-T08 CICIoT2023 download | 310 CSV files / 9.66 GB measured at `data/raw/ciciot2023/CSV/` | 46,776,700 rows counted in EDA |
| C1-T09 EDA notebook | executed, all 8 sections, outputs saved | commit `75ce6f0`, `src/notebooks/01_ciciot_eda.ipynb` |
| C1-T10 demo dry-run | one-command launcher `demo.ps1`, 4 terminals, interactive control | commit `c844ea6` + live run |

### Key EDA findings carried into Checkpoint 2

- 39 features, schema identical across benign and attack files; no label column
  (folder name is the label — we assign it programmatically).
- Benign share: 2.35% of 46.7M rows — class imbalance is the first C2 decision.
- Constant columns to drop: `Telnet`, `SMTP` (benign), `Min` within SYN flood.
- DDoS+DoS+Mirai flooding = ~44.5M rows vs Recon 0.7M / Web 19K / BruteForce 13K —
  rules will ace flooding and struggle on the small classes; the ML model must
  close that gap. That measured difference is the benchmark table.

### Bugs found and fixed during this checkpoint

1. `publish_periodic()` missing `state` argument (runtime crash) — fixed `9ba9c91`.
2. Payload padding could truncate JSON mid-string (invalid payloads) — replaced
   with floor-only padding after measuring natural body sizes; test caught it (`d2c4579`).
3. SQLite connection used from the paho MQTT callback thread — fixed with
   `check_same_thread=False` + write lock (`6b2cc7b`).
4. Devices never published `online` status after a dropout (retained state
   stayed `offline`) — recovery hook added to the loop (`e785304`).

## Checkpoint 2 — Detection Engine v1 + Benchmark (23–29 Nov) — ✅ COMPLETE 26 Nov

| Task | Result | Evidence |
|------|--------|----------|
| C2-T01 features | 14 sliding-window MQTT behavioral features | `src/detection/features.py` |
| C2-T02 dataset loader | CICIoT2023 folder-label loader + file-level split | `src/detection/dataset.py` |
| C2-T03 rules engine | `RuleEngine` (`ciciot` 8 rules, `mqtt` 6 rules) | `src/detection/rules_engine.py` |
| C2-T04 ML model | `AnomalyModel` (Isolation Forest + IQR scaling) | `src/detection/ml_model.py` |
| C2-T05 fingerprint | `DeviceFingerprint` (per-device median/MAD baseline) | `src/detection/fingerprint.py` |
| C2-T06 hybrid detector | `DeviationBaseline` + `HybridDetector` (confidence + severity + explanation) | `src/detection/baseline.py`, `src/detection/hybrid.py` |
| C2-T07 benchmark harness | Benign-only fit, file-level split, 5-detector comparison | `src/evaluation/benchmark.py` |
| C2-T08 CICIoT2023 benchmark | `hybrid` 0.956 F1, `baseline` 0.926 F1, `rules` 0.958 F1, `iforest` 0.604 F1 + confusion matrices (random sampling `seed=0`) | `results/benchmark_ciciot_v1.md` |
| C2-T09 lab sanity check | Live `traffic_gen.py` + `anomalies.py` (`flood`/`bloat`/`rogue`) + synthetic check | `src/simulator/anomalies.py`, `src/evaluation/lab_check.py`, `tests/test_lab_detection.py` |

### Bugs found and fixed during this checkpoint

1. `DeviationBaseline.drivers()` tie-breaking at `SCORE_CLIP = 20.0` omitted `'Rate'` when multiple features saturated — fixed by ranking on unclipped z-scores.
2. `DeviceFingerprint._baseline()` fell back directly to `0.01 * median` when `MAD == 0`, inflating `threshold_` to `20.0` on discrete event counts — fixed by falling back to `std` before `max(|median| * 0.05, 1e-3)`.
3. `lab_check.py` compared epoch `window_start` against relative `TRAIN_END = 1800.0`, producing an empty training frame — fixed by subtracting `BASE.timestamp()`.
4. `features.py` trailing partial window divided `rate_per_sec` by full `window_sec` — fixed to divide by actual tail duration; added `topic_entropy` (14 features).
5. `HybridDetector.predict()` did not flag unrecognized devices on its own — added `unknown_device:<id>` detection + explanation when `fingerprint` is attached.
6. `dataset.load_sample()` took the first `nrows` per CSV (capture-start bias) — switched to seeded random sampling (`seed=0`), improving `Recon` hybrid recall from `0.110` to `0.230`.

## Checkpoint 3 — Policy Gate, Agents, Response & SOC Dashboard (26 Nov) — COMPLETE

| Task | Result | Evidence |
|------|--------|----------|
| C3-T01 policy gate | `PolicyGate`: allowlist, lab scope, sliding-window rate limit, append-only SQLite/JSONL audit | `src/policy/`, `tests/test_policy.py` |
| C3-T02 agent tools | Read-only `db_tools`, `fingerprint_tools`, `pcap_tools` (audit + timeline logged) | `src/agents/tools/`, `tests/test_agent_tools.py` |
| C3-T03 incidents + persistence | Extended SQLite schema (`policy_audit`, `incidents`, `incident_events`, `isolations`) + `IncidentStore` | `src/storage/db.py`, `src/incidents/`, `tests/test_persistence.py` |
| C3-T04 defense agent | Groq API tool-calling investigation + `PolicyGate` isolation | `src/agents/defense_agent.py`, `tests/test_agents.py` |
| C3-T05 attack agent | DeepSeek API scenario proposal -> `PolicyGate` -> `src/simulator/anomalies.py` | `src/agents/attack_agent.py`, `tests/test_agents.py` |
| C3-T06 response isolation | Simulated isolation + TTL expiry/step-down via `IsolationRegistry` | `src/response/`, `tests/test_response.py` |
| C3-T07 SOC dashboard | FastAPI + SSE + CyFocus-styled dark SOC UI (KPIs, devices, incidents drawer, isolations, audit) | `src/dashboard/`, `tests/test_dashboard.py` |
| C3-T09 fallback mode | Deterministic rules-only investigation & attack plan when LLM keys missing/rate-limited | `src/agents/fallback.py`, `tests/test_agents.py` |
| C3-T08 closed loop | In-process attack -> detect -> defend runner + 10 integration tests | `src/loop/runner.py`, `tests/test_closed_loop.py`, commit `d8db434` |
| C3-T10 E2E demo | Single `demo.ps1` launcher: seed traffic, run 3 loop cycles, start SOC dashboard | `demo.ps1`, commit `4acc5d0` |

## Checkpoint 3-Extended — E1 Continuous Simulated SOC — ✅ IMPLEMENTED 27 Nov

Additive work only: C1, C2, and C3 evidence above is unchanged. Mode remains simulation-only;
no physical ESP32, RF, CSI, or SDR measurement is implied.

| Item | Result | Evidence |
|------|--------|----------|
| E1 launcher | `.\demo.ps1 -Live` starts the continuous stack; plain `.\demo.ps1` still runs the C3 three-cycle demo. Broker preflight, fresh timestamped DB, readiness waits, cleanup, and a supervised `-StopAfterSeconds` control were added. | `demo.ps1`; PowerShell parser reported `demo.ps1 parse OK`; launcher wiring asserted in `tests/test_live_pipeline.py` |
| E1 live stack | `src.live.subscriber` is the sole writer of `mqtt_events`; publisher, seed, and injector use real local MQTT sockets; worker reads subscriber-written rows and drives `DefenseAgent -> PolicyGate`; one-line DB summary via `src.live.summary`. | `src/live/*.py`; component logs in `%TEMP%\cerberus_live_*.out.log` |
| E1 traffic-generator change | `traffic_gen.generate()` gained `persist=False`, custom `client_id`, optional `stop_event`, indefinite mode, and UTC-prefixed logs. Default C3 behaviour is preserved. | `src/simulator/traffic_gen.py`; default launcher path asserted by test |
| E1 robustness fixes | SQLite connections now use a `30s` busy timeout for multi-process writers; retained MQTT messages are skipped; devices without a fitted benign baseline do not receive deviation alerts; injector logs `ALLOW`/`DENY` from `PolicyDecision.allowed`, not the nonexistent `verdict` attribute. | `src/storage/db.py`, `src/live/subscriber.py`, `src/live/worker.py`, `src/live/injector.py`; observed errors and fixes below |
| E1 tests | Full suite green. | `& .\.venv\Scripts\python.exe -m pytest tests -q` -> `76 passed in 56.08s`; focused `tests/test_live_pipeline.py` -> `5 passed` |
| E1 final supervised run | Continuous MQTT traffic, four policy-bounded attacks, incidents, isolations, and denies all persisted in a fresh DB. | `.\demo.ps1 -Live -StopAfterSeconds 70`; DB `data/lab/live_traffic_20261127_172303.db`; `src.live.summary` -> `events=149 incidents=7 open_incidents=2 active_isolations=3 denies=0 attacks=4` |
| E1 injector evidence | Four distinct attacks were allowed and injected over MQTT with identifiable attack IDs. | `%TEMP%\cerberus_live_injector.out.log`: `E1-flood-0000`, `E1-bloat-0001`, `E1-rogue-0002`, `E1-flood-0003`, each `injected=20 verdict=ALLOW` |
| E1 dashboard + SSE | APIs and one-shot SSE stream served the same live DB. | Endpoint run DB `data/lab/live_traffic_20261127_172440.db`: during run `/api/health` `status=ok events=73 open=0`, `/api/overview` `kpis_events=73 series_buckets=15`, `/api/incidents` `count=3`; `GET /api/stream?once=true` HTTP `200`, `48,373` bytes containing `"kpis"`, `"devices"`, `"incidents"`, `"isolations"`, `"audit"`; run summary at shutdown `events=145 incidents=8 open_incidents=2 active_isolations=3 denies=2 attacks=4` |
| E1 browser DOM | The UI did not fall back to simulated data during a live run. | Browser run DB `data/lab/live_traffic_20261127_172652.db`: DOM at `http://127.0.0.1:8000` showed `#live-label = "Live · 1s ago"`, `#live-banner.hidden = true`, and no `Simulated data` text; run summary at shutdown `events=151 incidents=8 open_incidents=2 active_isolations=3 denies=2 attacks=4` |
| E1 agent mode | No provider keys were configured; both agents used deterministic fallback. This is an outage/fallback mode, not an LLM A/B claim. | Live logs and `/api/health` `llm_mode.groq=fallback`, `llm_mode.deepseek=fallback` |

### Observed failures fixed during E1

1. `Start-LiveProc` returned a `Process` object, leaving log paths empty and breaking readiness waits — fixed by returning the entry object with `Proc`, `Out`, and `Err`.
2. Subscriber logged `ready` on CONNECT before SUBACK, so the first baseline messages could be lost — fixed by moving `ready` to `on_subscribe`.
3. Injector crashed on `PolicyDecision.verdict` — fixed to derive the verdict from `decision.allowed`.
4. Multi-process SQLite writes produced `database is locked` — fixed with connection timeout plus `PRAGMA busy_timeout = 30000`.
5. Direct DB logging in `traffic_gen.py` and retained messages from earlier runs polluted fresh live DBs — fixed by `persist=False` and subscriber-side retained-message skip.
6. Live DB summary quoted SQL incorrectly inside PowerShell — replaced with `src.live.summary --db <path>`.
7. A worker test saw fewer baseline windows than expected — fixed by widening the seeded benign window; full suite then passed.

### E1 limits / not claimed

- `-StopAfterSeconds` is only a supervised stop mechanism used for verification; the normal documented run is operator-stopped `.\demo.ps1 -Live`.
- No GROQ/DEEPSEEK keys were present, so no live-provider or A/B result is claimed.
- No physical device, RF, CSI, PHY fingerprint, or SDR measurement was performed.
- At the time of the E1 run, the E3 provider adapter, E4 multi-protocol ingestion, E5 protocol
  controls, E6 capture, and E7 adaptation were not implemented; their later evidence is in the
  sections below.

## Checkpoint 3-Extended — E2 Concurrent Attacks — ✅ IMPLEMENTED 27 Nov

Additive to E1: the C1, C2, C3, and E1 evidence above is unchanged. Mode remains simulation-only;
every attack target is inside the lab allowlist and every event is carried by local MQTT sockets.

| Item | Result | Evidence |
|------|--------|----------|
| E2 launcher | `.\demo.ps1 -Live -ConcurrentInjectors <1..5>` keeps N=1 on the E1 path and starts dedicated injectors for N=3/5. The worker receives `--fanout` only for N>1. Invalid counts fail fast. | `demo.ps1`; PowerShell parser reported `demo.ps1 parse OK`; launcher wiring asserted in `tests/test_live_pipeline.py` |
| E2 identity and scope | Five `E2_SPECS` entries have distinct injector IDs, MQTT client IDs, lab targets, topics, and `injector:<id>` rate keys. The audit actor remains `attack`, so the existing allowlist stays authoritative. | Final injector logs `%TEMP%\cerberus_e2_n3_inj_*.out.log` and `%TEMP%\cerberus_e2_n5_inj_*.out.log`; final N=5 DB `policy_audit` shows five distinct targets and five distinct rate keys |
| E2 correlation storage | `mqtt_events` gained `correlation_id`/`injector_id` with a legacy-column migration and index; attack payloads, subscriber rows, and `policy_audit.context_json` carry the same IDs. | `src/storage/db.py`, `src/live/injector.py`, `src/live/subscriber.py`, `src/policy/gate.py`; migration, payload, and rate-key tests in `tests/test_live_pipeline.py` |
| E2 fan-out | The worker groups detections by `correlation_id`, dispatches one incident chain per attack through `DefenseAgent -> PolicyGate`, and deduplicates across polls. | `src/live/worker.py`; final worker logs: N=3 `15` fan-out lines / `15` unique correlation keys / `0` duplicates, N=5 `24` / `24` / `0`; incident detection evidence keys match |
| E2 tests | Full suite green, including the custom-target regression and fan-out deduplication tests. | `& .\.venv\Scripts\python.exe -m pytest tests -q` -> `82 passed in 270.32s`; focused `tests/test_live_pipeline.py` -> `11 passed in 7.69s` |
| E2 N=3 supervised run | Three concurrent injectors, 12 attacks, correlated events, incidents, isolations, and policy denies persisted in a fresh DB. | `.\demo.ps1 -Live -ConcurrentInjectors 3 -StopAfterSeconds 110`; DB `data/lab/live_traffic_20261127_175843.db`; `src.live.summary` -> `events=315 incidents=15 open_incidents=5 active_isolations=4 denies=5 attacks=12 event_correlations=12 audit_correlations=12 event_injectors=3 audit_injectors=3` |
| E2 N=5 supervised run | Five concurrent injectors, 20 attacks, and all five targets reached the subscriber and the audit log. | `.\demo.ps1 -Live -ConcurrentInjectors 5 -StopAfterSeconds 110`; DB `data/lab/live_traffic_20261127_180119.db`; `src.live.summary` -> `events=482 incidents=24 open_incidents=14 active_isolations=5 denies=13 attacks=20 event_correlations=20 audit_correlations=20 event_injectors=5 audit_injectors=5` |
| E2 per-attack chain | Every audit correlation has matching MQTT rows and incident detection evidence; no correlation was opened twice, and SQLite stayed consistent. | N=3: `12/12/12` audit/event/incident correlations, `0` missing, `0` duplicates, `20` event rows per correlation. N=5: `20/20/24` (the extra incident correlations are unattributed detections), `0` missing, `0` duplicates, `20` event rows per correlation. Both DBs: `PRAGMA integrity_check = ok`. Final evidence logs contain no `database is locked`, `Traceback`, `ERROR=`, or `poll error`. |
| E2 agent mode | No provider keys were configured, so the fan-out used the deterministic defense fallback. This is an outage/fallback path, not an LLM A/B result. | Live launcher output reported no `GROQ_API_KEY`; same as E1 `/api/health` fallback mode |

### Observed failure fixed during E2

The first N=5 run authorized custom targets for `e2-inj-4` (`esp32_temp_02`) and `e2-inj-5`
(`esp32_door_01`), but `run_injector` did not pass those targets into the anomaly helpers. The helpers
correctly rejected the mismatch (`expected attack_flood on 'esp32_temp_01', got ... esp32_temp_02`), so
only three injectors reached `mqtt_events` while all five appeared in `policy_audit`. The launcher now
forwards `device_id` and `topic` from the authorized spec, and
`test_scenario_helper_uses_authorized_custom_target` prevents regression. Both final runs above were
produced after this fix.

### E2 limits / not claimed

- `isolate_device` DENY rows (N=3: `5`, N=5: `13`) are the existing `5/60s` policy rate limit under
  simultaneous high-severity attacks. They are recorded policy decisions, not silent drops or bypasses.
- Some incident groups are `unattributed:<device>` when a detector alert has no attack correlation in
  the same poll. They are still fanned out, but they are not counted as attack-correlated evidence.
- `-StopAfterSeconds` remains a supervised verification control, not the documented operator path.
- No live LLM provider, A/B comparison, physical device, RF, CSI, PHY fingerprint, or SDR measurement
  was performed.

## Checkpoint 3-Extended — E3 Provider Adapter — ✅ IMPLEMENTED (mock-verified)

Additive to E1 and E2: the C1, C2, C3, E1, and E2 evidence above is unchanged. No live provider key
was configured at any point, so no LLM response was observed; everything below is verified from mocks
and local SQLite only.

| Item | Result | Evidence |
|------|--------|----------|
| E3 adapter | `src/agents/provider.py` centralizes provider selection, lazy client creation, request timeout, bounded retry, circuit breaker, call/cost budget, and response normalization for OpenAI-compatible SDKs and Anthropic messages. | `src/agents/provider.py`; `tests/test_provider_adapter.py` |
| E3 provider coverage | Profiles for OpenAI, Anthropic, Google AI Studio, OpenRouter, plus legacy Groq/DeepSeek. Keys are read only from env or an injected secret store; no key value is logged or persisted by the adapter. | `PROFILES` in `src/agents/provider.py`; no-key and explicit-provider tests |
| E3 agent refactor | `DefenseAgent` and `AttackAgent` now share the adapter; the existing `client=` injection path remains intact. SDK import failure, missing key, circuit-open, and exhausted budget all route to the deterministic fallback. | `src/agents/defense_agent.py`, `src/agents/attack_agent.py`; agent fallback tests |
| E3 per-incident evidence | Each incident gets an `llm_mode` timeline event with `mode`, `provider`, `model`, `circuit`, and error; attack results and `policy_audit.context_json` carry mode/provider/model. Dashboard `/api/health` exposes `providers.roles` next to the legacy `llm_mode` fields. | `tests/test_provider_adapter.py`; `src/dashboard/app.py`, `src/dashboard/static/index.html` |
| E3 A/B mechanism | `CERBERUS_LLM_AB_PROVIDERS` (or role-specific variant) selects two or more keyed providers; a stable `role:assignment_key` hash picks one per incident/attack. Assignment is deterministic and testable, but no comparison result exists without keys. | `resolve_provider`, `build_health_status`; A/B tests |
| E3 tests | Full suite green. | `& .\.venv\Scripts\python.exe -m pytest tests -q` -> `96 passed in 255.35s`; focused `tests/test_provider_adapter.py tests/test_agents.py` -> `21 passed in 1.38s` |

### E3 limits / not claimed

- No live request was sent to any provider. Default model IDs are placeholders and must be confirmed
  when real keys are available; they are not presented as verified working models.
- No A/B result, latency comparison, quality score, or cost figure is claimed. The spend cap is a
  bounded call budget plus an optional token-cost ceiling; no real token accounting was observed.
- Anthropic support is translated and mock-verified only; the live SDK path has not been exercised.
- Deterministic fallback remains the only agent mode in all E1/E2 evidence and in the current demo.

### Local Ollama provider — verified on this machine

| Item | Result | Evidence |
|------|--------|----------|
| Local server | Ollama is installed and reachable at `127.0.0.1:11434`; `/api/tags` and the OpenAI-compatible `/v1/models` both list `qwen3-vl:4b-instruct`. | PowerShell `Invoke-RestMethod` against both endpoints |
| Adapter support | Added an opt-in `ollama` profile using `http://127.0.0.1:11434/v1` and the SDK placeholder key `ollama`; no secret is required or stored. Existing no-key runs still select the legacy fallback providers. | `PROFILES` in `src/agents/provider.py`; `tests/test_provider_adapter.py` |
| Real provider response | Plain completion returned clean JSON with token usage; tool calling returned a normalized `query_device_events` call with arguments. | `tests/test_provider_adapter.py::test_ollama_local_live_smoke` — ran locally (not skipped); focused suite `16 passed in 14.33s` |
| End-to-end agent | `DefenseAgent` with `CERBERUS_DEFENSE_PROVIDER=ollama` completed a detection through the adapter: `mode=llm`, `provider=ollama`, `model=qwen3-vl:4b-instruct`, no fallback, `llm_mode` timeline event present. | Local smoke run against a fresh temp DB; adapter status `configured=True`, `circuit=closed`, `calls=1`, `last_error=None` |

The model is a local 4B vision-language model used here for text-only chat; no claim is made about
vision input, general model quality, or parity with hosted providers. This is still simulation-only:
all targets remain inside the lab allowlist and `PolicyGate` stays the single response path.

## Checkpoint 3-Extended — E6 Lab Capture — ✅ IMPLEMENTED

Additive to E1, E2, and E3: no earlier DB, incident, provider, or benchmark evidence was replaced.
Capture is opt-in, so plain `.\demo.ps1` and `.\demo.ps1 -Live` are unchanged.

| Item | Result | Evidence |
|------|--------|----------|
| Capture launcher | `.\demo.ps1 -Live -Capture` starts a bounded `dumpcap` window before the live stack and finalizes it after shutdown. Loopback is the default; non-loopback requires `CERBERUS_CAPTURE_LAN_ISOLATED=1`. | `demo.ps1`; `src/capture/capture.py` |
| Lab-only scope | Filter covers MQTT `tcp/udp 1883` plus the dashboard port only. Captured endpoints are checked against `127.0.0.0/8` and `::1/128` by default; an outside endpoint or zero packets fails the gate. | `lab_capture_filter`, `summarise_pcap`; `tests/test_capture.py` |
| Artifacts | UTC-named `.pcap` plus `.meta.json` and `.meta.md` with interface, scope assertion, filter, SHA-256, byte count, and packet summary. | `data/lab/captures/cerberus_lab_20261128T134340Z.pcap` and sibling sheets |
| Real loopback capture | 2,195 packets: TCP 1,137 / MQTT 1,048 / HTTP 5 / HTTP-JSON 5; 0 outside endpoints, `lab_only=true`, SHA-256 matched the pcap. | `results/STRESS_BENCHMARK.json`, capture section |
| Dashboard read-back | `GET /api/capture` and the dashboard capture card read the finalized pcap itself (`source=pcap`, `same_traffic=true`, 2,195 packets), not synthetic capture data. | `src/dashboard/app.py`, `src/dashboard/static/index.html`; capture section |
| Unit + integration tests | 9 capture tests including a real `dumpcap`/`tshark` loopback smoke over locally generated TCP traffic. | `tests/test_capture.py`; `9 passed in 12.92s` focused |

## Checkpoint 3-Extended — E4 Multi-Protocol Ingestion — ✅ IMPLEMENTED

Additive to E1, E2, E3, and E6: no MQTT row, MQTT detector, incident, or benchmark result was
rewritten. `-ProtocolIngest` requires `-Live`; plain `.\demo.ps1` and `.\demo.ps1 -Live` are
unchanged. All telemetry is generated in-process inside the lab.

| Item | Result | Evidence |
|------|--------|----------|
| Storage boundary | New `protocol_events` table with `protocol TEXT NOT NULL` and a `label` column; `mqtt_events` only gained a documentary `protocol TEXT NOT NULL DEFAULT 'mqtt'`. `save_protocol_events()` batches writes to avoid per-row commit stalls at ~1000 generated events; `save_protocol_event()` remains for single rows. | `src/storage/db.py`; legacy-DB migration verified in tests |
| Parsers + generator | Normalisers for HTTP, CoAP, and DNS records plus deterministic labelled scenarios: HTTP credential-stuffing/request-flood, CoAP message-replay/resource-enumeration, DNS exfiltration/NXDOMAIN-flood, each with benign traffic. | `src/ingest/protocols.py` |
| Per-protocol detection | Separate window features, rules, and fingerprint baselines for each protocol. MQTT feature names, rules, thresholds, and fingerprint defaults are unchanged. | `src/detection/protocol_features.py`; `src/detection/rules_engine.py`; `src/detection/fingerprint.py` |
| Lab benchmark | Leakage-free DB builder trains on benign windows only and hard-gates recall, FPR, rule activity, labelling, and zero MQTT writes. Rebuilding with the same `--db` path clears prior `.db/.db-wal/.db-shm` files, so repeated runs keep identical `window_start` values. | `src/evaluation/protocol_benchmark.py`; `tests/test_protocols_e4.py`; `12 passed in 5.02s` focused |
| Live launcher + incidents | `.\demo.ps1 -Live -ProtocolIngest` starts `src.live.protocol_ingest`; E4 incidents go through `PolicyGate` with `medium` severity and log-only decisions, never isolation. `GET /api/protocols`, `/api/overview.protocols`, and `/api/health.protocol_events` expose additive counts; `total_events` still counts MQTT rows only. | `demo.ps1`; `src/live/protocol_ingest.py`; `src/dashboard/app.py` |
| Launcher smoke | `.\demo.ps1 -Live -ProtocolIngest -StopAfterSeconds 20 -LiveBaselineSpan 20 -LiveAttackInterval 30 -LiveAttackCount 2 -LiveCooldown 5 -LiveWorkerInterval 1` → `complete events=234 incidents=6 protocols=http,coap,dns`. Smoke DB: `http/coap/dns = 78/78/78` events with `42/42/42` attack labels, `mqtt_events=25` all `protocol='mqtt'`, 6 `E4-*` incident refs, `PRAGMA integrity_check=ok`. | `data/lab/live_traffic_20261128_154656.db` |

### Acceptance stress benchmark — verified on this machine

One harness runs six independently gated sections and writes `results/STRESS_BENCHMARK.md/.json`.
Command used for the accepted run (all gates PASS):
`& .\.venv\Scripts\python.exe src/evaluation/stress_benchmark.py --sections adapter,ollama,dataset,protocol,live,capture --ollama-requests 20 --dataset-rows 200 --live-injectors 5 --live-seconds 90 --capture-seconds 150`

| Section | Measured result | Evidence |
|---------|-----------------|----------|
| Adapter fault matrix | 7/7 fault scenarios handled, 0 uncaught exceptions, 11/11 bounded attempts, circuit opens/blocks/half-open probe recovers, 3/3 budget calls then fail-closed, 0 key leaks, 2 distinct A/B providers with stable assignment over 1000 keys | `results/STRESS_BENCHMARK.json`; `tests/test_stress_acceptance.py` |
| Ollama local | 20/20 valid JSON, 4/4 normalized tool calls, 0 fallbacks, 1,500 tokens, p50 2.78 s / p95 9.70 s / max 45.44 s | same JSON; real calls to `127.0.0.1:11434/v1` |
| CICIoT2023 sample | train 400 benign rows, test 61,400 rows (file-level split), hybrid F1 0.9793 / FPR 0.0600, rules F1 0.9789, 378.41 s | same JSON; this is a smaller repeat sample, not a replacement for the full `benchmark_ciciot_v1.md` |
| Protocol E4 | HTTP/CoAP/DNS recall 1.0, FPR 0.0, F1 1.0 and 5 rule hits each; 480 events/protocol (336 attack + 144 benign), 0 MQTT rows; dashboard counts and labels match the DB | `results/STRESS_BENCHMARK.json`; `src/evaluation/protocol_benchmark.py` |
| Live E2 | 5 injectors, exit 0, 494 events / 23 incidents in 165.29 s, 20/20 attack correlations matched, 0 duplicate incident chains, 13 policy DENY rows, all 23 incidents `mode=fallback`, `PRAGMA integrity_check=ok`, 0 error markers, detection→incident p50 2.29 s / p95 7.34 s | live DB `data/lab/live_traffic_20261128_154057.db`; `demo.ps1 -Live -ConcurrentInjectors 5 -StopAfterSeconds 90` |
| Capture E6 | exit 0, 2,195 packets, 0 outside endpoints, SHA-256 matched, metadata complete, dashboard read `source=pcap` with 2,195 packets (`same_traffic=true`) | pcap `data/lab/captures/cerberus_lab_20261128T134340Z.pcap`; same JSON |

**Bugs found by acceptance runs and fixed:**

1. The SSE endpoint called `IsolationRegistry.list_isolations()`, which performed an `UPDATE`
   (`expire_stale`) on every read. Under concurrent writers it raised
   `sqlite3.OperationalError: database is locked` inside the async generator, blocking `/api/health`.
   Reads are now read-only and SSE payload assembly runs via `run_in_threadpool`. Regression test:
   `tests/test_response.py::test_registry_reads_never_write_while_another_connection_holds_the_db`.
2. The first E6 run hit the 25 s worker-ready timeout while baseline fitting was still starting.
   The supervised wait is now 60 s; no normal operator path changed.
3. An un-drained supervised stop cut off the last correlated chains (18/20 in one run). `-StopAfterSeconds`
   now stops injectors first and allows one cooldown window for the worker to close the chains before
   shutdown. The accepted rerun was 20/20 with no DB errors.
4. The first six-section run failed in the dataset section with `numpy._core._exceptions._ArrayMemoryError`
   because the Ollama model was still resident after its section. `ollama_section()` now calls
   `_unload_ollama_models()` with `keep_alive=0` before returning; the accepted rerun passed all six gates.

Two pre-existing flaky tests were also made deterministic (clock boundary in the dashboard sparkline
test, seeded RNG in the climate-dropout test). Final full suite after all fixes:
`133 passed in 384.70s`.

Still not claimed: hosted-provider keyed calls, two-provider hosted A/B, any physical RF/CSI/SDR
measurement, and any attack outside the isolated lab. The dashboard release token is redacted from
benchmark logs before they are written to disk.

## Checkpoint 3-Extended — E5 Protocol Security Controls — ✅ IMPLEMENTED

Additive to E1, E2, E3, E4, and E6: no earlier MQTT row, detector, incident, or benchmark result was
rewritten. `-SecurityControls` requires `-Live`; plain `.\demo.ps1` and `.\demo.ps1 -Live` are
unchanged. All traffic is loopback-only.

| Item | Result | Evidence |
|------|--------|----------|
| MQTT TLS/mTLS listener | A second Mosquitto instance is generated on `127.0.0.1:8883` with `require_certificate true`, `use_identity_as_username true`, and a per-device ACL. The 1883 service is not used or modified; a gate asserts the generated config never mentions 1883. | `src/security/mqtt_tls.py`; `tests/test_security_controls.py::test_mqtt_tls_scenarios_when_tooling_present` |
| Lab certificates | CA, server, per-device client, and read-only observer certificates are generated locally under `data/lab/certs` (git-ignored) with the installed OpenSSL tooling. | `src/security/certs.py` |
| MQTT attack scenarios | Eight scenarios: authorized publish delivered, cross-device publish blocked, client-id impersonation blocked, `$SYS` publish blocked, retained poison blocked, no-certificate rejected, plaintext rejected, legacy listener untouched. Outcomes are observed by an independent TLS observer, not the attacker's ack. | live run `data/lab/live_traffic_20261204_042933.db`: `mqtt_port=8883`, `mqtt_scenarios=8`, zero failures |
| HTTP ingest guard | Loopback-only endpoint with bearer token and a sliding-window rate limit. Missing/wrong token `401`, malformed JSON `400`, unknown device `403`, burst `429` with `Retry-After`; only the four accepted requests become telemetry (`scenario='e5_http_ingest'`). | live DB: 4 `http_ingest` allowed rows, 5 non-telemetry rejections; `http_rejections_not_persisted_as_telemetry` gate |
| CoAP PSK | Modelled HMAC PSK with counter replay window; every result carries `on_wire_dtls=False`. No on-wire DTLS is claimed. | `src/security/coap_psk.py`; `coap_labelled_modelled_not_dtls` gate |
| Paired decisions | Every E5 denial is paired with a `defense/log_alert` `PolicyGate` verdict in `security_events`; `unpaired_denials=0`. | live DB: 22 events — mqtt_tls_mtls 3 denied, mqtt_acl 1 allowed + 4 denied, http 4 allowed + 2 denied + 1 rate-limited + 2 rejected, coap 1 allowed + 4 rejected |
| No privileged action | E5 never isolates. The gate requires every isolation created during the control window to be linked to a defense incident; E5 creates no incidents. | live run: `no_privileged_action_executed` passed with 12 defense-owned isolation rows in the DB |
| Live E5 run | `.\demo.ps1 -Live -SecurityControls -Adaptive -StopAfterSeconds 150 ...` completed with all control gates green. | `[security] gates 23/23 passed; events=22; mqtt_port=8883; mqtt_scenarios=8; failed=-` |

## Checkpoint 3-Extended — E7 Adversarial Adaptation — ✅ IMPLEMENTED

Additive to E1–E6. `-Adaptive` is opt-in, requires `-Live`, and is restricted to one chain
(`-ConcurrentInjectors` must stay 1). Rotation is deterministic; no model or network dependency is
involved.

| Item | Result | Evidence |
|------|--------|----------|
| Rotation logic | Fixed order `flood -> bloat -> rogue -> flood` on the same target, topic, correlation chain, and rate-limit bucket, triggered by an active victim isolation. | `src/live/adaptive.py`; `tests/test_adaptive_e7.py` |
| PolicyGate path | Every switch is authorised through `PolicyGate` (actor `attack`) before the next technique is injected; the verdict is stored with the adaptation row. | live DB: 10/10 `policy_verdict=ALLOW`, `outcome=reopened` |
| Same-chain reopen | The worker reopens an incident on the same correlation chain when the chain's adaptation sequence increases, recording `-adapt<n>` in the detection reference. | live DB incidents: base `live-fanout-E7-chain-esp32_temp_01-...`, then `-adapt1` … `-adapt10`, all `mitigated` |
| Dashboard read-back | `/api/adaptation` plus `overview.adaptation` and `health.adaptation_events`. | `src/dashboard/app.py`; `tests/test_adaptive_e7.py` |
| Live E7 run | 10 deterministic switches in one run, chain `E7-chain-esp32_temp_01`, sequences 1–10, no gap in the rotation order. | `data/lab/live_traffic_20261204_042933.db`: `adaptation_events=10`; `PRAGMA integrity_check=ok`; `mqtt_events=131`, `incidents=15`, `policy_audit=96` |

### Observed failures fixed during E5/E7

1. The first E5 gate implementation compared isolation row counts before/after its own run window.
   In live mode the defense worker can isolate concurrently, so a legitimate defense isolation failed
   the gate (`22/23`, `failed=no_privileged_action_executed`). The gate now requires every new
   isolation to be linked to a defense incident; E5 creates no incidents, so it cannot own one.
   Regression test:
   `tests/test_security_controls.py::test_concurrent_defense_isolation_does_not_fail_the_e5_gate`.
2. The live-stack MQTT clients used fixed client IDs. Two leftover subscriber processes from earlier
   killed runs kept reconnecting to the same broker session and consumed the messages meant for a
   new run; this made `tests/test_live_pipeline.py` report `3 >= 12` rows. Subscriber, seed publisher,
   continuous publisher, and injector client IDs are now PID-scoped, so a stale process cannot steal a
   new run's session. Regression test:
   `tests/test_live_pipeline.py::test_live_client_ids_are_pid_scoped`. Observed before the fix:
   22 orphan live-stack processes on the shared broker; after a clean run: 0 leftovers.
3. `Stop-LiveProcs` killed only the process returned by `Start-Process`. The venv launcher re-execs
   itself on this machine, so the real worker survived as a child. The launcher now walks the process
   tree depth-first, and `-Live` preflight stops any leftover `src.live.*` process from an earlier run.

### E5/E7 limits / not claimed

- CoAP PSK is modelled, not an on-wire DTLS session (`on_wire_dtls=False` everywhere).
- The MQTT control is a local Mosquitto listener with lab-generated certificates; no public CA,
  external broker, or real device certificate is involved.
- E7 is a deterministic technique rotation, not model-driven adversarial planning. It is a single
  chain by design; a rotate can happen while the victim is already isolated.
- An adaptation reopen requires new telemetry after the sequence increments. Detection windows
  without an attack correlation still appear as `unattributed:<device>` incidents and are not counted
  as E7 chain evidence.
- No hosted LLM key, physical device, RF/CSI/SDR measurement, or out-of-lab target is involved.
