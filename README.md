# CERBERUS — Autonomous Multi-Layer IoT Cyber Defense Platform

Graduation project — Faculty of Engineering, Electronics & Communications
Engineering, Damanhour University. Supervisor: Dr. Mai Shahin.

Simulation-only multi-layer IoT cyber defense demonstrator: simulated MQTT
telemetry, rules + ML + device fingerprint detection, LLM-driven attack/defense
agents with deterministic fallback, policy-bounded automated response, and a
SOC dashboard with SSE. No physical ESP32, RF, CSI, or SDR measurements are
claimed.

## Build status

| Checkpoint | Window | Scope | Status |
|---|---|---|---|
| C1 — Foundation & data pipeline | 16-22 Nov | simulator + storage + CICIoT2023 EDA | complete |
| C2 — Detection engine v1 + benchmark | 23-29 Nov | rules vs ML vs hybrid | complete |
| C3 — Agents + response + dashboard | 30 Nov - 6 Dec | closed loop on simulated traffic | complete (26 Nov) |
| C3-Extended E1 — Continuous simulated SOC | — | MQTT live stack + subscriber-owned DB + SSE dashboard | complete |
| C3-Extended E2 — Concurrent attacks | — | N=3/5 injectors, per-attack correlation, fan-out | complete |
| C3-Extended E3 — LLM provider adapter | — | OpenAI / Anthropic / Google / OpenRouter, retry + breaker + budget, fallback | complete (mock-verified; live keys pending) |
| C3-Extended E6 — Lab packet capture | — | loopback pcap + metadata + dashboard read-back | complete |
| C3-Extended E4 — Multi-protocol ingestion | — | labelled HTTP/CoAP/DNS events + per-protocol detectors | complete |
| C3-Extended E5 — Protocol security controls | — | loopback MQTT mTLS + ACLs, HTTP token/rate limit, modelled CoAP PSK | complete |
| C3-Extended E7 — Adversarial adaptation | — | deterministic technique rotation on the same incident chain | complete |
| C4 — Simulated testbed + lab dataset | 7-13 Dec | simulation-only scope; no physical hardware | not started |
| C5 — Closed loop on simulated testbed | 14-20 Dec | continuous demo + CIs | not started |
| C6 — Multi-protocol resilience (stretch) + final | 21-27 Dec | report only; no RF/SDR claims | not started |

## Repository layout

```
cerberus-core/
├── data/           datasets (git-ignored): raw / processed / lab
├── src/
│   ├── simulator/  simulated IoT traffic generation
│   ├── storage/    SQLite persistence layer
│   ├── detection/  rules + ML + fingerprinting + hybrid + E4 protocol features
│   ├── ingest/     E4 HTTP/CoAP/DNS lab parsers + deterministic generators
│   ├── agents/     provider adapter + defense/attack agents + fallback
│   ├── policy/     single authorization gate (no bypass paths)
│   ├── live/       E1/E2 MQTT stack + E4 protocol ingest + E7 adaptation (subscriber, publisher, injector, worker)
│   ├── security/   E5 lab certificates, mTLS/ACL listener, HTTP guard, modelled CoAP PSK, event pairing
│   ├── response/   automated, policy-bounded isolation
│   ├── incidents/  incident schema + timeline
│   ├── dashboard/  SOC-style presentation layer
│   ├── capture/    testbed packet-capture pipeline
│   ├── attacks/    protocol + RF attack implementations
│   ├── evaluation/ benchmark harness + statistical evaluation
│   └── notebooks/  exploratory EDA notebooks
├── firmware/       ESP32 sketches (endpoints + attacker)
├── tests/          pytest suite
├── docs/           architecture, progress, case study, final report
└── results/        numeric experiment reports (Markdown)
```

Every folder has its own `README.md` describing its scope and planned files.

## Quick start

```powershell
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
# install + start Mosquitto locally, then choose one launcher:
.\demo.ps1                              # C3: three closed-loop cycles
.\demo.ps1 -Live                        # E1: continuous simulated SOC, stop with Ctrl+C
.\demo.ps1 -Live -ConcurrentInjectors 3 # E2: three concurrent attacks
.\demo.ps1 -Live -ConcurrentInjectors 5 # E2: five concurrent attacks
.\demo.ps1 -Live -Capture             # E6: lab-only pcap + dashboard read-back
.\demo.ps1 -Live -ProtocolIngest      # E4: labelled HTTP/CoAP/DNS telemetry + detectors
.\demo.ps1 -Live -SecurityControls    # E5: mTLS MQTT + HTTP guard + modelled CoAP PSK
.\demo.ps1 -Live -Adaptive            # E7: attacker rotates technique on the same chain
```

`demo.ps1` is the only demo launcher. In `-Live` mode it checks the broker at
`127.0.0.1:1883`, creates a fresh `data/lab/live_traffic_<timestamp>.db`, then
starts:

1. `src.live.subscriber` — the only process that writes `mqtt_events`; retained
   messages are skipped so a fresh DB is not polluted by older runs.
2. `src.live.publisher` — benign MQTT seed plus continuous simulated traffic.
3. `src.live.injector` — policy-bounded flood/bloat/rogue attacks over MQTT only.
4. `src.live.worker` — baseline-fit + live rules, then `DefenseAgent -> PolicyGate`.
5. FastAPI dashboard + SSE on `http://127.0.0.1:8000`.

`-ConcurrentInjectors` keeps N=1 on the E1 path. Values 3 and 5 use `E2_SPECS`
with distinct MQTT client IDs, lab targets, topics, policy rate-limit buckets,
and a `correlation_id` per attack. The worker runs with `--fanout`, opening one
incident chain per correlated attack; `mqtt_events`, `policy_audit`, and
`incident_events` can be joined on that ID.

`.\demo.ps1 -Live -StopAfterSeconds <n>` is a supervised verification control;
it is not the normal operator path. Component logs are written to
`%TEMP%\cerberus_live_*.out.log`, and a one-line DB summary can be reproduced
with `python -m src.live.summary --db <path-to-live-db>`.

### E6 lab capture (opt-in)

`-Capture` requires `-Live`. It runs bounded `dumpcap` on loopback by default and
filters only `tcp/udp 1883` plus the dashboard port (`CERBERUS_PORT`). A
non-loopback interface needs `CERBERUS_CAPTURE_LAN_ISOLATED=1` as an explicit
user assertion that the interface is an isolated lab segment; no traffic is sent
outside the lab. Install Wireshark so `dumpcap.exe` and `tshark.exe` are
discoverable on PATH or under `C:\Program Files\Wireshark` (override with
`CERBERUS_CAPTURE_BIN_DIR`). Artifacts go to `data/lab/captures/` unless
`CERBERUS_CAPTURE_DIR` is set: a UTC-named `.pcap`, `.meta.json`, and `.meta.md`
with the interface, scope assertion, filter, SHA-256, and packet summary.

`GET /api/capture` and the dashboard capture card read statistics from that same
finalized pcap. Endpoints outside the lab allowlist (`127.0.0.0/8`, `::1/128` by
default, override with `CERBERUS_CAPTURE_LAB_NETS`) fail the capture gate.

### E4 protocol ingestion (opt-in)

`-ProtocolIngest` requires `-Live`; plain `.\demo.ps1` and `.\demo.ps1 -Live` keep their
existing behaviour. It writes deterministic, labelled local telemetry to a separate
`protocol_events` table: HTTP benign/credential-stuffing/request-flood, CoAP
benign/message-replay/resource-enumeration, and DNS benign/exfiltration/NXDOMAIN-flood.
`mqtt_events` is still written only by the MQTT subscriber.

Each protocol has its own feature set, rules, and fingerprint baseline. E4 incidents are
`medium` severity, log-only decisions through `PolicyGate`; E4 never isolates a device.
`GET /api/protocols` returns per-protocol counts and attack labels,
`GET /api/overview` adds the same object under `protocols`, and `/api/health` adds
`protocol_events`. The existing `total_events` KPI still counts MQTT rows only.

Reproduce the leakage-free protocol benchmark with
`& .\.venv\Scripts\python.exe -m src.evaluation.protocol_benchmark --db <path> --out <report>`.
It trains only on benign windows and hard-gates per-protocol recall, FPR, rule activity,
labelling, and zero MQTT writes. The same checks are included as the `protocol` section of
`src/evaluation/stress_benchmark.py`.

### E5 protocol security controls (opt-in)

`-SecurityControls` requires `-Live`. It starts a second, isolated Mosquitto listener on
`127.0.0.1:8883` with client-certificate authentication, CN-as-identity, and a per-device topic ACL,
plus a loopback HTTP ingest endpoint with a bearer token and sliding-window rate limit. The legacy
1883 broker is untouched. Lab certificates are generated under `data/lab/certs` (git-ignored).

```powershell
.\demo.ps1 -Live -SecurityControls
```

Eight MQTT scenarios are verified from an independent TLS observer: authorized publish delivered,
cross-device publish blocked, client-id impersonation blocked, `$SYS` publish blocked, retained
poison blocked, connection without a client certificate rejected, plaintext rejected, and a gate
that the generated broker config never binds 1883. HTTP token/body/device/burst failures return
`401/400/403/429` and are never persisted as telemetry; only accepted requests are written to
`protocol_events` with `scenario='e5_http_ingest'`. CoAP PSK is modelled and labelled
`on_wire_dtls=False` — this is not an on-wire DTLS session.

Every denial is paired with a `defense/log_alert` `PolicyGate` verdict in the `security_events`
table, and E5 never creates an isolation: the gate requires every isolation created during the
control window to be attached to a defense incident. `GET /api/security` exposes the summary and
events; `/api/overview.security` and `/api/health.security_events` add the same data.

### E7 adversarial adaptation (opt-in)

`-Adaptive` requires `-Live` and runs a single chain. When the defense isolates the victim, the
injector keeps the same target, topic, correlation chain, and rate-limit bucket and switches
technique in a fixed order (`flood -> bloat -> rogue -> flood`). Every switch is authorised through
`PolicyGate` and recorded in `adaptation_events`; the worker reopens a new incident on the same chain
with an `-adapt<n>` detection reference when the chain's adaptation sequence increases.

```powershell
.\demo.ps1 -Live -Adaptive
```

`GET /api/adaptation` returns the rotation summary and events; `/api/overview.adaptation` and
`/api/health.adaptation_events` add the same data. This is deterministic technique rotation, not
model-driven planning.

## LLM provider configuration (E3)

No key is required to run the demo: with no key the agents use deterministic fallback.
Keys belong in environment variables or a secret store, never in the repository.

```powershell
# choose a provider per role (legacy defaults: groq for defense, deepseek for attack)
$env:CERBERUS_DEFENSE_PROVIDER = "openai"      # openai | anthropic | google | openrouter | ollama | groq
$env:CERBERUS_ATTACK_PROVIDER  = "anthropic"
$env:OPENAI_API_KEY = "..."
$env:ANTHROPIC_API_KEY = "..."
```

A local Ollama server needs no key; select it explicitly:

```powershell
$env:CERBERUS_DEFENSE_PROVIDER = "ollama"
$env:CERBERUS_ATTACK_PROVIDER  = "ollama"
$env:CERBERUS_OLLAMA_MODEL = "qwen3-vl:4b-instruct"
```

Ollama is reached at `http://127.0.0.1:11434/v1` through its OpenAI-compatible
endpoint. `/api/health` reports `mode=live` when it is *configured*, not when the
server is reachable; the adapter still fails closed to fallback if Ollama is down.

Optional controls: `CERBERUS_<PROVIDER>_MODEL`, `CERBERUS_LLM_TIMEOUT_S`,
`CERBERUS_LLM_MAX_ATTEMPTS`, `CERBERUS_LLM_RETRY_BASE_S`,
`CERBERUS_LLM_CIRCUIT_FAILURES`, `CERBERUS_LLM_CIRCUIT_COOLDOWN_S`,
`CERBERUS_LLM_MAX_CALLS`, `CERBERUS_LLM_MAX_ESTIMATED_USD`,
`CERBERUS_LLM_USD_PER_1K_TOKENS`, and `CERBERUS_LLM_AB_PROVIDERS` for A/B
assignment. Every incident records an `llm_mode` event with the chosen mode,
provider, and model; `/api/health` reports `providers.roles` plus the legacy
`llm_mode` fields.

Default model IDs are placeholders. No live provider call or A/B comparison has
been performed, so no provider is claimed as verified working.

## Weekly plan and tasks

See `docs/CERBERUS_WEEKLY_CHECKPOINTS_TASKS.md` (53 tasks across 6 checkpoints,
critical path: C1-T05 -> C2-T07 -> C3-T08 -> C5-T01).

`demo.ps1` is the only demo launcher. It binds the dashboard to `127.0.0.1`,
uses `CERBERUS_PORT` if set (default 8000), and generates a
`CERBERUS_DASHBOARD_TOKEN` printed at startup. The release button asks for this
token once and caches it in `sessionStorage`.
