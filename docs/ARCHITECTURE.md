# CERBERUS — Architecture

Simulation-only multi-layer IoT cyber defense: simulated MQTT and HTTP/CoAP/DNS telemetry,
rules + ML + device-fingerprint detection, provider-agnostic LLM agents with deterministic fallback,
policy-bounded automated response, lab transport controls, and a SOC dashboard with SSE.

No physical ESP32, RF, CSI, PHY-fingerprint, or SDR measurement is part of the current build. Every
attack target is inside the lab allowlist and every event is generated on loopback.

## Five-layer pipeline

```
+--------------------------------------------------------------+
|  PRESENTATION   SOC dashboard (FastAPI + SSE)                |
+--------------------------------------------------------------+
                          ^
+--------------------------------------------------------------+
|  RESPONSE       automatic, policy-bounded device isolation   |
+--------------------------------------------------------------+
                          ^
+--------------------------------------------------------------+
|  DEFENSE        LLM agent (any adapter provider): investigates,
|                 builds incident timeline, decides response,
|                 falls back to deterministic rules            |
+--------------------------------------------------------------+
                          ^
+--------------------------------------------------------------+
|  DETECTION      hybrid engine: rules + Isolation Forest +    |
|                 deviation baseline + device fingerprint,     |
|                 plus per-protocol HTTP/CoAP/DNS detectors    |
+--------------------------------------------------------------+
                          ^
+--------------------------------------------------------------+
|  ATTACK / TESTBED  LLM attack agent (any adapter provider) + |
|                    simulated devices, local Mosquitto,       |
|                    in-process protocol telemetry, loopback   |
|                    packet capture                            |
+--------------------------------------------------------------+
```

Isolation actions feed back into the testbed, changing what the attack layer sees next (closed loop).
In E7 the attacker keeps the same target and correlation chain but rotates technique after isolation.

## Data flow — current build

```
src/simulator/devices.py       DeviceProfile per device class:
        |                      topics, publish interval, payload size, MAC
        v
src/simulator/traffic_gen.py   jittered MQTT publishes -> local Mosquitto (127.0.0.1:1883)
        |                      or seed/live publisher in src/live/publisher.py
        v
src/live/subscriber.py         sole writer of mqtt_events (retained messages skipped)
        |
        +--> src/detection/features.py -> rules | ML | fingerprint | hybrid
        +--> src/agents/ (provider adapter; defense + attack roles)
        +--> src/policy/ (single authorization gate, append-only audit)
        +--> src/response/ (policy-bounded isolation) -> src/incidents/ -> src/dashboard/

src/ingest/protocols.py        E4 labelled HTTP/CoAP/DNS -> protocol_events (separate table)
src/security/*                 E5 mTLS MQTT listener, HTTP guard, modelled CoAP PSK
                               -> security_events + paired PolicyGate verdicts
src/live/adaptive.py           E7 technique rotation -> adaptation_events
src/capture/*                  E6 bounded loopback pcap + metadata -> /api/capture
```

`mqtt_events` remains MQTT-only. `protocol_events`, `security_events`, and `adaptation_events` are
additive tables; `total_events` still counts MQTT rows only.

## Invariants

1. **Policy gate.** Privileged actions (attack execution, incident opening, isolation, release,
   alert logging) route only through `src/policy/` — allowlist + scope + rate limit + audit.
   Execution primitives in `src/simulator/anomalies.py`, `src/response/registry.py` and
   `src/incidents/timeline.py` require an `ALLOW` decision, so there is no direct call path around
   the gate. E5 denials are recorded only through a `defense/log_alert` verdict.
2. **Agents propose, policy disposes.** LLM output is never executed directly.
3. **Deterministic fallback.** Missing keys, SDK failures, circuit-open, budget exhaustion, or
   provider errors degrade to rules-only behaviour and must not crash.
4. **UTC everywhere.** Every stored timestamp is ISO8601 UTC so dataset validation and lab data stay
   comparable.
5. **Simulation-only scope.** No physical device, RF/CSI/SDR measurement, or out-of-lab target.
   Lab MQTT/HTTP/CoAP/DNS events and all dashboard values are simulated.
6. **Evidence separation.** Observations, inference, and proposals are labelled separately in
   `docs/PROGRESS.md` and `results/`.

## Component status

| Layer | Status |
|-------|--------|
| Testbed / simulator | simulation-only; five device profiles, live MQTT stack, E4 protocol telemetry, E6 loopback capture |
| Detection | done (C2) — rules, Isolation Forest, deviation baseline, device fingerprint, hybrid, per-protocol detectors |
| Agents | done (E3) — provider adapter for OpenAI/Anthropic/Google/OpenRouter/Ollama plus legacy Groq/DeepSeek, deterministic fallback, mock-verified; hosted keys not configured |
| Response / policy | done (C3) — `PolicyGate` (allowlist, scope, rate limit, audit) + simulated isolation; E5 controls are lab transport enforcement |
| Presentation | done (C3/E1–E7) — FastAPI + SSE dashboard, security and adaptation read-back |

Task-level plan: `CERBERUS_WEEKLY_CHECKPOINTS_TASKS.md`. Extended plan: `docs/C3_EXTENDED_PLAN.md`.
Evidence: `docs/PROGRESS.md`, `results/STRESS_BENCHMARK.*`.
