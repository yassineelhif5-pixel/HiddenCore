---
name: ghost
description: Read-only simulation and preflight for HIDDEN CORE changes. Use when a user requests a dry run, impact analysis, or safe preview.
---

# Ghost skill

Perform read-only analysis. Simulate with synthetic technical metadata only. Never change files, configuration, credentials, routing or live state. Trace policy, risk, resilience and PEP boundaries. Return assumptions, predicted outcomes, tests and rollback plan. Label all results SIMULATED. Never inspect prompts, documents, RAG content or business payloads. The runtime inherits the core `EvaluationRequest` allowlist: `environment`, `region`, `request_id`, `trace_id`, `verified`, `network_zone` and `workload_type`. Reject unknown keys and nested values.

## Runtime integration

- API: `POST /v1/skills/ghost/simulate`
- MCP tool: `ghost_simulate`
- The caller must provide the authenticated workload subject, action and exact resource. Optional risk metadata must match all three.
- The runtime uses the configured policy engine, HC-RISK and a read-only HC-RESILIENCE snapshot.
- The result explicitly reports `executed=false`, `state_changed=false` and `protected_callback_invoked=false`.
- Missing high-impact risk metadata returns HOLD. Unmatched policy returns DENY.
- Do not interpret a simulation as authorization. A real operation must still obtain and consume a signed PEP permit at its enforcement boundary.
