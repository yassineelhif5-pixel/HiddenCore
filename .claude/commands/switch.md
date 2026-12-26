---
description: Prepare a safe model/provider or resource failover with policy, health and compatibility preflight.
---

# /switch — Controlled switch planning

Treat this command as a controlled failover workflow, not an unconditional live switch.

1. Identify the source and requested target (model/provider/resource/agent).
2. Check that the target is configured by the operator; never discover, extract or fabricate credentials.
3. Check provider adapter availability, region/residency constraints, quality floor, latency budget, quota and HC-RESILIENCE health.
4. Run the HC-OPTIMIZER recommendation where model cost/quality is relevant.
5. Check HC-RISK and policy constraints before proposing the transition.
6. Present the reason, expected impact, fallback and rollback path.
7. Do not activate a live switch unless a real adapter and trusted PEP/orchestrator exist and the user explicitly authorizes that operation. If no adapter exists, return a dry-run plan and state that execution is unsupported.
8. Never route business payloads to a new provider as part of preflight. Use technical metadata only.
