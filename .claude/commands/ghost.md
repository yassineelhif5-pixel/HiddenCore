---
description: Run HIDDEN CORE in read-only ghost/dry-run mode. Analyze a proposed change without applying side effects.
---

# /ghost — Safe simulation

Operate in read-only mode. Do not write files, change configuration, deploy, call external services, switch providers, revoke credentials, or execute user workloads.

1. Inspect the requested operation and relevant HIDDEN CORE modules.
2. Trace the expected control path: identity, policy, risk, resilience, telemetry and PEP boundary.
3. Identify missing inputs and explicitly label assumptions.
4. Return a proposed execution plan, expected API calls, risk score inputs, rollback considerations and tests.
5. If asked to simulate an operation, use synthetic technical metadata only. Never request or inspect prompts, documents, RAG results, database rows or business payloads.
6. Mark every result as SIMULATED; do not claim that a control was enforced.

Exit ghost mode only when the user explicitly invokes a non-ghost command.
