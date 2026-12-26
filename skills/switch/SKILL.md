---
name: switch
description: Prepare a policy-aware model/provider/resource failover with health and compatibility checks.
---

# Switch skill

Resolve the requested source and target. Validate configured credentials by reference only, provider adapter availability, region, quality, latency, quota and HC-RESILIENCE health. Consult HC-RISK and policy. Produce an explainable recommendation and rollback plan. Do not extract credentials or send business payloads during preflight. Do not perform live switching unless a supported adapter and trusted enforcement/orchestration boundary exist and the user explicitly authorizes it. Otherwise return a dry-run only.

## Runtime integration

- API: `POST /v1/skills/switch/preflight`
- MCP tool: `switch_preflight`
- The target must be an optimizer candidate and the resource must exactly match `model:{target_model_id}`.
- The request must include matching `model.switch` risk metadata.
- Credential references are restricted to `env:NAME`; the runtime only checks whether the variable exists and never returns its value.
- A recent, healthy resource sample, explicit allow policy, acceptable risk and optimizer preference are required for a passing preflight.
- No live provider adapter is registered in this prototype. The result may recommend `switch_candidate` if preflight checks pass, but always reports the missing adapter as an execution blocker and remains `recommendation_only`, with `executed=false` and `ready_for_execution=false`.
- A recommendation is not a switch. Never change a live route, provider or credential through this skill.
