---
name: switch
description: Prepare a policy-aware model/provider/resource failover with health and compatibility checks.
---

# Switch skill

Resolve the requested source and target. Validate configured credentials by reference only, provider adapter availability, region, quality, latency, quota and HC-RESILIENCE health. Consult HC-RISK and policy. Produce an explainable recommendation and rollback plan. Do not extract credentials or send business payloads during preflight. Do not perform live switching unless a supported adapter and trusted enforcement/orchestration boundary exist and the user explicitly authorizes it. Otherwise return a dry-run only.
