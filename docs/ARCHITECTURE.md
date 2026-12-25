# Architecture Overview

HIDDEN CORE is designed as a separately deployed control plane, not a hidden privileged mechanism inside the workloads it protects.

## Logical layers

1. **Workloads:** applications, APIs, agents, LLM integrations, RAG pipelines, and document platforms.
2. **Control API:** authenticated entry point receiving proposed operations and verified identity assertions.
3. **Policy decision point (PDP):** deterministic evaluation of subject, action, resource, and trusted attributes.
4. **Policy enforcement points (PEPs):** workload gateways/connectors that enforce decisions.
5. **Evidence plane:** append-only audit events, integrity verification, alert routing, and external retention.
6. **Recovery plane:** checkpoint metadata and application-specific compensating actions.

## Trust boundaries

Treat prompts, model output, retrieved document text, and agent-supplied context as untrusted. Authenticate service identities independently of request-body claims. Enforce authorization at the resource-owning system as well as at gateways. Keep policy administration separate from runtime identities. Workloads must not disable or impersonate the control plane.

## Request lifecycle

1. A workload proposes an operation.
2. A trusted adapter authenticates the workload and supplies verified identity attributes.
3. The PDP evaluates explicit policy; unmatched operations are denied.
4. The PEP enforces the decision and records the outcome.
5. Sensitive operations can require human approval and a compensating plan.

The current prototype implements only local policy evaluation and in-memory audit. Authenticated PEPs, durable policies, external identity, and production enforcement are not implemented.
