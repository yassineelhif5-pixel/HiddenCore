# Architecture Overview

HIDDEN CORE is designed as a separately deployed control plane, not a hidden privileged mechanism inside the workloads it protects.

## Logical layers

1. **Workloads:** applications, APIs, agents, LLM integrations, RAG pipelines, and document platforms.
2. **Control API:** authenticated entry point receiving proposed operations and verified identity assertions.
3. **HC-RISK engine:** deterministic, explainable pre-execution risk scoring across data sensitivity, privilege, action criticality, external exposure, irreversibility, bulk impact, anomaly signals, and request rate.
4. **Policy decision point (PDP):** deterministic evaluation of subject, action, resource, and trusted attributes.
5. **Policy enforcement points (PEPs):** workload gateways/connectors that enforce allow, deny, approval, or risk-based hold decisions.
6. **Evidence plane:** append-only audit events, integrity verification, alert routing, and external retention.
7. **Recovery plane:** checkpoint metadata and application-specific compensating actions.

## Risk model

HC-RISK returns a score from 0 to 100, a level, a list of contributing factors, and a recommended action:
- 0–24: low / allow
- 25–49: medium / monitor
- 50–74: high / require approval
- 75–100: critical / block

The model is deliberately explainable and deterministic. It is a prioritization signal, not a probability of attack, proof of malicious intent, or a substitute for authorization. Thresholds and weights require calibration against the protected environment. Risk attributes such as data classification, privilege and destination must be supplied by trusted adapters; model-generated claims are not trusted evidence.

A recommendation only becomes a real block when a trusted enforcement point applies it before the side effect. The current prototype exposes an assessment API and dashboard history; it does not yet automatically intercept every action or enforce risk recommendations in external systems.

## Trust boundaries

Treat prompts, model output, retrieved document text, and agent-supplied context as untrusted. Authenticate service identities independently of request-body claims. Enforce authorization at the resource-owning system as well as at gateways. Keep policy administration separate from runtime identities. Workloads must not disable or impersonate the control plane.

## Request lifecycle

1. A workload proposes an operation.
2. A trusted adapter authenticates the workload and supplies verified identity and risk attributes.
3. HC-RISK scores the proposed operation and explains contributing factors.
4. The PDP evaluates explicit policy; unmatched operations are denied.
5. The PEP enforces the decision and any approval/hold requirement, then records the outcome.
6. Sensitive operations can require human approval and a compensating plan.

The current prototype implements local policy evaluation, an explainable risk assessment API, signed workload requests, a signed decision API and a reusable callback PEP. Telemetry/audit and policy state remain in-memory; durable risk history, mTLS certificate identity, independent HC-TRIAD verification and production enforcement at external resource boundaries are not implemented.

## Three-identity security protocol

Sensitive operations are designed to use HC-TRIAD: Identity A authenticates the workload and signs a canonical, hash-chained request; Identity B provides a separate human/service approval where policy requires it; Identity C independently verifies signatures, certificate status, freshness, chain continuity, policy version, and risk decision. A trusted PEP executes only after a valid verifier attestation and an ALLOW policy decision. Unknown or failed checks deny by default. This is a documented, auditable control—not a hidden account or bypass.

Cryptographic baseline: TLS 1.3 with mTLS, Ed25519 signatures with separate keys, AES-256-GCM for authenticated encryption, HKDF-SHA-256 for context-separated key derivation, Argon2id for password hashing through an identity provider, and SHA-256 hash chaining with signed checkpoints in immutable storage. Keys belong in KMS/HSM; secrets never belong in source control or logs. See [HC-TRIAD Security Protocol](HC_TRIAD_SECURITY_PROTOCOL.md) for the complete algorithm, operational rules, and implementation gaps.

HC-TRIAD is currently a target design, not an implemented production authentication system. The existing prototype does not yet provide certificate lifecycle management, KMS/HSM integration, persistent anti-replay storage, independent verifier deployment, or enforced PEP integration.

## Deployment and API trust boundary

HIDDEN CORE is deployed independently on a dedicated private machine or in an isolated cloud account/subscription/project. Monitoring connectors use read-only, resource-scoped identities by default. Active blocking is delegated to a narrowly scoped PEP at the protected resource boundary; read-only monitoring alone cannot block a production operation.

API access uses TLS 1.3/mTLS, short-lived client certificates, Ed25519-signed request envelopes, expiry and nonce replay protection, independent HC-TRIAD verification, and resource-scoped authorization. Encryption alone is not authentication. Public unauthenticated API exposure and static shared API keys are prohibited by the target design.

See [Deployment Security Model](DEPLOYMENT_SECURITY_MODEL.md) for private/cloud topologies, network rules, read-only collection, API exposure, and production readiness criteria.
