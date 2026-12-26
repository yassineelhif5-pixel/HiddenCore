# Implementation status

This document describes the intended deployment and security architecture. It is **not a statement that all controls are implemented**. The current prototype implements a Caddy HTTPS/Basic Auth gateway, shared bearer-token checks, an initial Ed25519 V2 workload-request signature path and a shared replay-store abstraction. Redis-backed atomic replay protection is cross-worker/cross-replica only when every instance is configured with the same TLS-protected `HC_REDIS_URL`; the default memory fallback is process-local. Automated mTLS certificate issuance/renewal, separately deployed HC-TRIAD verification, OIDC/MFA, tenant isolation, durable audit storage and production-wide PEP enforcement remain incomplete. An optional mTLS gateway profile validates workload certificates against an operator-provided CA and pins leaf-certificate fingerprints to agent IDs; bearer credentials remain required. The repository now includes an initial HC-TRIAD cryptographic library for A/B proofs, signed PDP decisions and C attestations. Ed25519-signed PEP decisions are now available as an opt-in primitive; downstream key-ID registry distribution and revocation remain operational responsibilities. See [SECURITY.md](../SECURITY.md) and [ROADMAP.md](ROADMAP.md) for the current readiness gap.

# HIDDEN CORE Deployment and API Exposure Model

## Design objective

HIDDEN CORE runs as a separately deployed security control plane, outside the application and AI workload trust boundary. It must remain independently administered and must not require production write access merely to observe, assess risk, or audit.

Two supported target topologies are defined: customer-managed private deployment and managed cloud deployment. Both use the same identity, cryptographic, policy, and audit contracts.

## Mode A — Dedicated private machine

Deploy HIDDEN CORE on a dedicated hardened VM or physical host in a security network segment:
- Separate OS identity, administrators, patching lifecycle, and deployment pipeline from protected workloads.
- Dedicated private subnet; no direct public inbound exposure.
- Workloads connect through an outbound-initiated connector or private network path.
- Collector credentials are read-only and resource-scoped.
- Read-only database roles, read-only cloud roles, and read-only document-platform scopes are used wherever possible.
- Host firewall permits only explicitly approved sources and destinations.
- Secrets and private keys are obtained at runtime from a KMS/HSM or secrets manager; never baked into images or source control.
- Administrative access uses a bastion, MFA, short-lived privileged sessions, and a separately audited break-glass process.

## Mode B — Managed cloud deployment

Deploy HIDDEN CORE into a dedicated cloud account/subscription/project:
- Isolated VPC/VNet and private subnets, with private endpoints/private link where supported.
- Separate production and non-production environments and separate key hierarchies.
- Workload identity federation or short-lived certificates instead of static shared API keys.
- Managed KMS/HSM, managed secrets store, immutable audit archive, and centralized security monitoring.
- Kubernetes is optional; a hardened VM or managed container service is also valid. Avoid introducing Kubernetes unless scale or operations justify it.
- Public ingress is disabled by default. If external access is necessary, terminate TLS at a hardened API gateway/WAF and require mTLS plus signed requests.

## Read-only collection versus enforcement

Read-only is the default permission model for HIDDEN CORE collectors. It allows inventory, telemetry, configuration inspection, risk analysis, and audit collection without changing production resources.

Important distinction: a read-only observer cannot itself stop a production action. To enforce a deny decision, deploy a small Policy Enforcement Point (PEP) at the workload/API/resource boundary. The PEP receives a short-lived, signed decision or attestation from HIDDEN CORE and applies it before the side effect. Its permission must be narrowly scoped to the specific enforcement operation (for example, deny/hold a request), not general administrative access. Where no PEP exists, HIDDEN CORE reports and alerts but does not claim to block.

## API exposure: cryptographic identity, not encrypted strings alone

Encryption protects confidentiality; it does not, by itself, prove who sent a request or prevent replay. The API contract therefore combines:
1. TLS 1.3 and mutual TLS with short-lived client certificates.
2. A signed request envelope (Ed25519) containing method, path, body digest, workload identity, timestamp, expiry, nonce, key ID, and previous chain hash.
3. Independent certificate and signature validation through HC-TRIAD.
4. Replay prevention using a durable, atomic nonce store and strict timestamp/expiry checks.
5. Authorization by the policy decision point and a resource-scoped identity.
6. Rate limiting, request-size limits, schema validation, and security event logging.
7. Optional AES-256-GCM payload encryption for sensitive data that must remain confidential beyond the TLS termination boundary.

Do not expose an API protected only by a static API key, encrypted password string, URL token, or obfuscated endpoint. Do not put secrets in query strings, browser JavaScript, logs, or source code. If an API must be internet-reachable, use a gateway/WAF, mTLS where client support permits, signed requests, strong rate limits, DDoS protection, and an explicit allowlist or private access path.

## Three-identity request flow

1. A workload connector authenticates as Identity A and sends a signed, fresh request.
2. HIDDEN CORE evaluates risk and policy using verified metadata.
3. Identity B approves high-risk/sensitive operations when required by policy.
4. Identity C independently verifies signatures, certificate status, freshness, chain continuity, approval binding, and policy version.
5. HIDDEN CORE returns a short-lived signed decision bound to the exact request digest.
6. The PEP at the resource boundary verifies the decision and applies allow/deny/hold. A decision cannot be reused for another request.

The monitoring connector and enforcement PEP are separate identities. A compromised collector must not gain enforcement or administrative privileges.

## Network and data flow

- Prefer outbound-only connections from workload connectors to HIDDEN CORE.
- Separate management, telemetry, decision, and audit channels where practical.
- Keep the dashboard on a management network; never expose it as a public unauthenticated endpoint.
- Minimize collected content: favor metadata, hashes, event identifiers, and policy outcomes over copying full production documents or prompts.
- Encrypt data in transit and at rest; restrict retention and export.
- Send audit checkpoints to a separate immutable/WORM destination.

## Operational requirements before production

- Implement and test mTLS certificate issuance, rotation, expiry, and revocation.
- Implement Ed25519 signed request/decision envelopes and canonical serialization.
- Implement persistent nonce/replay protection and durable audit/risk storage.
- Integrate KMS/HSM and secret rotation.
- Add OIDC/WebAuthn for operator identity and independent verifier isolation.
- Add authenticated API middleware, tenant/resource scopes, rate limiting, and secure dashboard access.
- Implement PEP adapters and prove deny/hold behavior with integration tests.
- Threat-model the deployment, run penetration tests, backup/restore drills, and fail-closed tests.
- Document data flows, permissions, operational ownership, incident response, and recovery.

## Prototype status

The current repository is an experimental FastAPI prototype. Telemetry and risk history remain process-local. Workload requests support HMAC-SHA256 and an initial Ed25519 V2 signature path, but both still require the per-agent bearer credential. Replay and permit consumption use Redis atomic operations only when `HC_REDIS_URL` is configured; otherwise they fall back to process-local memory. PEP decision permits remain HMAC-signed. mTLS certificate lifecycle, OIDC/MFA, Ed25519 decision signatures, HC-TRIAD verification, durable audit storage and production-wide PEP enforcement are not implemented. Do not expose the current prototype directly to the public internet or treat its read-only design documentation as an implemented security boundary.


## API authentication baseline

The prototype now requires a dedicated `HC_API_TOKEN` bearer token for every `/v1/*` endpoint except `/v1/admin/*`; administration endpoints require the separate `HC_ADMIN_TOKEN`. Missing configuration fails closed (HTTP 503), and invalid credentials return HTTP 401. Keep both tokens unique, high entropy, injected from a secret manager, and restricted to private network access. This shared-token baseline is not a replacement for the target HC-TRIAD design: production still requires workload-specific mTLS identities, signed request envelopes, replay protection, resource-scoped authorization, tenant isolation, and a trusted PEP.
