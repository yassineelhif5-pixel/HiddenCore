# Security policy

## Reporting a vulnerability

Do not publish exploitable details in a public issue. Use GitHub private vulnerability reporting if enabled, or contact the repository owner privately. Include the affected commit, impact, prerequisites and a safe reproduction. Never include credentials, customer data or production payloads.

## Supported security boundary today

HIDDEN CORE is an experimental prototype:
- Docker Compose exposes FastAPI only through the Caddy HTTPS gateway on port 8443. The operator must supply a trusted CA certificate chain and matching private key.
- Caddy Basic Authentication protects the gateway. The API separately requires `HC_API_TOKEN`; administrative endpoints require `HC_ADMIN_TOKEN`; explicitly identified agents require unique provisioned tokens.
- `/health` is intentionally unauthenticated for container health checks.
- Request and event metadata are bounded in several in-process stores. These stores are not durable and do not coordinate across workers or replicas.
- HIDDEN CORE is metadata-only. It does not inspect prompts, documents, RAG results, database rows or business payloads.
- A risk or resilience recommendation is not an enforced block or failover. A trusted Policy Enforcement Point (PEP) must enforce it at the protected operation boundary.

## Not yet implemented

The following are design targets or production requirements, not active guarantees:
- OIDC, MFA, per-user RBAC and tenant isolation.
- mTLS workload identity, Ed25519 signed request envelopes, distributed nonce/replay protection and HC-TRIAD independent verification. An initial HMAC workload-signing protocol exists, but its replay state is process-local and its shared secrets are not certificate-bound.
- Complete production PEP rollout at every protected resource and outbound AI-provider egress boundary. A reusable callback PEP and signed decision API now exist, but an authorization request alone does not enforce another application's side effect.
- Durable audit/risk/telemetry storage, immutable signed audit checkpoints and distributed rate limiting.
- Live LLM provider adapters, database adapters, automated model failover and provider health probes.
- Automated certificate issuance/renewal and secret-manager integration for `secret://` references.

## Deployment requirements

- Never commit `.env`, API keys, passwords, TLS private keys, or customer data.
- Use independent high-entropy values for gateway, admin, API and agent credentials.
- Keep the API container on a private network. Do not publish port 8000 or bypass the gateway in shared environments.
- Restrict inbound port 8443 to approved networks and rotate credentials after suspected exposure.
- Use private, TLS-protected Redis where configured. Protect settings volumes and backups.
- Treat risk, telemetry and alert input as untrusted until supplied by a trusted workload adapter.
- Do not use this prototype as the sole control for high-impact production actions.

Passing CI, dependency audit, Bandit and CodeQL does not constitute a penetration test, security certification or production-readiness approval.
