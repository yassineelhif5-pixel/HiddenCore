# HIDDEN CORE — Product roadmap and remaining work

Status reflects the code in this repository, not a production deployment or security certification.

## 0.1 — Core policy foundation

- [x] FastAPI service skeleton and container packaging.
- [x] Deterministic policy evaluation with default-deny for unmatched operations.
- [x] Initial hash-chain audit demonstration.
- [x] Unit and API tests.

## 0.2 — HC-TRACE and Security Control Center

- [x] Browser dashboard and synthetic demo mode.
- [x] Runtime event ingestion and aggregate token/cost counters.
- [x] Potential policy-bypass correlation from decision and enforcement metadata.
- [x] Bounded in-process telemetry and risk histories.
- [x] Bounded in-memory audit chain with retained verification anchor.
- [x] Optional durable SQLite audit chain with serialized writes and integrity verification.
- [x] Optional durable SQLite telemetry and risk history with bounded retention.
- [ ] Signed audit checkpoints and immutable/WORM export.
- [ ] Tenant, agent and model-level usage breakdowns.
- [ ] Independent durable database adapter for multi-node deployments.

## 0.3 — HC-RISK and HC-GUARD

- [x] Explainable deterministic risk scoring (0–100).
- [x] Sensitivity, privilege, action, external destination and irreversibility factors.
- [x] Risk history and summary APIs.
- [ ] Calibrate weights and thresholds against representative workload baselines.
- [ ] Versioned policy schema, policy administration and tenant-specific scopes.
- [ ] Trusted adapter attestations for every risk input.
- [x] Initial PEP library: DENY/HOLD do not invoke protected callback; ALLOW invokes after evaluation.
- [ ] Human approval workflow and production PEP integration at every protected resource and egress boundary.

## 0.4 — ShieldHiddenCore and API perimeter

- [x] HTTPS Caddy gateway configuration and operator-supplied trusted certificate support.
- [x] Separate gateway, API and administrator bearer credentials.
- [x] Per-agent credential allowlist and quarantine.
- [x] Request method, header, path and declared content-length checks.
- [x] Bounded in-process rate-limit identity state.
- [x] Security response headers and private static-asset browser caching.
- [ ] OIDC/MFA, per-user RBAC and tenant isolation.
- [x] Initial HMAC-signed workload request identity, timestamp checks and per-agent nonce replay rejection (shared Redis store when configured; process-local memory fallback).
- [x] Short-lived, exact-scope signed permits and reusable PEP callback enforcement.
- [x] Optional mTLS gateway validation and per-agent leaf-certificate fingerprint binding (bearer token retained).
- [ ] Automated certificate issuance/renewal, CA lifecycle and distributed revocation.
- [x] HMAC-signed request envelopes and timestamp validation.
- [x] Shared atomic replay-store abstraction; Redis SET NX EX for cross-worker nonce and permit consumption when HC_REDIS_URL is configured.
- [x] Initial Ed25519 V2 workload request signatures with key IDs and server-side public-key registry.
- [x] Initial Ed25519-signed decision permits with separate issuer private key and downstream public-key verification primitive.
- [x] Initial HC-TRIAD A/B Ed25519 proof validation, C-signed short-lived attestation and PEP-side attestation verification primitive.
- [x] Initial versioned HC-TRIAD public-key trust snapshot with key validity windows and revocation timestamps.
- [ ] Separately deployed HC-TRIAD verifier service, mTLS/certificate lifecycle, managed trust administration and distributed revocation.
- [x] Optional fail-closed binding of HC-TRIAD C attestations to signed Ed25519 PEP permits, including independent verification of the signed PDP decision.
- [ ] Enable mandatory HC-TRIAD enforcement at real resource and LLM egress boundaries; deploy the independent verifier and trust infrastructure.
- [ ] Distributed rate limiting and gateway/WAF integration.
- [ ] Browser session cookies, CSRF protections and per-user audit attribution.

## 0.5 — Integrations and operational modules

- [x] HC-SHARED-CACHE: bounded memory cache and optional Redis backend.
- [x] HC-ALERT: deduplicated alert journal, HTTPS webhook bridge and SMTP delivery.
- [x] HC-DATA: allowlisted technical metadata registration and ingestion.
- [x] HC-OPTIMIZER: cost/quality/latency/region recommendation engine.
- [x] HC-MCP: optional stdio tools for risk, telemetry, recommendations and alerts.
- [ ] Durable alert outbox, retries, dead-letter queue and background delivery worker (implementation under CI validation).
- [ ] Real read-only source connectors and per-source workload identity.
- [ ] Production Redis/TLS HA, monitoring and managed secret-store integration.
- [ ] Full integration tests against controlled provider and database test environments.

## 0.6 — HC-RESILIENCE and HC-FREEPOOL

- [x] Rolling error/retry/queue analysis and median/MAD latency outlier detection.
- [x] EWMA latency trend and confidence floor.
- [x] CLOSED/OPEN/HALF-OPEN circuit breaker with recovery hysteresis.
- [x] Bounded per-entity resilience state.
- [x] Public OpenRouter free-model catalogue discovery every 30 minutes.
- [ ] Shared distributed resilience state and leader election for multi-worker refresh.
- [ ] Provider-specific live inference probes, quota and availability checks.
- [ ] Implement provider adapters and a real failover orchestrator.
- [ ] Enforce switch/hold decisions at a trusted PEP; add rollback and canary controls.

## 0.7 — Agent skills

- [x] `/ghost` read-only simulation skill.
- [x] `/switch` policy-aware failover preflight skill.
- [x] Integrate `/ghost` and `/switch` with live policy, risk and read-only resilience APIs.
- [x] Add authenticated API and MCP tools with dry-run tests and host installation guidance.
- [ ] Bridge remote MCP hosts to the API's live policy/health state; add external host compatibility tests.
- [ ] Add real provider adapters, trusted live-switch orchestration, canary and rollback enforcement.

## 0.8 — HIDDEN ROUTE and intelligent adaptation

- [x] User-defined routing rules with priority, technical triggers and atomic persistence.
- [x] API anomaly, latency, risk, content verification, agent health and language mismatch signals.
- [x] Authenticated route evaluation through the shared PEP; user rules cannot override DENY/HOLD.
- [x] Admin UI to create, enable, disable and remove route rules.
- [x] Safe retry/fallback/quarantine/schema-normalization recommendations with no side effects.
- [x] Language mismatch detection and translation planning between agent communication endpoints.
- [x] Automatic post-response observation of authenticated API 5xx/429 responses and user-configured latency breaches, with bounded admin event journal.
- [ ] Live retry/fallback/quarantine/schema adapters with idempotency, approval, canary and rollback.
- [x] Optional DeepL translation adapter behind explicit feature and data-egress opt-in, route-plan validation and separate PEP.
- [ ] Trusted source provenance for route signals and distributed route-rule storage/audit.

## 0.9 — HC-INTEGRITY, HC-RECOVERY and HC-TRIAD

- [x] Architecture and protocol design documentation.
- [ ] Signed artifact manifest verification.
- [ ] Configuration drift detection.
- [ ] Durable checkpoints and recovery orchestration.
- [ ] Compensating actions for non-transactional workflows.
- [x] Initial HC-TRIAD cryptographic library with A/B Ed25519 proofs, signed PDP decisions and C attestations.
- [ ] Separately deploy Identity C verifier and enforce attestation at all resource and LLM egress PEPs.

## Production-readiness gate

Do not call the product production-ready until all of the following are completed and independently verified:

1. OIDC/MFA, workload identity, tenant isolation and least-privilege authorization.
2. A real PEP at every protected action and outbound AI-provider data-egress boundary.
3. Durable, tamper-evident audit storage and distributed coordination.
4. Implemented provider/database adapters, health probes and tested failover.
5. Threat modelling, penetration testing, abuse/rate-limit testing and incident-response runbooks.
6. Certificate/secret lifecycle, backup/restore, monitoring, SLOs and disaster-recovery tests.

CI success proves only that the configured automated checks passed for the tested commit. It is not a security certification or production-readiness approval.
