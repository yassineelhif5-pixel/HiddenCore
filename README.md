# HIDDEN CORE

**Independent Security, Risk & Control Architecture**

HIDDEN CORE is an experimental independent control plane for AI-assisted workflows. It evaluates proposed operations, applies deterministic policy decisions, calculates explainable risk scores, records telemetry, and supports security monitoring.

> The intelligence executes. The Hidden Core evaluates, controls and protects.

## Security Control Center

The browser dashboard at `/` includes:
- Runtime activity and allow/deny monitoring
- Potential policy-bypass signals when a DENY decision conflicts with enforcement telemetry
- Security event journal with severity filtering
- Input/output token totals and reported cost
- HC-RISK assessment history, average score, risk levels and recommendations
- Clearly marked synthetic demo mode

## HC-RISK Engine

The deterministic risk engine scores a proposed operation from 0 to 100 using:
- Data sensitivity and privilege level
- Action criticality (delete, export, permission changes, etc.)
- External destination and irreversible operations
- Bulk operation indicators
- Anomaly score and request rate

Risk bands: 0–24 low (allow), 25–49 medium (monitor), 50–74 high (require approval), 75–100 critical (block).

Endpoints:
- `POST /v1/risk/assess` — score a proposed operation before execution
- `GET /v1/risk/events` — list recent risk assessments
- `GET /v1/risk/summary` — aggregate risk counters

Example:

```json
{
  "agent_id": "agent:finance",
  "action": "document.export",
  "resource": "vault:confidential",
  "data_sensitivity": "confidential",
  "privilege_level": "admin",
  "external_destination": true,
  "irreversible": false,
  "bulk_operation": true,
  "anomaly_score": 40,
  "requests_per_minute": 80,
  "context_verified": true
}
```

The response includes the numeric score, level, recommended action, and every contributing factor with its points and explanation.

**Important:** this is a deterministic risk indicator, not a probability of compromise or proof of malicious intent. Risk inputs must come from trusted workload adapters, not model self-reporting. A BLOCK or REQUIRE_APPROVAL recommendation is not an enforced block until a trusted policy enforcement point applies it before the protected side effect.

## Runtime telemetry

- `POST /v1/telemetry/events` — ingest trusted runtime and model-usage events
- `GET /v1/telemetry/events` — list recent events
- `GET /v1/telemetry/summary` — aggregate activity, tokens and reported cost

Telemetry and risk history are currently process-local and lost on restart. All `/v1/*` endpoints require `HC_API_TOKEN`, except `/v1/admin/*`, which require the separate `HC_ADMIN_TOKEN`; explicitly identified agents must use their own provisioned credentials. These shared bearer tokens are prototype controls, not OIDC/MFA or tenant isolation; the optional mTLS profile adds certificate binding for agent workloads but does not replace user identity. Token totals and costs depend on provider adapter reporting. The prototype does not yet intercept every model or tool call automatically.

## Components

| Component | Responsibility | Status |
|---|---|---|
| HC-Core | API and orchestration | Prototype |
| HC-Guard | Deterministic policy evaluation | Initial implementation |
| HC-Risk | Explainable risk scoring | Initial implementation |
| HC-Trace | Runtime telemetry and audit | Initial implementation |
| HC-Control Center | Security and risk dashboard | Prototype |
| ShieldHiddenCore | Agent allowlist, quarantine, transport limits and security headers | Prototype |
| HC-WORKLOAD / HC-PEP | HMAC and Ed25519 workload signatures, shared replay store, HMAC/Ed25519 decision permits, executable PEP primitives and fail-closed external Python client SDK | Initial implementation |
| HC-TRIAD | A/B Ed25519 proof verification, optional approval binding, chain/policy checks and C-signed attestations | Initial cryptographic library |
| HC-RESILIENCE | Runtime degradation and circuit-breaker recommendations | Prototype |
| HC-ROUTE | User-defined anomaly routing, PEP verification and language-adaptation planning | Initial implementation |
| HC-ALERT / HC-DATA | Alert delivery and technical metadata registry | Prototype |
| HC-OPTIMIZER / HC-FREEPOOL | Cost recommendations and public free-model discovery | Prototype |
| HC-MCP | Optional stdio tools for trusted agent hosts | Prototype |
| HC-INTEGRITY / HC-RECOVERY | Artifact integrity and recovery orchestration | Design / planned |

## Quick start

The recommended Docker Compose deployment is HTTPS-only and requires an operator-provided trusted CA certificate. It does not expose FastAPI port 8000 on the host.

1. Copy `.env.example` to `.env` and set `HC_PUBLIC_HOST`, `HC_ACCESS_USER`, `HC_ACCESS_PASSWORD_HASH`, `HC_ADMIN_TOKEN` and `HC_API_TOKEN`.
2. Place the matching CA-issued certificate chain and private key in `certs/fullchain.pem` and `certs/privkey.pem`.
3. Start the stack:

```bash
docker compose up --build -d
```

Open `https://<HC_PUBLIC_HOST>:8443/`. See [trusted TLS deployment](#secure-by-default-https-deployment) for certificate and credential setup.

For isolated local development only, run FastAPI directly on loopback:

```bash
cd backend
python -m venv .venv
source .venv/bin/activate
pip install -e '.[dev]'
HC_API_TOKEN=local-dev-token HC_ADMIN_TOKEN=local-admin-token uvicorn hidden_core.main:app --host 127.0.0.1 --port 8000 --reload
pytest
```

The direct development server does not provide the Caddy TLS/Basic Auth perimeter and must not be exposed to a network.


## External API and agent integration\n\nUse the [External PEP Client SDK](docs/EXTERNAL_PEP_CLIENT.md) from the service that owns a protected side effect. The SDK calls `POST /v1/pep/authorize`, authenticates the workload request, verifies the short-lived signed permit and invokes the local callback only for a verified `allow`. Network failures, invalid signatures, mismatched operation bindings, expired permits, `hold` and `deny` all stop execution. Only technical metadata is sent to HIDDEN CORE; the protected business payload stays in the calling service. The SDK verifies HMAC or Ed25519 decision permits; Ed25519 public keys are pinned by key ID. For outbound API integrations, use the [Guarded HTTP Adapter](docs/GUARDED_HTTP_ADAPTER.md): it enforces exact HTTPS origin allowlists, PEP preauthorization, bounded responses and metadata-only post-call route observations. The adapter uses the same provisioned workload credential for the Shield bearer check and signed PEP request, and keeps downstream payloads and credentials out of route telemetry. For controlled AI-to-AI language negotiation, the [DeepL translation adapter](docs/HIDDEN_ROUTE.md#language-negotiation-and-translation) requires route registration, explicit data-egress approval and a separate PEP permit.\n\n## Security principles

- Authorization and risk decisions are external to the LLM.
- Unknown or unmatched operations are denied by default.
- Apply least privilege and explicit resource scopes.
- Protect service-to-service traffic with authenticated TLS in production.
- Use durable, access-controlled audit and risk storage.
- No hidden access paths or undocumented backdoors.

Passing unit tests is not a production security certification. See [SECURITY.md](SECURITY.md).


## Independent deployment and API security

HIDDEN CORE is intended to run separately from the workloads it protects, either on a dedicated private machine or in an isolated cloud account/subscription/project. Its collectors use read-only, resource-scoped permissions by default. This supports monitoring and risk analysis without granting HIDDEN CORE general production write access.

Read-only monitoring and active enforcement are distinct: a read-only collector cannot block a production action. Where blocking or holding is required, deploy a narrowly scoped Policy Enforcement Point (PEP) at the protected resource boundary. The PEP verifies a short-lived signed decision before applying it.

The target API security model is not "encrypted strings only": the design target combines TLS 1.3/mTLS, short-lived certificates, Ed25519 signed request envelopes, timestamp/expiry/nonce replay protection, HC-TRIAD independent verification, and resource-scoped authorization. An optional Caddy mTLS profile and per-agent certificate fingerprint binding are implemented, but automated certificate lifecycle, a separately deployed verifier service and end-to-end PEP enforcement are not. AES-256-GCM is part of the target design for sensitive payload encryption where required. Static API keys, passwords in URLs, and secrets in source code are not acceptable production credentials.

Deployment details, network boundaries, read-only roles, cloud topology, API cryptography, and production readiness requirements are documented in [Deployment Security Model](docs/DEPLOYMENT_SECURITY_MODEL.md). The three-identity protocol is described in [HC-TRIAD](docs/HC_TRIAD_SECURITY_PROTOCOL.md).

**Current prototype warning:** telemetry and risk histories remain process-local. Workload requests support HMAC-SHA256 and Ed25519 V2 signatures; both still require the existing per-agent bearer credential. Ed25519 public keys are provisioned through `HC_AGENT_PUBLIC_KEYS`, while private keys remain with workload owners. PEP decisions support HMAC by default and optional Ed25519 signing using a server-only private seed and separately provisioned downstream public key. HC-TRIAD has initial A/B proof verification, optional approval binding, policy/chain checks and C-signed attestation primitives; it is not yet a separately deployed verifier or integrated across resource boundaries. Replay protection is cross-worker/cross-replica only when every instance uses the same TLS-protected `HC_REDIS_URL`; otherwise the bounded in-memory store is process-local. Automated mTLS certificate lifecycle, OIDC/WebAuthn, remote trust-registry distribution, Redis HA/monitoring, durable chain state and production-wide PEP integration remain incomplete. The Docker Compose gateway adds HTTPS and Basic Authentication, but this does not replace per-user identity or workload authentication. Do not expose the API container directly to the public internet.


## Extended modules

This branch adds HC-SHARED-CACHE (TTL memory/optional Redis), HC-ALERT (HTTPS webhooks, SMTP and SMS provider bridge), HC-DATA (allowlisted technical metadata sources), HC-OPTIMIZER (model-cost recommendations) and optional HC-MCP stdio tools.

Install optional integrations from backend with pip install -e '.[dev,redis,mcp]'. Run MCP using hidden-core-mcp. Configure notification providers using the HC_ALERT_* and HC_SMTP_* environment variables. See docs/HC_MODULES_AND_INTEGRATIONS.md.

**Security status:** all `/v1/*` API routes except `/v1/admin/*` require `HC_API_TOKEN`; administration routes require the separate `HC_ADMIN_TOKEN`. Both are shared bearer tokens for this prototype; provisioned agents use individual tokens. These controls are not OIDC/MFA or tenant isolation; mTLS is an optional profile requiring operator-managed certificates. Missing tokens fail closed. Several journals remain process-local. Do not expose it to untrusted networks.


## OpenRouter free inference

OpenRouter is the default model provider. Set `OPENROUTER_API_KEY` in the local `.env` file (create a private key at https://openrouter.ai/keys) and keep the key out of source control. The default model is `openrouter/free`, which automatically selects an available free model. The OpenRouter endpoint is `https://openrouter.ai/api/v1`; HIDDEN CORE never stores the raw key in its settings file. Free models have provider-dependent availability and rate limits; do not assume production-grade uptime. See [OpenRouter free models](https://openrouter.ai/collections/free-models).

## HC-FREEPOOL — Free model discovery

HC-FREEPOOL refreshes the public OpenRouter model catalogue every 30 minutes and filters models advertised with zero prompt and completion pricing. Administrators can inspect the catalogue at `/admin` and request a manual refresh. The discovery request uses the public models endpoint and does not require or collect API credentials.

HC-FREEPOOL does **not** extract, scrape, guess, share, or rotate third-party API keys. Actual inference uses only credentials explicitly configured by the administrator in server-side secret storage (for example `OPENROUTER_API_KEY`). Free model availability, quotas and rate limits are controlled by each upstream provider and may change without notice. The current implementation discovers OpenRouter's aggregated catalogue; it does not yet perform live inference health checks against every listed model.

## Web administration console

Open `/admin` for the protected administration interface. It displays telemetry, risk and alert statistics and lets an administrator declare the target AI provider/model, database engine, Redis backend and risk thresholds. Configure `HC_ADMIN_TOKEN` through a server-side secret manager before use; the admin API fails closed when it is absent. Set `HC_SETTINGS_PATH` to a persistent writable volume (Docker Compose provisions `hidden-core-settings`). Only secret references such as `env:HC_LLM_API_KEY` or `secret://llm/api-key` can be stored; raw API keys, passwords and connection strings are rejected.

**Configuration scope:** memory/Redis cache selection (Redis via an `env:` secret reference and connection ping) and HC-RISK thresholds are applied at runtime and restored at startup. Model provider/model and database engine/pool settings are persisted declarations only: provider execution and durable SQL adapters are not yet implemented. `secret://` references require a cloud secret-manager adapter. Keep the service on a trusted private network.

See [Admin Console documentation](docs/ADMIN_CONSOLE.md).


## Secure-by-default HTTPS deployment

The Docker Compose deployment exposes the application **only through the Caddy HTTPS gateway** on port `8443`. FastAPI remains on the private Docker network at port `8000` and is not published on the host. Caddy requires a certificate and private key mounted from the local `certs/` directory and protects every page and API route with an authentication layer before proxying requests. The existing `HC_ADMIN_TOKEN` and `HC_API_TOKEN` remain separate application-level controls.

### Trusted certificate installation

Use a certificate issued by a publicly trusted CA or by your organization's trusted enterprise CA. The certificate must contain the exact DNS name configured in `HC_PUBLIC_HOST` in its Subject Alternative Name (SAN). Put the full certificate chain in `certs/fullchain.pem` and the matching private key in `certs/privkey.pem`. Keep the private key readable only by the deployment administrator; the `certs/` directory and private-key formats are ignored by Git.

```bash
cp .env.example .env
mkdir -p certs
# Install the CA-issued certificate chain and matching private key:
# certs/fullchain.pem
# certs/privkey.pem

# Generate a bcrypt password hash (do not put the plaintext password in .env):
docker run --rm caddy:2.10-alpine caddy hash-password --plaintext 'USE-A-LONG-UNIQUE-PASSWORD'
# Put the returned hash in HC_ACCESS_PASSWORD_HASH in .env.
# Set HC_PUBLIC_HOST to the certificate DNS name.
# Set independent random values for HC_ADMIN_TOKEN and HC_API_TOKEN.

docker compose up --build -d
```

Open `https://<HC_PUBLIC_HOST>:8443/`. The gateway enforces a 10 MB maximum request body and the Caddy authentication prompt is the outer access layer; the administration page and API retain their own token checks. There is deliberately no HTTP listener or automatic self-signed certificate fallback. If the certificate/key, DNS name, or gateway credentials are missing or invalid, the secure gateway does not start. The default host binding is loopback-only (`127.0.0.1`). To allow remote clients, explicitly set `HC_HTTPS_BIND` to the required private interface (or `0.0.0.0` only behind a restrictive firewall) and allow TCP/8443 solely from approved networks. Certificate renewal and replacement are an operator/CA responsibility; reload or recreate the gateway after replacing the mounted files.

For production, prefer an enterprise identity-aware access gateway or OIDC/MFA integration in front of HIDDEN CORE. Caddy Basic Authentication is an initial authenticated perimeter, not a substitute for centralized identity lifecycle, MFA, per-user roles, or audit attribution. Do not expose the FastAPI container directly.


## HC-TRIAD — three-identity verification

The initial `hidden_core.triad` library validates Identity A Ed25519 workload proofs, optional Identity B approval proofs bound to the exact request digest/action/resource, and an Ed25519-signed PDP decision. It checks policy version and optional previous-chain hash, atomically consumes workload and approval nonces, then signs a short-lived Identity C attestation bound to the PDP decision ID. A versioned public-key trust snapshot supports key overlap, validity windows and revocation timestamps for A/B/PDP/C. A downstream PEP can require this attestation and resolve C's key from the same trusted registry. See [HC-TRIAD trust registry](docs/P5_TRIAD_TRUST_REGISTRY.md).

This increment is a cryptographic library primitive, not a deployed verifier service. The downstream `PermitVerifier.execute()` can require the C attestation and bind it to the permit request ID, PDP decision ID, workload, digest, action, resource and policy version using `require_triad_attestation=True`; this mode requires a trusted `TriadKeyRegistry` to resolve the PDP and verifier key IDs. It is opt-in and not enabled automatically by the API. It does not yet implement automated mTLS certificate issuance/renewal and revocation feeds, OIDC/WebAuthn approval sessions, remote trust-registry distribution, durable chain state or automatic enforcement at every resource and LLM egress boundary. See [HC-TRIAD protocol](docs/HC_TRIAD_SECURITY_PROTOCOL.md) and [PEP binding](docs/P4_TRIAD_PEP_BINDING.md).


## P0 workload identity and Policy Enforcement Point

The `POST /v1/pep/authorize` endpoint accepts provisioned agent requests with an individual bearer credential and either an HMAC-SHA256 V1 signature or an Ed25519 V2 signature over canonical operation metadata, HTTP method/path, timestamp and nonce. Select the scheme with `X-HC-Signature-Algorithm` (`hmac-sha256` or `ed25519`); Ed25519 also requires `X-HC-Key-ID`. Provision Ed25519 public keys in `HC_AGENT_PUBLIC_KEYS` as a JSON object mapping agent IDs to key-ID/public-key maps. Public keys are base64url-encoded 32-byte raw Ed25519 keys; private keys stay with workload owners. Multiple key IDs per agent permit controlled key overlap during rotation. Once an agent has an Ed25519 public key registered, the endpoint rejects legacy HMAC requests for that agent to prevent algorithm downgrade. The endpoint rejects stale signatures, tampered payloads and replayed nonces. It returns a short-lived decision bound to the exact subject, action and resource, still signed with the separate server-only HMAC `HC_PEP_SIGNING_KEY` (minimum 32 bytes). The workload request secret cannot forge an ALLOW permit. Decision permits retain HMAC-SHA256 by default; an initial Ed25519 permit-signing mode is available via `HC_PEP_DECISION_ALGORITHM=ed25519`, with a server-only private seed and a separately provisioned downstream public key. See [P2 Ed25519 decision permits](docs/P2_ED25519_DECISION_PERMITS.md).

For local integrations, use `PolicyEnforcementPoint.execute()` to ensure the protected callback is never invoked for DENY or HOLD. High-impact actions (delete, purge, export, permission, credential, secret, publish, share) are held when risk metadata is missing. For remote integrations, validate the signed response with `PermitVerifier.execute()` immediately before the protected side effect. Do not treat the authorization endpoint alone as enforcement: every protected operation must pass through a PEP at its execution boundary.

Ed25519 workload request verification is an initial asymmetric-signature layer, not mTLS or full certificate-bound identity. The current endpoint still requires a per-agent bearer credential, PEP decisions support HMAC-SHA256 by default and opt-in Ed25519 signing; downstream verification binds the signed Key ID to a trusted public-key registry. Replay and permit consumption use a shared atomic store when `HC_REDIS_URL` is configured; Redis `SET NX EX` provides one-time consumption across workers and replicas. Configure the same TLS-protected Redis endpoint on every replica. If Redis is unavailable, authentication and permit verification fail closed. Without `HC_REDIS_URL`, the in-memory fallback is process-local and not safe for multi-worker/multi-replica deployments. See [P0 workload identity and PEP](docs/P0_WORKLOAD_IDENTITY_PEP.md).

## HIDDEN ROUTE — Intelligent routing and adaptation

HIDDEN ROUTE is the rule-driven routing layer for API calls, agents and AI-to-AI communication. Administrators define prioritized rules in the graphical console at `/admin#routes`. Signals include API errors, latency, risk score, failed content verification, degraded agent health and language mismatch.

- `GET /v1/admin/route-rules` and `PUT /v1/admin/route-rules` — administrator-only rule management.
- `POST /v1/route/evaluate` — authenticated workload route evaluation. The subject must match `X-HC-Agent-ID`.
- `GET /v1/admin/route-events` — recent route event journal for administrators.
- Automatic observer detects authenticated API `5xx` / `429` responses and configured latency breaches inside the HIDDEN CORE API, then sends technical metadata through the route engine.
- Rules can request HIDDEN CORE verification, hold for human review, block, propose a safe idempotent retry, recommend a fallback model, propose agent quarantine, normalize an API contract or request language adaptation.
- PEP DENY/HOLD always takes precedence. A user rule cannot grant access or bypass a signed downstream permit.
- Rules are persisted atomically in `HC_ROUTE_RULES_PATH`; Docker Compose mounts this under the persistent settings volume.
- Every response is a plan only: no API retry, provider switch, agent quarantine, schema rewrite or protected action is executed by HIDDEN ROUTE.

Language mismatch detection returns source/target language and a translation/adaptation plan. **Actual message translation is not yet implemented** because no translation/provider adapter is registered. HIDDEN ROUTE does not inspect prompts, documents or business payloads; a future translation adapter must be explicitly configured with data-egress controls and schema/glossary validation.

See [HIDDEN ROUTE design and API guide](docs/HIDDEN_ROUTE.md).

## Agent skills: /ghost and /switch

The `/ghost` and `/switch` skills now have read-only runtime integrations exposed through authenticated API endpoints and optional MCP tools. `/ghost` simulates policy, risk and resilience outcomes without writing state. `/switch` evaluates explicit policy, risk, optimizer constraints, a credential reference and recent resource health. It never changes a live route: provider adapters and a trusted live failover orchestrator are not yet implemented. See [Agent Skills runtime](docs/AGENT_SKILLS.md).

## mTLS workload identity (optional deployment profile)

An optional mTLS gateway profile is available with `docker-compose.mtls.yml`. It validates presented workload client certificates against `certs/client-ca.pem` and forwards the gateway-verified SHA-256 leaf-certificate fingerprint to the private API. When `HC_MTLS_REQUIRED=true`, each agent must present both its own bearer token and a certificate fingerprint registered for that agent in `HC_MTLS_AGENT_CERTS`. Multiple fingerprints support controlled certificate rotation; removing a fingerprint revokes that leaf certificate at the application layer. The default Compose profile remains unchanged. See [P3 mTLS workload identity](docs/P3_MTLS_WORKLOAD_IDENTITY.md) for provisioning, rotation and limitations. This is not automated PKI lifecycle management or a replacement for the independent HC-TRIAD verifier.

## ShieldHiddenCore — application and agent protection

ShieldHiddenCore is an HTTP perimeter guard activated on the FastAPI application. It rejects suspicious traversal and common scanner paths, rejects unsupported HTTP methods, applies a 10 MB request-body cap at the Caddy gateway and a sliding-window request limit (120 requests per 60 seconds per approved agent identity; other traffic is keyed by the gateway-overwritten X-Real-IP value), validates explicitly identified agents against unique server-side credentials, and adds browser security headers. Any application cookie emitted in the future is hardened with Secure, HttpOnly and SameSite=Strict attributes. API responses are marked no-store.

Provision agent credentials in the server environment using `HC_AGENT_TOKENS` as a JSON object mapping agent IDs to independent long random tokens. Example local `.env` value (replace with unique secrets):

```dotenv
HC_AGENT_TOKENS={"agent-finance":"replace-with-a-long-random-secret","agent-support":"replace-with-another-long-random-secret"}
```

Agent requests must send both headers: `X-HC-Agent-ID: agent-finance` and `Authorization: Bearer <that-agent-token>`. Unprovisioned IDs or invalid per-agent tokens receive HTTP 403. Requests without `X-HC-Agent-ID` continue to use the separate `HC_API_TOKEN` / `HC_ADMIN_TOKEN` controls. Do not reuse one token across agents. Rotate credentials by changing the server-side mapping and restarting the service. The administrator can inspect non-secret Shield status at `/v1/admin/shield` and in the Administration page.

ShieldHiddenCore evaluates transport metadata only. It does not inspect prompts, documents, RAG context, database records, business payloads, or cookie values. Rate limiting is currently in-process and therefore not shared across multiple workers or replicas; use a shared gateway/WAF or distributed limiter before scaling horizontally. Workload nonce and PEP permit replay protection are separate and use the shared Redis replay store when configured. The 120/60 default is a baseline to tune against measured workload. This module is an additional application guard, not a replacement for TLS, the authenticated gateway, upstream WAF, identity provider, or a trusted PEP at protected resource boundaries.


Browser API/admin tokens are now kept in page memory only, not in `localStorage` or `sessionStorage`; refreshing the page requires signing in again. This reduces persistence and exposure to browser storage inspection, but does not neutralize same-origin XSS. Keep the TLS gateway, browser patching and strict deployment hygiene in place.


## ShieldHiddenCore — memory hygiene, browser cache and AI access isolation

ShieldHiddenCore now applies bounded in-process retention to telemetry and risk histories (`HC_MEMORY_MAX_EVENTS`, default 5,000 each). Oldest records are evicted automatically when the limit is reached. The memory cache is also bounded (`HC_MEMORY_CACHE_MAX_ENTRIES`, default 2,000) and evicts expired entries before removing the oldest entry. These are prototype in-memory limits, not durable retention or a distributed memory service; process restart clears them.

Browser caching is deliberately split by sensitivity: API responses and HTML pages use `Cache-Control: no-store`; static assets under `/assets/` can use a private browser cache for `HC_BROWSER_CACHE_TTL_SECONDS` (default 300, maximum 86,400 seconds). This gives faster repeat page loads without caching API responses containing operational or security information. Set the TTL to `0` to disable asset caching. Static asset caching is not a cache for prompts, business documents, tokens or user data.

To quarantine an agent immediately, add its exact ID to the comma-separated `HC_BLOCKED_AGENT_IDS` environment variable and restart the API service. An agent must also be present in `HC_AGENT_TOKENS` with its own credential to be admitted. Unknown, invalid or quarantined agents are rejected. Keep these variables in the server secret/environment configuration, never in browser JavaScript.

**External AI isolation boundary:** HIDDEN CORE does not expose business documents or RAG content through these telemetry endpoints and does not inspect business payloads. The agent allowlist and quarantine prevent unapproved agents from accessing HIDDEN CORE APIs. However, preventing an external AI provider from reading business data after another application has already sent that data requires an outbound gateway / Policy Enforcement Point (PEP) at the data-egress boundary. That PEP must deny unapproved provider destinations before payload transmission. A monitoring-only component cannot retroactively prevent data already sent to a provider. Do not treat metadata-only ShieldHiddenCore as a content DLP engine.


## HC-RESILIENCE — Predictive degradation and agent/resource protection

HC-RESILIENCE evaluates technical runtime observations separately for each resource and agent. It combines:
- Rolling error and retry rates, queue saturation and consecutive failures.
- A robust latency baseline using median and median absolute deviation (MAD), reducing sensitivity to isolated outliers.
- An exponentially weighted moving average (EWMA) to expose latency drift.
- A confidence floor before classifying a new entity, so a handful of observations do not produce an overconfident diagnosis.
- A hysteretic circuit breaker with CLOSED, OPEN and HALF-OPEN states. Recovery requires a cooldown and consecutive successful probes.

The engine returns an explainable 0–100 degradation score, signals, confidence, breaker state and a recommended response: observe, reduce load, route around the unhealthy entity, or hold/fail over. Agent and resource histories are isolated from one another.

Endpoints:
- `POST /v1/resilience/observe` — submit technical health metadata (`entity_id`, `entity_type`, success, latency, retries and optional queue/capacity).
- `GET /v1/admin/resilience` — inspect tracked entities and breaker states (administrator token required).

**Safety boundary:** HC-RESILIENCE is a detector and decision-support engine, not a magic guarantee against every failure. Its recommendations become effective only when a trusted PEP, scheduler, service mesh or gateway enforces throttling, failover or quarantine. It does not kill processes, revoke agent credentials or redirect traffic by itself. Observations must come from trusted runtime adapters. The engine reads technical metadata only and never inspects prompts, documents, RAG results or business payloads. Its state is currently in-memory and process-local; multi-replica production deployments need a shared state backend and distributed coordination.


## Agent skills: /ghost and /switch

Two portable Agent Skills are provided under `skills/`, with Claude Code slash-command entry points under `.claude/commands/`:

- `/ghost`: read-only dry-run and impact analysis. It must not write files, change runtime state, deploy, execute workloads or claim enforcement. Results are marked simulated.
- `/switch`: policy-aware model/provider/resource failover preflight. It checks configured targets, adapter availability, quality, latency, region, quota, HC-RISK and HC-RESILIENCE. It produces a plan and rollback path; it does not perform a live switch where no supported adapter/PEP exists.

These are agent instructions, not a new runtime or a way to bypass controls.

## CI, security and container workflows

GitHub Actions now provides:
- `.github/workflows/ci.yml`: Ruff, complete pytest suite and optional MCP/Redis import checks on Python 3.12 and 3.13; Compose validation and API image build.
- `.github/workflows/security.yml`: dependency vulnerability audit and Bandit static analysis on pushes, pull requests and weekly schedule.
- `.github/workflows/codeql.yml`: scheduled and change-triggered CodeQL analysis for Python.
- `.github/workflows/publish-container.yml`: GHCR image publication only on a `v*` tag or explicit manual workflow dispatch.

Container publication is not triggered by ordinary branch pushes. A tag/release is an explicit publishing event.
