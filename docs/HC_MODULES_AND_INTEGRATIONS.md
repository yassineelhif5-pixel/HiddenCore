# HIDDEN CORE — Modules and integrations

## Product boundary
HIDDEN CORE is an independent AI governance control plane. It ingests technical telemetry and security metadata only, never prompts, retrieved documents, business records or application payloads. External databases must expose purpose-built telemetry views; customer-owned read-only connectors send only approved metadata fields.

## Modules
- HC-SHARED-CACHE: process-local TTL cache and optional Redis backend (HC_REDIS_URL). Authorization decisions are not cached by default. Redis is required for shared cache across API workers.
- HC-ALERT: deduplicated alert journal, HTTPS JSON webhooks for API and SMS-provider bridges, optional HMAC-SHA256 signatures, and SMTP email.
- HC-DATA: custom source registry and normalized metadata event ingestion. Core does not execute arbitrary SQL.
- HC-OPTIMIZER: estimates cost from operator-supplied prices, token counts, quality, latency and residency constraints. Recommendation only; no model switching.
- HC-MCP: optional MCP stdio server with risk assessment, telemetry reporting, cost recommendation and alert creation tools. It is not a third-party MCP proxy or enforcement gateway.

## API
POST/GET /v1/alerts; POST /v1/optimizer/recommend; POST/GET /v1/data/sources; POST/GET /v1/data/events; GET /v1/cache/status. Existing risk, telemetry, policy and audit APIs remain.

## Environment
HC_REDIS_URL: private Redis endpoint. HC_ALERT_API_WEBHOOK: HTTPS API alert destination. HC_ALERT_SMS_WEBHOOK: HTTPS adapter connected to the customer's SMS provider. HC_ALERT_WEBHOOK_SECRET: optional HMAC secret. HC_SMTP_HOST, HC_SMTP_PORT, HC_SMTP_USER, HC_SMTP_PASSWORD, HC_SMTP_FROM, HC_ALERT_EMAIL_TO: SMTP settings.

SMS uses a provider-neutral webhook bridge; connect it to Twilio, Azure Communication Services, AWS SNS via a customer-owned adapter, or another provider. No paid provider account is bundled.

## Install
From backend: pip install -e '.[dev,redis,mcp]'. Start API: uvicorn hidden_core.main:app --host 127.0.0.1 --port 8000. Start MCP stdio server: hidden-core-mcp.

## Limitations
All `/v1/*` endpoints require `HC_API_TOKEN`, except `/v1/admin/*` which require `HC_ADMIN_TOKEN`; explicitly identified agents require their individual provisioned tokens. These shared bearer-token controls are not OIDC/MFA, mTLS, tenant isolation or workload identity. Do not expose the API container directly to untrusted networks. Alert and source registries are process-local. Notifications are best-effort; durable outbox, retries, dead-letter queue and worker remain production requirements. MCP is stdio under a trusted host, not an authenticated remote MCP gateway. HC-TRIAD, certificate lifecycle, PEP enforcement and production identity are not complete. Cost advice depends on accurate supplied prices and offline quality evaluation.
