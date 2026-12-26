# HIDDEN CORE — Administration console

## Access

Open `/admin` on the HIDDEN CORE host. Configure a strong, unique `HC_ADMIN_TOKEN` in the server secret manager/environment before starting the API. The console sends it as an Authorization Bearer token. The browser keeps the token in page memory only; refreshing the page requires signing in again. The token is not written to localStorage or sessionStorage.

If `HC_ADMIN_TOKEN` is missing, administrative endpoints fail closed with HTTP 503. Never put the token in source control, URL parameters, or screenshots. Every other `/v1/*` endpoint requires a separate `HC_API_TOKEN`; when it is missing, the API fails closed with HTTP 503. The public health check and static dashboard remain reachable.

## Features

- Aggregated telemetry, risk and alert statistics.
- Model provider, model ID, endpoint and API-key secret reference.
- Database engine, connection-secret reference and pool size.
- Cache backend and Redis-secret reference.
- HC-RISK threshold settings.

## Secret handling

The UI accepts references only: `env:VARIABLE_NAME` or `secret://path`. It never accepts raw API keys, passwords, database connection strings or Redis URLs. Secret resolution and provider/database adapters are separate server-side responsibilities.

## Persistence and limitations

Settings are written atomically to `HC_SETTINGS_PATH` (default: `.hidden_core/settings.json`) with restrictive file permissions. Mount a persistent writable volume for this path in containers and protect it with host-level access controls and backups.

Cache backend selection (memory/Redis) and HC-RISK thresholds are applied at runtime. Redis activation resolves only `env:VARIABLE` references and performs a connection ping before saving. Model provider/model and database engine/pool settings are still persisted as declarations: provider execution adapters and durable SQL storage/migrations are not implemented, so these selections do not switch live services yet. `secret://` references require a cloud secret-manager adapter and are rejected by runtime activation until one is configured.

The admin endpoints are protected by a single shared bearer token for this prototype. Before production, replace or augment this with OIDC/MFA, role-based access, tenant scoping, CSRF-aware browser session design, token rotation, audit events for every configuration change, and network restrictions. All `/v1/*` routes except `/v1/admin/*` require the separate `HC_API_TOKEN`. This is a shared-token prototype control, not OIDC/MFA, tenant isolation, mTLS or HC-TRIAD. Keep the service on a trusted private network.
