# HIDDEN CORE — Administration console

## Access

Open `/admin` on the HIDDEN CORE host. Configure a strong, unique `HC_ADMIN_TOKEN` in the server secret manager/environment before starting the API. The console sends it as an Authorization Bearer token. The browser keeps it in sessionStorage for the current tab session; log out to clear it.

If `HC_ADMIN_TOKEN` is missing, administrative endpoints fail closed with HTTP 503. Never put the token in source control, URL parameters, or screenshots.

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

The model, database and cache settings are configuration declarations. The current prototype does not yet include a provider execution adapter or a database migration/persistence adapter that dynamically switches live services. Such changes require the corresponding adapter, secret resolution, health checks and controlled restart. Risk thresholds are stored but are not yet wired into the scoring engine.

The admin endpoints are protected by a single shared bearer token for this prototype. Before production, replace or augment this with OIDC/MFA, role-based access, tenant scoping, CSRF-aware browser session design, token rotation, audit events for every configuration change, and network restrictions. Existing non-admin prototype API routes remain unauthenticated; keep the whole API on a trusted private network until API-wide authentication is implemented.
