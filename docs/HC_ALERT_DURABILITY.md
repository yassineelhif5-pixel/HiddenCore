# HC-ALERT durable outbox

HC-ALERT can optionally persist one delivery job per requested channel in a local
SQLite outbox. Configure `HC_ALERT_SQLITE_PATH=/var/lib/hidden-core/alerts.sqlite3`
to enable it. Docker Compose passes the setting and the existing
`hidden-core-settings` volume provides persistence. When the setting is empty,
the legacy immediate in-memory delivery path remains active.

## Delivery lifecycle

- New alerts are recorded and channel jobs are inserted transactionally.
- A background worker claims due jobs under a SQLite write transaction.
- Jobs use a lease so another worker can recover work left in `processing`
  after a process crash.
- Failed deliveries are retried with exponential backoff, capped by
  `HC_ALERT_MAX_BACKOFF_SECONDS`.
- After `HC_ALERT_MAX_ATTEMPTS`, failed jobs enter the `dead` state (DLQ).
- `GET /v1/alerts` returns the persisted alert journal and per-channel state
  when durable mode is enabled.

## Configuration

| Variable | Default | Purpose |
| --- | ---: | --- |
| `HC_ALERT_SQLITE_PATH` | empty | Enable durable mode and select database path |
| `HC_ALERT_MAX_ATTEMPTS` | 5 | Maximum delivery attempts before DLQ |
| `HC_ALERT_POLL_SECONDS` | 1 | Worker idle polling interval |
| `HC_ALERT_LEASE_SECONDS` | 60 | Claim lease duration |
| `HC_ALERT_MAX_BACKOFF_SECONDS` | 300 | Maximum retry delay |

## Delivery guarantees and operations

Delivery is **at least once**, not exactly once. If a provider accepts a message
and the process crashes before recording success, the job may be sent again.
Consumers should use the stable `alert_id` as an idempotency key where their
provider supports it. The SQLite database is single-host operational state,
not a distributed queue or tamper-evident audit ledger. Protect and back up the
mounted volume. Dead-letter records remain visible through the alert listing and the admin-only
`GET /v1/admin/alerts/outbox` counts endpoint. Automated DLQ replay is not included.
