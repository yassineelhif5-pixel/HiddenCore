# HC-AUDIT — optional durable SQLite hash-chain storage

## Purpose

The default audit chain remains bounded in-memory storage for local development.
Set `HC_AUDIT_SQLITE_PATH` to enable a durable SQLite-backed chain. Events survive
process restarts and writes from multiple API workers sharing the same local
SQLite database are serialized with `BEGIN IMMEDIATE`.

## Configuration

Example for the Docker Compose persistent data volume:

```dotenv
HC_AUDIT_SQLITE_PATH=/var/lib/hidden-core/audit.sqlite3
```

The parent directory is created when possible. The database file is restricted
to owner read/write permissions on platforms that support POSIX file modes.
The containing volume must still be protected by the deployment operator.
SQLite WAL mode and FULL synchronous commits are enabled.

## Integrity model

Each event contains a monotonically increasing sequence, UTC timestamp, subject,
action, resource, decision, previous hash and SHA-256 event hash. A write is
committed in a serialized transaction after reading the preceding chain hash.
Verification checks sequence continuity, previous-hash linkage, canonical event
content and the stored digest.

The storage is append-only through this application interface; it is **not**
cryptographically immutable. A privileged host/database operator can delete or
rewrite the tail of the database, and a hash chain alone cannot detect a valid
tail truncation. SQLite is a single-host persistence option, not a distributed
multi-region audit service or WORM archive.

## Production gaps

- Signed periodic checkpoints anchored outside the application trust domain.
- Export to immutable/WORM storage with independent retention controls.
- Tenant-scoped audit access and per-user attribution.
- Backup, restore and corruption-recovery drills.
- A managed PostgreSQL or dedicated audit-store adapter for multi-node deployments.

Do not describe this optional SQLite mode as a production audit certification.
