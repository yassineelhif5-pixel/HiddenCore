# HC-TRACE — durable telemetry and risk history

## Purpose

HC-TRACE can optionally persist telemetry events and risk assessments in a local
SQLite database. The default remains bounded in-process memory storage when
`HC_TRACE_SQLITE_PATH` is unset.

## Configuration

Set the following in the deployment environment:

```dotenv
HC_TRACE_SQLITE_PATH=/var/lib/hidden-core/trace.sqlite3
HC_MEMORY_MAX_EVENTS=5000
```

Docker Compose passes the setting to the API container and mounts
`/var/lib/hidden-core` on the persistent `hidden-core-settings` volume.
Telemetry and risk history use separate tables and share the configured file.
Each table retains at most `HC_MEMORY_MAX_EVENTS` newest records.

## Behavior

- Existing telemetry ingestion, risk assessment and summary/list interfaces remain unchanged.
- Records survive API process restarts when the configured volume is persistent.
- SQLite transactions serialize concurrent writers across API processes sharing the
  same local database file.
- Summary counters are calculated over the retained window, not lifetime totals.
- Storage errors propagate to the caller; the stores do not silently fall back to
  volatile memory after durable mode has been explicitly selected.

## Security and operational limitations

This is durable operational history, not a cryptographically tamper-evident audit
ledger. A privileged operator can alter or delete records. Use HC-AUDIT for the
hash-chained security decision ledger, and plan independent signed checkpoints
and immutable exports for stronger assurance.

SQLite is intended for a single host with a local persistent volume. Do not place
the database on an arbitrary network filesystem or treat it as a distributed
multi-region store. Protect the volume, restrict access, back it up, and test
restore and corruption recovery. Multi-node deployments should use a managed
database adapter with explicit tenant isolation and retention controls.
