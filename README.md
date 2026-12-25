# HIDDEN CORE

**Independent Security & Control Architecture**

HIDDEN CORE is an experimental independent control layer for governing AI-assisted workflows, protecting document flows, verifying runtime integrity, and supporting controlled recovery.

> The intelligence executes. The Hidden Core controls.

## Status

Early development / experimental. This repository is a research prototype, not a production-ready security product.

## Security Control Center (v0.2)

The FastAPI service now serves a browser dashboard at `/` with:
- Runtime event overview and allow/deny counts
- Potential policy-bypass signals when a DENY decision conflicts with enforcement telemetry
- Security event journal with severity filtering
- Input/output token totals and reported cost
- A clearly marked demonstration mode using synthetic events

The dashboard is backed by the telemetry endpoints:
- `POST /v1/telemetry/events` — ingest trusted runtime and model-usage events
- `GET /v1/telemetry/events` — list recent events
- `GET /v1/telemetry/summary` — aggregated counters

Example telemetry payload:

```json
{
  "agent_id": "agent:invoice-reader",
  "model": "gpt-4.1",
  "action": "document.export",
  "resource": "document:invoice-123",
  "decision": "deny",
  "enforcement": "blocked",
  "observed_effect": false,
  "severity": "high",
  "input_tokens": 1200,
  "output_tokens": 250,
  "cost_usd": 0.008,
  "trace_id": "trace-001",
  "details": "Export refused by policy"
}
```

A possible bypass is flagged when a denied operation is nevertheless reported as allowed by its enforcement point, or when an effect is observed. This is a detection signal for investigation, not proof by itself. Reliable coverage requires instrumenting every relevant tool connector and verifying side effects at the resource-owning system.

## Components

| Component | Responsibility | Status |
|---|---|---|
| HC-Core | API, orchestration, shared models | Prototype |
| HC-Guard | Deterministic policy evaluation | Initial implementation |
| HC-Trace | Runtime telemetry and audit | Initial implementation |
| Security Control Center | Monitoring dashboard | Prototype |
| HC-AI | LLM and agent action governance | Planned |
| HC-Shield | Document access and data-flow controls | Planned |
| HC-Integrity | Runtime and artifact verification | Planned |
| HC-Recovery | Checkpoints and compensating actions | Planned |

See [architecture](docs/ARCHITECTURE.md), [security model](docs/SECURITY_MODEL.md), and [roadmap](docs/ROADMAP.md).

## Quick start

```bash
docker compose up --build
```

Dashboard: `http://localhost:8000`; API documentation: `http://localhost:8000/docs`.

Local setup:

```bash
cd backend
python -m venv .venv
source .venv/bin/activate
pip install -e '.[dev]'
uvicorn hidden_core.main:app --reload
pytest
```

## Important limitations

Telemetry is currently held in process memory and is lost on restart. The ingestion endpoint has no authentication in this prototype and must remain on a trusted local network. Token totals and costs are only as accurate as the provider adapters reporting usage and price data. The prototype does not intercept every model or tool call automatically.

## Security principles

- Authorization decisions are deterministic and external to the LLM.
- Unknown or unmatched actions are denied by default.
- Apply least privilege and explicit resource scopes.
- Protect service-to-service traffic with authenticated TLS in production.
- Hash chaining is not a substitute for protected audit storage or trusted timestamps.
- No hidden access paths or undocumented backdoors.

Read [SECURITY.md](SECURITY.md). Passing unit tests is not a production security certification.

## License

MIT — see [LICENSE](LICENSE).
