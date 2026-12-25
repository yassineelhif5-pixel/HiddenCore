# HIDDEN CORE

**Independent Security & Control Architecture**

HIDDEN CORE is an experimental independent control layer for governing AI-assisted workflows, protecting document flows, verifying runtime integrity, and supporting controlled recovery.

> The intelligence executes. The Hidden Core controls.

## Status

Early development / experimental. This repository is a research prototype, not a production-ready security product.

## Components

| Component | Responsibility | Status |
|---|---|---|
| HC-Core | API, orchestration, shared models | Prototype |
| HC-Guard | Deterministic policy evaluation | Initial implementation |
| HC-AI | LLM and agent action governance | Planned |
| HC-Shield | Document access and data-flow controls | Planned |
| HC-Integrity | Runtime and artifact verification | Planned |
| HC-Recovery | Checkpoints and compensating actions | Planned |

See [architecture](docs/ARCHITECTURE.md), [security model](docs/SECURITY_MODEL.md), and [roadmap](docs/ROADMAP.md).

## Quick start

```bash
docker compose up --build
```

API: `http://localhost:8000`; development docs: `/docs`.

Local setup:

```bash
cd backend
python -m venv .venv
source .venv/bin/activate
pip install -e '.[dev]'
uvicorn hidden_core.main:app --reload
pytest
```

## Example

```bash
curl -X POST http://localhost:8000/v1/policies/evaluate -H 'Content-Type: application/json' -d '{"subject":"agent:invoice-reader","action":"document.read","resource":"document:invoice-123","context":{}}'
```

The prototype evaluates a local explicit policy set. It does not yet authenticate users, connect to a production GED, intercept model traffic, or enforce controls outside this API.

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
