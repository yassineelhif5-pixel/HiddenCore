# Roadmap

## 0.1 Foundation
- [x] FastAPI service skeleton
- [x] Deterministic allow/deny policy evaluation
- [x] Default-deny behavior
- [x] In-memory hash-chain audit demonstration
- [x] Unit tests and Docker packaging

## 0.2 HC-TRACE / CONTROL CENTER
- [x] Browser-based security control dashboard
- [x] Runtime event ingestion and summary endpoints
- [x] Potential policy-bypass correlation (decision vs enforcement)
- [x] Input/output token and reported-cost counters
- [x] Clearly labelled synthetic demo mode
- [ ] Durable event storage and retention
- [ ] Authenticated telemetry ingestion and tenant isolation
- [ ] Per-agent and per-model usage breakdowns

## 0.3 HC-GUARD
- [ ] Versioned policy schema and administration
- [ ] Authenticated workload identities (OIDC)
- [ ] Decision API with request IDs and expiry
- [ ] Enforcement adapters for tool calls and document APIs
- [ ] Rate limiting and approval workflow for critical actions

## 0.4 HC-AI / HC-SHIELD
- [ ] Agent tool-call policy adapter
- [ ] RAG retrieval authorization propagation
- [ ] Document classification, export controls, redaction
- [ ] Provider adapters for LLM token usage and cost normalization

## 0.5 HC-INTEGRITY / HC-RECOVERY
- [ ] Signed artifact manifest verification
- [ ] Configuration drift detection
- [ ] Checkpoint metadata and recovery orchestration
- [ ] Compensating actions for non-transactional workflows

Every stage requires threat-model review, negative authorization tests, dependency review, and documented limitations.
