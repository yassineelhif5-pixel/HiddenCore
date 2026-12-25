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
- [x] Risk score, level, recommendation and factor breakdown display
- [ ] Durable event storage and retention
- [ ] Authenticated telemetry ingestion and tenant isolation
- [ ] Per-agent and per-model usage breakdowns

## 0.3 HC-RISK ENGINE
- [x] Explainable deterministic scoring (0–100)
- [x] Sensitivity, privilege, action, external destination and irreversibility factors
- [x] Bulk operation, anomaly and request-rate signals
- [x] Risk history and summary endpoints
- [ ] Calibrate weights and thresholds against real workload baselines
- [ ] Time-windowed anomaly detection and agent behavior profiles
- [ ] Risk policies per tenant, application and data classification
- [ ] Approval workflow and PEP enforcement for high/critical recommendations

## 0.4 HC-GUARD / HC-AI / HC-SHIELD
- [ ] Versioned policy schema and administration
- [ ] Authenticated workload identities (OIDC/mTLS)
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
