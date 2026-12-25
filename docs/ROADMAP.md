# Roadmap

## 0.1 Foundation
- [x] FastAPI service skeleton
- [x] Deterministic allow/deny policy evaluation
- [x] Default-deny behavior
- [x] In-memory hash-chain audit demonstration
- [x] Unit tests and Docker packaging

## 0.2 HC-GUARD
- [ ] Versioned policy schema and administration
- [ ] Authenticated workload identities (OIDC)
- [ ] Decision API with request IDs and expiry
- [ ] Enforcement adapter and rate limiting

## 0.3 HC-TRACE
- [ ] Durable append-only audit backend
- [ ] External signing key and rotation
- [ ] Structured security events, retention, and alert hooks

## 0.4 HC-AI / HC-SHIELD
- [ ] Agent tool-call policy adapter
- [ ] RAG retrieval authorization propagation
- [ ] Document classification, export controls, redaction

## 0.5 HC-INTEGRITY / HC-RECOVERY
- [ ] Signed artifact manifest verification
- [ ] Configuration drift detection
- [ ] Checkpoint metadata and recovery orchestration
- [ ] Compensating actions for non-transactional workflows

Every stage requires threat-model review, negative authorization tests, dependency review, and documented limitations.
