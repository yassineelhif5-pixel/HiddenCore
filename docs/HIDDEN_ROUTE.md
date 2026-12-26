# HIDDEN ROUTE — intelligent routing and adaptation

## Purpose

HIDDEN ROUTE is the routing and decision-planning layer between workload agents, APIs, model providers and protected actions. It evaluates technical signals, applies administrator-authored rules, invokes the shared HIDDEN CORE PEP/policy/risk controls and returns a traceable route plan.

It is not a transparent proxy yet. It does not intercept every HTTP call automatically, execute retries, change provider routes, quarantine agents, rewrite payloads or translate messages. Those actions require separately implemented and tested adapters.

## Signal model

The route evaluator accepts technical metadata only:

- workload subject, action and resource;
- event type: `normal`, `api_error`, `latency`, `risk`, `content_verification`, `agent_health`, `language_mismatch` or `manual`;
- HTTP status/error code, latency, failure count, idempotency flag and risk score;
- content-verification state and agent health state;
- source and target language codes;
- optional HC-RISK assessment whose agent/action/resource must exactly match the routed request.

Do not send prompts, documents, embeddings, RAG chunks, customer records, credentials or message bodies to this endpoint. Risk metadata must originate from a trusted runtime adapter; agent self-reporting is not proof of risk or health.

## Administrator-authored rules

Open `/admin`, authenticate with `HC_ADMIN_TOKEN`, then open **HIDDEN ROUTE**. Rules support:

- priority (1 is highest; ties are ordered deterministically by rule ID);
- trigger: API error, latency, risk, content verification, agent health, language mismatch, manual or any;
- optional agent, API operation and resource-prefix filters;
- thresholds for HTTP status, latency and risk score;
- action: verify via HIDDEN CORE, hold for review, block, recommend idempotent retry, recommend fallback model, propose agent quarantine, normalize an API contract or request language translation;
- optional target model or target language.

Rules are validated, limited to 200 entries and persisted atomically with restrictive file permissions. In Docker Compose, `HC_ROUTE_RULES_PATH` points to `/var/lib/hidden-core/route-rules.json` on the persistent `hidden-core-settings` volume.

A route rule can tighten a decision but never grant access. PEP DENY and HOLD take precedence. Failed/unknown content verification, unhealthy/degraded agents and high/critical risk signals fail closed. Retry recommendations require an idempotent action and remaining attempt budget.

## API

### Read configured rules (administrator)

```http
GET /v1/admin/route-rules
Authorization: Bearer <HC_ADMIN_TOKEN>
```

### Replace rule set (administrator)

```http
PUT /v1/admin/route-rules
Authorization: Bearer <HC_ADMIN_TOKEN>
Content-Type: application/json
```

```json
{
  "version": 1,
  "rules": [
    {
      "rule_id": "api-5xx-fallback",
      "name": "API 5xx — fallback model candidate",
      "enabled": true,
      "priority": 10,
      "trigger": "api_error",
      "route_action": "fallback_model",
      "operation": "invoice.read",
      "min_status_code": 500,
      "target_model_id": "provider/model-secondary"
    },
    {
      "rule_id": "content-check-hold",
      "name": "Failed content verification",
      "enabled": true,
      "priority": 1,
      "trigger": "content_verification",
      "route_action": "hold_for_review",
      "content_verification": "failed"
    },
    {
      "rule_id": "language-normalization",
      "name": "Normalize agent communication to French",
      "enabled": true,
      "priority": 20,
      "trigger": "language_mismatch",
      "route_action": "translate_communication",
      "target_language": "fr"
    }
  ]
}
```

### Evaluate a route (authenticated workload)

```http
POST /v1/route/evaluate
Authorization: Bearer <agent-token>
X-HC-Agent-ID: agent:invoice-reader
Content-Type: application/json
```

```json
{
  "subject": "agent:invoice-reader",
  "action": "invoice.read",
  "resource": "api:billing/invoices",
  "event_type": "api_error",
  "api_status_code": 503,
  "error_code": "UPSTREAM_TIMEOUT",
  "latency_ms": 4200,
  "failure_count": 1,
  "idempotent": true,
  "content_verification": "unknown",
  "agent_health": "degraded"
}
```

The response includes the matched rule, selected action, PEP decision, policy ID, adjustments, execution blockers and translation metadata. The route subject must exactly match the authenticated `X-HC-Agent-ID`.

## Language negotiation and translation

For `language_mismatch`, send source/target language metadata (e.g. `en` and `fr`). A matching rule can request `translate_communication` and set a preferred target language. HIDDEN ROUTE reports whether translation is required and which direction is requested.

At present no translation adapter is installed: the evaluator returns HOLD and `translated=false`. It must not pretend that a translation occurred. A future adapter must define which communication classes may leave the current trust boundary, provider selection, data residency, glossary/terminology preservation, structured-output validation, prompt-injection defenses, token/cost budgets and audit redaction. System/developer instructions and authorization policy must never be translated into a weaker form or changed by the model.

## Safe adaptation model

| Proposed action | Current behavior | Adapter still required |
|---|---|---|
| Verify with HIDDEN CORE | PEP/policy/risk evaluation | Automatic interception at every API/tool boundary |
| Hold / block | Returns HOLD / DENY plan | PEP at the actual protected resource |
| Retry safe | Checks idempotency and attempt budget | Idempotency-aware retry executor |
| Fallback model | Returns target candidate | Provider adapter, canary, health confirmation and rollback |
| Quarantine agent | Recommends isolation | Authenticated quarantine-control adapter and approval |
| Normalize contract | Recommends schema validation | Versioned schema/contract adapter |
| Translate communication | Language plan only | Controlled translation provider/adapter and output verification |

All route responses have `executed=false`, `live_routing_performed=false` and `protected_action_authorized=false`. A downstream PEP must independently verify a short-lived signed permit before any protected side effect.

## Operational limitations

- Rule storage is local file-backed; the bounded route event journal is process-local. Shared multi-replica rule storage, durable event history and distributed change audit remain future work.
- The built-in observer sees API responses handled by this HIDDEN CORE instance only. External API clients/connectors must call the route endpoint or install an adapter; HIDDEN ROUTE is not a transparent network proxy.
- Automatic 5xx/429 and latency observations are post-response detection. They cannot retroactively prevent the failed request; pre-execution PEP enforcement is still required at the protected resource boundary.
- Risk and health signal provenance needs trusted collectors and signature-bound source identity.
- No live retries, model switches, quarantine changes, schema rewrites or message translations occur.
- Passing CI does not establish production readiness; complete the production-readiness gate in the main README.
