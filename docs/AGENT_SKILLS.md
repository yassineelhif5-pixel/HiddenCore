# HIDDEN CORE agent skills runtime

## Available skills

| Skill | API | MCP tool | Side effects |
|---|---|---|---|
| `/ghost` | `POST /v1/skills/ghost/simulate` | `ghost_simulate` | None; policy/risk/health simulation only |
| `/switch` | `POST /v1/skills/switch/preflight` | `switch_preflight` | None; recommendation-only preflight |

Both API routes use the normal HIDDEN CORE perimeter. Send `X-HC-Agent-ID` and the provisioned per-agent bearer credential. When the optional mTLS profile is enabled, the matching registered client certificate is also required.

## /ghost API example

```http
POST /v1/skills/ghost/simulate
Authorization: Bearer <agent-token>
X-HC-Agent-ID: agent:invoice-reader
Content-Type: application/json
```

```json
{
  "subject": "agent:invoice-reader",
  "action": "document.read",
  "resource": "document:invoice-123",
  "context": {"environment": "staging"},
  "health_entity_id": "document-store"
}
```

The context is restricted to scalar technical metadata keys (`environment`, `region`, `request_id`, `trace_id`, `verified`, `network_zone`, `workload_type`); prompts, documents and nested business payloads are rejected. The response is labeled `SIMULATED` and includes the policy decision, optional risk assessment, an observed resilience snapshot, suggested tests and a rollback statement. It always reports `executed=false`, `state_changed=false` and `protected_callback_invoked=false`. High-impact actions without matching risk metadata return HOLD; unmatched policy returns DENY.

## /switch API example

```http
POST /v1/skills/switch/preflight
Authorization: Bearer <agent-token>
X-HC-Agent-ID: agent:finance
Content-Type: application/json
```

```json
{
  "subject": "agent:finance",
  "target_model_id": "model-target",
  "resource": "model:model-target",
  "credential_reference": "env:TARGET_PROVIDER_API_KEY",
  "health_entity_id": "model-target",
  "optimization": {
    "task_type": "reasoning",
    "current_model_id": "model-current",
    "input_tokens": 1000,
    "output_tokens": 1000,
    "minimum_quality": 0.8,
    "candidates": [
      {
        "model_id": "model-current",
        "provider": "provider-a",
        "input_usd_per_million": 5,
        "output_usd_per_million": 10,
        "quality_score": 0.9,
        "estimated_latency_ms": 200,
        "data_region": "eu"
      },
      {
        "model_id": "model-target",
        "provider": "provider-b",
        "input_usd_per_million": 1,
        "output_usd_per_million": 2,
        "quality_score": 0.95,
        "estimated_latency_ms": 100,
        "data_region": "eu"
      }
    ]
  },
  "risk": {
    "agent_id": "agent:finance",
    "action": "model.switch",
    "resource": "model:model-target",
    "data_sensitivity": "public",
    "privilege_level": "standard"
  }
}
```

The resource must exactly equal `model:{target_model_id}`. The risk subject/action/resource must match the request. Credential references must use `env:NAME`; the runtime only checks presence and never returns the secret. The preflight evaluates explicit policy, risk, target eligibility, optimizer preference and recent resource health. A `switch_candidate` recommendation means those checks passed; it is not permission or capability to execute.

**Live switching is deliberately disabled.** There is no registered provider adapter or trusted live failover orchestrator yet. The response always sets `execution_mode= recommendation_only`, `executed=false` and `ready_for_execution=false`, even when every preflight check passes. A future adapter must implement PEP enforcement, canary, health confirmation and rollback before live switching is enabled.

## MCP host integration

Install the optional MCP dependency in the backend environment:

```bash
pip install '.[mcp]'
hidden-core-mcp
```

Configure the host to launch `hidden-core-mcp` as a stdio MCP server using the backend virtual environment's executable. The server exposes `ghost_simulate` and `switch_preflight` alongside risk, telemetry, optimizer and alert tools. The MCP stdio process has its own in-process policy and resilience instances; it does not automatically share the API process's in-memory policies, admin settings or live health history. Use the authenticated REST endpoints when decisions must reflect the running API's live state. Both MCP tools retain the same no-side-effect guarantees.

## Operational and security boundaries

- Skills consume technical metadata only; they never inspect prompts, documents, RAG chunks or business payloads.
- Ghost and switch preflights do not write audit, telemetry or risk history.
- A simulation or preflight is not a signed authorization permit.
- Any real protected action must still be enforced by a trusted PEP and consume a short-lived signed permit.
- The switch skill cannot change provider routes, model settings, credentials or traffic weights.
- The default policy engine is default-deny for unmatched actions; operators must provision an explicit `model.switch` allow policy before a switch preflight can pass policy evaluation.
