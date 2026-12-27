# Guarded external HTTP adapter

`hidden_core.adapter.GuardedHTTPClient` is a synchronous outbound HTTP adapter for services that need to place HIDDEN CORE PEP in front of API calls.

## Execution sequence

1. The adapter checks the exact HTTPS destination origin against an explicit allowlist.
2. It calls `PEPClient.execute()`; that client authenticates the workload and verifies the short-lived HMAC or Ed25519 decision permit.
3. Only a verified `allow` invokes the local HTTP operation. `hold`, `deny`, invalid signatures, expiry and control-plane failures prevent the downstream call.
4. The adapter disables redirects and retries, enforces a response-size limit, and returns the downstream response.
5. For HTTP 429/5xx, transport failures, oversized responses or configured latency breaches, it sends a metadata-only signal to `POST /v1/route/evaluate`.

## Example

```python
from hidden_core.client import PEPClient
from hidden_core.adapter import GuardedHTTPClient

with PEPClient(
    base_url="https://hidden-core.example",
    agent_id="agent:billing",
    workload_secret=workload_secret,
    decision_verification_public_keys={
        "pep-signing-2026": "BASE64URL_RAW_ED25519_PUBLIC_KEY",
    },
) as pep:
    with GuardedHTTPClient(
        pep_client=pep,
        allowed_origins=["https://billing.partner.example"],
        control_plane_url="https://hidden-core.example",
        observe_latency_ms=1200,
    ) as api:
        response = api.request(
            "POST",
            "https://billing.partner.example/v1/invoices",
            action="invoice.create",
            resource="invoice:2026-001",
            headers={"Authorization": f"Bearer {partner_token}"},
            json={"amount": 250},
            idempotent=False,
        )
```

## Security boundaries

- The workload HMAC secret, decision verification keys, partner credentials and business payload remain in the calling service. Never place secrets or body content in `context`, `risk`, `action` or `resource`.
- Configure the `HC_AGENT_TOKENS` entry for the same agent ID. The per-agent credential is used as the bearer token and HMAC workload secret for HIDDEN CORE requests; it is never sent to the downstream API. Store it in a secret manager.
- Exact HTTPS origin allowlisting and disabled redirects reduce SSRF and redirect risks. Also enforce outbound network egress policy at the host/container/network layer; hostname allowlisting alone does not pin DNS resolution.
- Route telemetry is best effort. A telemetry outage never masks the downstream response. It is advisory and occurs after the call; it cannot undo a side effect or retroactively block it.
- No automatic retry, fallback, failover or schema rewriting occurs. Do not retry non-idempotent operations based solely on a route recommendation.
- The adapter is synchronous and buffers responses up to the configured size limit. Use a purpose-built streaming adapter for large downloads or streaming APIs.
- The adapter protects only calls that pass through it. Remove alternate direct-call paths at the integration boundary.
