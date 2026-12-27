# External PEP Client SDK

The Python SDK at `hidden_core.client.PEPClient` lets an external service authorize a protected operation before invoking its local callback.

## Security flow

1. The adapter sends only operation metadata (`subject`, `action`, `resource`, optional technical context and risk metadata) to `POST /v1/pep/authorize`.
2. The request is authenticated with the provisioned workload HMAC secret, a timestamp and a one-time nonce.
3. HIDDEN CORE evaluates policy and risk and returns a short-lived signed decision.
4. The SDK verifies the decision signature, exact operation binding, request digest, nonce, and validity window.
5. The callback runs only for a verified `allow` decision with no pending approval.

Any network, HTTP, parsing, signature, binding or expiry failure raises an exception before the callback is called. The SDK does not retry the protected operation and does not send its business payload to HIDDEN CORE.

## Example

```python
from hidden_core.client import PEPClient, AuthorizationDenied

with PEPClient(
    base_url="https://hidden-core.example",
    agent_id="agent:billing",
    workload_secret=workload_secret,  # provision from a secret manager
    decision_verification_key=pep_signing_key,  # same HMAC key as HC_PEP_SIGNING_KEY
) as pep:
    try:
        result = pep.execute(
            action="invoice.export",
            resource="invoice:2026-001",
            context={"environment": "production", "request_id": "req-123"},
            risk={
                "agent_id": "agent:billing",
                "action": "invoice.export",
                "resource": "invoice:2026-001",
                "data_sensitivity": "confidential",
                "privilege_level": "service",
                "external_destination": False,
                "irreversible": False,
                "bulk_operation": False,
                "anomaly_score": 0,
                "requests_per_minute": 1,
                "context_verified": True,
            },
            operation=lambda: billing_service.export_invoice("2026-001"),
        )
    except AuthorizationDenied:
        # Keep the protected action stopped; route to approval or error handling.
        raise
```

## Configuration and limitations

- Provision a unique workload credential for each agent and keep it in a secret manager. Do not commit credentials.
- Configure `HC_PEP_SIGNING_KEY` to a separate random secret of at least 32 bytes and provide that same value to the SDK as `decision_verification_key`.
- This initial SDK supports HMAC workload authentication and HMAC-SHA256 decision verification only. It deliberately rejects Ed25519 decision permits until a trusted public-key registry is implemented.
- Use the SDK inside the service that owns the protected side effect. A client-side check alone cannot protect an operation that can be invoked through another path.
- The permit is short-lived and bound to the exact subject, action, resource and request digest. It is not a reusable bearer token.
- This SDK does not implement distributed transactions, idempotency, automatic retries, provider failover or approval workflows. The caller must ensure the callback is the only path to the protected side effect.
