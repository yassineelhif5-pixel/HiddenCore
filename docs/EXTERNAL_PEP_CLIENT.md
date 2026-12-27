# External PEP Client SDK

The Python SDK at `hidden_core.client.PEPClient` authorizes a protected operation before invoking its local callback.

## Security flow

1. The adapter sends only technical operation metadata to `POST /v1/pep/authorize`.
2. The request is authenticated with the provisioned per-agent HMAC secret, timestamp and one-time nonce.
3. HIDDEN CORE evaluates policy and risk and returns a short-lived signed decision.
4. The SDK verifies the decision signature, exact operation binding, request digest, nonce and validity window.
5. The callback runs only for a verified `allow` decision with no pending approval.

Any network, HTTP, parsing, signature, binding or expiry failure raises an exception before the callback is called. The SDK does not retry the protected operation and does not send its business payload to HIDDEN CORE.

## HMAC decision verification

Configure `HC_PEP_DECISION_ALGORITHM=hmac-sha256` (the default) and `HC_PEP_SIGNING_KEY` with a random secret of at least 32 bytes. Provide the same secret to the SDK:

```python
from hidden_core.client import PEPClient

with PEPClient(
    base_url="https://hidden-core.example",
    agent_id="agent:billing",
    workload_secret=workload_secret,
    decision_verification_key=pep_signing_key,
) as pep:
    result = pep.execute(
        action="document.read",
        resource="document:invoice-123",
        operation=lambda: billing_service.read_invoice("invoice-123"),
    )
```

## Ed25519 decision verification

Configure the server with `HC_PEP_DECISION_ALGORITHM=ed25519`, `HC_PEP_ED25519_PRIVATE_KEY` and `HC_PEP_ED25519_KEY_ID`. Keep the private key only on the HIDDEN CORE server. Pin the matching raw 32-byte public key in each client using unpadded base64url encoding and the exact key ID:

```python
with PEPClient(
    base_url="https://hidden-core.example",
    agent_id="agent:billing",
    workload_secret=workload_secret,
    decision_verification_public_keys={
        "pep-signing-2026": "BASE64URL_RAW_ED25519_PUBLIC_KEY",
    },
) as pep:
    result = pep.execute(
        action="document.read",
        resource="document:invoice-123",
        operation=lambda: billing_service.read_invoice("invoice-123"),
    )
```

Unknown key IDs, malformed signatures and signatures that do not verify are rejected. Rotate keys by distributing the next public key before switching the server's active key ID, then remove the retired key after the transition window.

## Risk metadata example

For sensitive operations, provide trusted risk metadata that matches the exact action and resource:

```python
risk = {
    "agent_id": "agent:billing",
    "action": "invoice.export",
    "resource": "invoice:2026-001",
    "data_sensitivity": "confidential",
    "privilege_level": "standard",
    "external_destination": False,
    "irreversible": False,
    "bulk_operation": False,
    "anomaly_score": 0,
    "requests_per_minute": 1,
    "context_verified": True,
}
```

## Operational limitations

- Workload request authentication in this SDK currently uses HMAC-SHA256. Ed25519 support in this release applies to decision permits.
- Use the SDK inside the service that owns the protected side effect. A client-side check cannot protect alternate execution paths that bypass it.
- Permits are short-lived and bound to the exact subject, action, resource and request digest; they are not reusable bearer tokens.
- The SDK does not implement distributed transactions, idempotency, automatic retries, provider failover or approval workflows. The caller must ensure the callback is the only path to the protected side effect.
