# P0 — Workload identity and Policy Enforcement Point

## Scope implemented in this phase

This phase introduces an initial signed workload request protocol and a reusable PEP primitive.

### Workload request authentication

The `POST /v1/pep/authorize` endpoint requires all of the following:
- `X-HC-Agent-ID`: provisioned agent identity.
- `Authorization: Bearer <agent-secret>`: the unique secret already assigned to that agent in `HC_AGENT_TOKENS`.
- `X-HC-Timestamp`: Unix timestamp within a 60-second clock-skew window.
- `X-HC-Nonce`: random URL-safe nonce, 16–128 characters.
- `X-HC-Signature`: HMAC-SHA256 signature of a canonical request envelope.

The signature covers protocol version, agent ID, HTTP method, path, timestamp, nonce and SHA-256 of canonical JSON request metadata. This prevents a captured signature from being replayed for another operation, route, payload or method.

A nonce is accepted once per agent. Stale timestamps, invalid signatures, quarantined identities, unknown agents and replayed nonces are rejected.

### Ed25519 V2 workload signatures

The authorization endpoint also supports an asymmetric Ed25519 request signature selected with `X-HC-Signature-Algorithm: ed25519`. The request must include `X-HC-Key-ID` and an `X-HC-Signature` value formatted as `ed25519=<base64url-signature>`. The signature covers a canonical, versioned envelope containing the workload ID, key ID, HTTP method, exact path, timestamp, nonce and SHA-256 digest of canonical JSON operation metadata.

Provision public keys only in the HIDDEN CORE server environment using `HC_AGENT_PUBLIC_KEYS`, a JSON object mapping agent IDs to key-ID/public-key maps. Each public key is the base64url-encoded 32-byte raw Ed25519 key. Example shape:

```json
{
  "agent:finance": {
    "finance-2026-01": "BASE64URL_RAW_ED25519_PUBLIC_KEY",
    "finance-2026-07": "NEXT_BASE64URL_RAW_ED25519_PUBLIC_KEY"
  }
}
```

Private keys remain with workload owners and must never be copied into HIDDEN CORE, source control, logs or browser code. Multiple key IDs allow a controlled overlap during rotation; removing a key ID revokes it. Once an agent has an Ed25519 public key registered, the API rejects legacy HMAC signatures for that agent to prevent algorithm downgrade. The current Shield perimeter still requires the existing per-agent bearer credential in addition to the Ed25519 signature. This is therefore an additional asymmetric proof, not yet a replacement for bearer authentication or mTLS.

The signed PEP decision returned by the endpoint uses HMAC-SHA256 by default. It can be switched explicitly to Ed25519 with `HC_PEP_DECISION_ALGORITHM=ed25519`, `HC_PEP_ED25519_PRIVATE_KEY` and `HC_PEP_ED25519_KEY_ID`; see [P2 Ed25519 decision permits](P2_ED25519_DECISION_PERMITS.md). The initial HC-TRIAD cryptographic library now verifies A's workload proof, optional B approval proof, policy version and chain reference, and signs a short-lived C attestation. This is not yet a deployed independent verifier service or a full mTLS/OIDC/PEP integration.

### Policy Enforcement Point

The `PolicyEnforcementPoint.execute()` library method evaluates the deterministic policy and optional HC-RISK assessment before invoking a protected callback:
- `deny`: callback is never invoked.
- `hold`: callback is never invoked; an approval process must resolve the hold. High-impact actions (delete, purge, export, permission, credential, secret, publish, share) are held when risk metadata is omitted.
- `allow`: callback is invoked only after successful evaluation.

HC-RISK recommendations of `block` become `deny`; `require_approval` becomes `hold`. A `monitor` recommendation does not override an explicit policy allow.

The remote `/v1/pep/authorize` endpoint returns a short-lived (maximum 15 seconds) HMAC-signed decision scoped to the exact subject, action and resource. It uses a separate server-only `HC_PEP_SIGNING_KEY` (minimum 32 bytes; generate a random value with `openssl rand -hex 32`), never the workload's request secret, so an agent cannot forge its own ALLOW permit. A downstream PEP can use `PermitVerifier.execute()` with the separately provisioned PEP verification key immediately before the protected side effect. The verifier checks signature, exact scope, expiry and one-time use before invoking its callback.

## Important limits

This is an initial symmetric HMAC protocol, **not** mTLS, Ed25519, certificate-bound identity or HC-TRIAD. Workload secrets remain bearer-equivalent shared secrets and require secure provisioning and rotation. The PEP signing key must be provisioned only to the decision service and trusted downstream PEPs, never to the workload agent.

Nonce and consumed-permit stores use the shared replay-store abstraction. When `HC_REDIS_URL` is configured, Redis `SET NX EX` provides atomic one-time consumption across workers and replicas; use a TLS-protected Redis endpoint and the same namespace/configuration for every replica. If Redis is unavailable, workload authentication rejects the request and permit verification denies execution (fail closed). Without `HC_REDIS_URL`, the bounded in-memory fallback remains process-local and is suitable only for development or a single process. A production rollout still requires workload secret management, key rotation/revocation, Redis availability/HA controls, and independent protocol review.

The PEP only controls a protected side effect when `execute()` or `PermitVerifier.execute()` is placed at that actual action boundary. Calling `/v1/pep/authorize` alone only obtains a signed decision; it does not stop another application from bypassing the PEP. Integrations must fail closed if the decision service or verifier is unavailable.

HIDDEN CORE remains metadata-only. The protocol signs operation metadata and never reads prompts, documents, RAG results, database rows or business payloads.
