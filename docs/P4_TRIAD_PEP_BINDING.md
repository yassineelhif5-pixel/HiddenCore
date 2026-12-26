# P4 — HC-TRIAD binding to signed PEP permits

## Request binding

The authorization API returns a signed permit containing:
- `request_id`: the authenticated workload nonce from the authorization request, allowing the workload to know the identifier before it creates the independent TRIAD proof.
- `request_digest`: SHA-256 of the canonical JSON request metadata.
- `policy_version`: the configured `HC_POLICY_VERSION` value (defaults to `policy-v1`).

The three values are part of the signed decision payload. Changing any of them invalidates the permit signature.

## Identity C verifies the policy decision too

The independent verifier does not accept a free-form `pdp_decision="allow"` input. It requires a `PDPDecisionProof` carrying the signed decision envelope, and verifies its Ed25519 signature against a trusted `pdp_public_keys` key-ID map. The decision must match Identity A's workload, request ID, digest, action, resource and policy version. It also checks the decision expiry.

This is important: C independently validates both the A workload proof and the PDP's signed decision before producing its own short-lived attestation. Identity B approval, when required, is separately verified and bound to the same request. A policy waiver is trusted only when the signed PDP decision includes `approval_waived=true`; the verifier does not accept a caller-supplied waiver flag.

## Enforce at the downstream PEP

The reusable `PermitVerifier.execute()` supports an opt-in fail-closed mode:

```python
result = verifier.execute(
    permit,
    secret=None,
    subject=agent_id,
    action=action,
    resource=resource,
    operation=protected_callback,
    triad_attestation=attestation,
    triad_trust_registry=trusted_key_registry,
    require_triad_attestation=True,
)
```

When required, the PEP:
1. Requires an Ed25519-signed permit (HMAC permits are rejected in TRIAD-required mode).
2. Verifies the permit signature and exact subject/action/resource scope.
3. Verifies C's attestation against the permit's request ID, PDP decision ID, workload, request digest, action, resource and policy version.
4. Checks the attestation expiry.
5. Atomically consumes the one-time permit.
6. Invokes the protected callback only after all checks pass.

Missing, invalid, expired or mismatched evidence returns DENY without invoking the callback. Replay-store unavailability also fails closed.

## Configuration and trust

The deployment must provision separate Ed25519 public keys for A, B, the PDP signer and C. The PEP's TRIAD-required mode requires a `TriadKeyRegistry` snapshot and resolves the PDP and verifier public keys by their signed identity and key IDs; it does not accept a key supplied by the permit or attestation. The private keys remain in their respective trust domains. The registry is currently a static in-process snapshot, not a managed CA, KMS/HSM or live revocation feed.

The PEP option is opt-in. The API does not globally require TRIAD and no automatic middleware intercepts every connector, database action or LLM egress. Deployments must explicitly enable `require_triad_attestation=True` at each protected operation boundary.

## Remaining work

- Independent C verifier service with its own network/security boundary.
- mTLS and short-lived X.509 certificate validation, rotation and revocation.
- OIDC/WebAuthn operator approval workflow and session binding.
- Managed key registry, key rotation/revocation distribution and KMS/HSM integration.
- Durable previous-chain state and signed audit checkpoints.
- Mandatory PEP integration for connectors, tools, model routing and outbound AI data egress.
- Integration, concurrency, failure-injection and penetration testing.
