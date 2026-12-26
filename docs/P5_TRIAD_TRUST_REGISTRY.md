# P5 — HC-TRIAD trust registry

## Purpose

P5 adds a versioned public-key trust snapshot for the four cryptographic roles:
- `workload`: Identity A.
- `approval`: Identity B.
- `pdp`: the Ed25519 policy decision signer.
- `verifier`: Identity C.

The registry stores public keys only. Workload, approval, PDP and verifier private keys remain in their own trust domains.

## Configuration schema

Set `HC_TRIAD_TRUST_REGISTRY` to a JSON document with schema version 1:

```json
{
  "version": 1,
  "keys": {
    "workload": {
      "agent:finance": {
        "finance-2026-01": {
          "public_key": "BASE64URL_32_BYTE_PUBLIC_KEY",
          "not_before": 1798761600,
          "not_after": 1814390400,
          "revoked_at": null
        }
      }
    },
    "approval": {},
    "pdp": {},
    "verifier": {}
  }
}
```

All timestamps are Unix seconds. `not_before`, `not_after` and `revoked_at` are optional. A key is rejected before `not_before`, at or after `not_after`, and at or after `revoked_at`. Missing or inactive keys fail closed.

The current registry supports overlapping key IDs: publish the new key with its future activation time, retain the old key during the overlap, then set the old key's `revoked_at` or remove it. A registry update must be distributed consistently to all verifier and PEP instances.

PDP keys use the identity ID `pdp`; verifier keys use the verifier ID carried in the C attestation (default `hc-triad-verifier`). Workload and approval entries are keyed by their actual identity IDs.

## Runtime usage

`TriadKeyRegistry.from_env()` loads and validates the registry. Pass the snapshot to `HCTriadVerifier(trust_registry=...)`. The downstream `PermitVerifier.execute()` can receive the same trusted snapshot as `triad_trust_registry=...` when `require_triad_attestation=True`, so it resolves C's public key by verifier identity and key ID rather than trusting a key carried by the attestation.

The registry validates key encoding, identity type, key ID, timestamps and non-empty validity windows at load time. Key lookup rejects unknown, not-yet-valid, expired and revoked keys.

## Security boundary and remaining work

This is a static, in-process trust snapshot. It is not a managed CA, certificate lifecycle service, remote KMS/HSM integration, live revocation feed or atomic multi-region trust distribution. Update/reload procedures, administrator authorization, audit of registry changes and rollback controls remain deployment responsibilities. mTLS certificate validation is not implemented by this registry.
