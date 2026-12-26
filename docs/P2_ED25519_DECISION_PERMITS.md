# HC-PEP Ed25519 decision permits

## Purpose

HC-PEP can issue short-lived decisions signed with Ed25519. This separates the decision-signing private key from downstream permit verifiers: the issuer keeps the private key, while trusted PEPs receive only the public key.

## Configuration

The compatibility default remains HMAC-SHA256:

```dotenv
HC_PEP_DECISION_ALGORITHM=hmac-sha256
HC_PEP_SIGNING_KEY=<at-least-32-random-bytes>
```

To enable Ed25519 decision signatures on the issuing API:

```dotenv
HC_PEP_DECISION_ALGORITHM=ed25519
HC_PEP_ED25519_PRIVATE_KEY=<base64url-encoded-32-byte-raw-private-seed>
HC_PEP_ED25519_KEY_ID=pep-2026-01
```

Generate and provision keys using an approved secret-management process. Never commit private keys, put them in browser code, or expose them in API responses. The private key belongs only to the decision issuer. Provision the corresponding 32-byte raw public key (base64url encoded) to each downstream verifier over a trusted channel.

The returned permit contains `signature_algorithm: "ed25519"`, a `key_id`, and a signature prefixed with `ed25519=`. The key ID is part of the signed canonical payload. Downstream deployments must map the key ID to the expected public key; do not accept a key supplied by the permit itself.

## Verification

A downstream PEP uses `PermitVerifier.execute(..., secret=None, ed25519_public_keys={"pep-2026-01": "<trusted-public-key>"})`. The mapping is trusted verifier configuration, keyed by the exact `key_id` in the permit. The verifier rejects unknown key IDs, malformed key IDs, missing `ed25519=` signature prefixes, invalid signatures, scope mismatches, expired permits and replayed decision IDs before invoking an ALLOW callback. It never accepts a public key supplied by the permit itself.

The mapping supports an overlap window for rotation: provision the new key ID before the issuer switches, then remove the old key ID to revoke it. Distribution, synchronization and audited change control for this mapping remain deployment responsibilities; signed remote revocation distribution and certificate-backed key lifecycle are not included in this increment.

## Security boundaries and limitations

- HMAC remains the default to avoid silently changing existing deployments.
- Ed25519 request signatures and Ed25519 decision signatures are separate key domains. Never reuse workload private keys as PEP decision-signing keys.
- The API currently requires the existing workload bearer credential in addition to the request signature.
- This is a signed permit primitive, not a complete independent HC-TRIAD verifier or proof that every application resource is protected by a PEP.
- Configure a shared Redis replay store for cross-replica one-time permit consumption. The in-memory fallback is process-local.
- CI tests are not a security certification. Perform threat modelling, key-management review and independent penetration testing before production use.
