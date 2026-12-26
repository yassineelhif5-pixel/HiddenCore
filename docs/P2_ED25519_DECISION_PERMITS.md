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

A downstream PEP uses `PermitVerifier.execute(..., secret=None, ed25519_public_key=<trusted-public-key>)`. The permit also carries a request ID (derived from the authenticated workload nonce), SHA-256 request digest and policy version. When HC-TRIAD enforcement is required, set `require_triad_attestation=True` and supply both `triad_attestation` and `triad_verifier_public_key`. The verifier then requires C's attestation to match the permit request ID, workload, digest, action, resource and policy version before it consumes the permit or invokes the ALLOW callback. Missing or mismatched evidence fails closed.

The current library API accepts one configured Ed25519 public key per verifier call. A production key registry/rotation manager, signed revocation distribution and certificate-backed key lifecycle are not included in this increment.

## Security boundaries and limitations

- HMAC remains the default to avoid silently changing existing deployments.
- Ed25519 request signatures and Ed25519 decision signatures are separate key domains. Never reuse workload private keys as PEP decision-signing keys.
- The API currently requires the existing workload bearer credential in addition to the request signature.
- This is a signed permit primitive, not a complete independent HC-TRIAD verifier or proof that every application resource is protected by a PEP.
- Configure a shared Redis replay store for cross-replica one-time permit consumption. The in-memory fallback is process-local.
- CI tests are not a security certification. Perform threat modelling, key-management review and independent penetration testing before production use.
