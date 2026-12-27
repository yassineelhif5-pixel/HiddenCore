# P6 — HCP-TX account-bound transaction envelope

## Status

P6 introduces a first implementation of the workload-side transaction envelope and
a verifier library. It is not yet wired into every API, connector, MCP tool or
LLM-provider egress boundary. It is not a production security certification.

## Security model

HCP-TX binds each signed transaction to a provisioned non-human service account.
A request is accepted only when the verifier has an independently trusted account
record and validates all of the following:

1. Tenant, service-account, workload, environment and issuer identity.
2. Stable account fingerprint computed by Hidden Core from canonical identity claims.
3. Public-key thumbprint and key ID from the trusted account record.
4. Ed25519 proof of possession of the matching private key.
5. Exact audience, action, resource and canonical payload digest.
6. Short validity window, request ID and cryptographically random nonce.
7. Atomic one-time nonce consumption in the shared replay store.

The caller cannot choose its own trusted identity record. The deployment must
resolve it from an independently administered registry before calling
verify_transaction.

## Fingerprints

- account_fingerprint is SHA-256 over a domain-separated canonical identity
  tuple: tenant ID, service-account ID, workload ID, environment and issuer.
  It remains stable during key rotation.
- key_thumbprint is SHA-256 over the raw Ed25519 public key. It changes when
  the key changes and prevents a key from being silently substituted.
- payload_sha256 is SHA-256 over canonical UTF-8 JSON with sorted keys,
  compact separators and non-finite numbers rejected.

Private keys are never included in the envelope, registry, logs or repository.
The signer receives its private seed from a workload-local secret provider or
KMS/HSM integration; this module does not implement that provider.

## Signature construction

The Ed25519 signature covers the complete versioned envelope, including account
fingerprint, key thumbprint, audience, action, resource, payload digest, expiry,
request ID and nonce. A domain-separation prefix
(HCP-TX:TRANSACTION-SIGNATURE:V1) prevents cross-protocol signature reuse.

HCP-TX composes standard SHA-256 and Ed25519 primitives. It deliberately does not
invent a proprietary cipher or signature algorithm. The protocol's differentiator
is its account binding, canonical transaction envelope, domain separation,
independent trust lookup and fail-closed verification sequence.

## Failure behavior

Unknown or mismatched identity, wrong environment/audience, payload mutation,
invalid signature, expired proof, replay, malformed canonical data or unavailable
replay storage raises a typed verification error. The caller must translate every
such error to DENY and must not invoke the protected operation.

Redis must be shared, TLS-protected and configured identically across replicas
for distributed anti-replay. The in-memory replay store is suitable only for
single-process tests/development and is not a production guarantee.

## API and deployment integration still required

- Add a durable, admin-managed service-account trust registry with versioning,
  approvals, audit, staged key rotation and emergency revocation.
- Add a KMS/HSM-backed signer adapter; do not persist private seeds in PostgreSQL,
  Redis, .env, browser code or application logs.
- Bind authenticated mTLS certificate identity to the same service-account
  fingerprint and public-key thumbprint.
- Add a separately deployed HC-TRIAD verifier with its own service identity,
  trust domain, network policy and signing key.
- Integrate HCP-TX validation into the central PEP and make TRIAD mandatory for
  configured high-impact actions and outbound AI-provider egress.
- Add OIDC/WebAuthn operator approvals (Identity B) and independent PDP proof
  validation for actions requiring human approval.
- Add durable chain state, signed audit checkpoints, revocation distribution,
  monitoring and incident-response procedures.
- Add cross-replica Redis integration tests, concurrency tests, key-rotation
  tests and independent penetration testing.

## Integration contract

The intended call sequence is:

1. Resolve the service account from a trusted server-side registry.
2. Verify the signed HCP-TX envelope and atomically consume its nonce.
3. Verify the signed PDP decision and required Identity B approval using HC-TRIAD.
4. Verify the C attestation and signed PEP permit.
5. Invoke the protected callback only after every required check succeeds.
6. Record the decision and evidence in a durable tamper-evident audit store.

No dashboard flag, agent self-report or caller-supplied fingerprint is a trust
source. A missing dependency or unknown verification state must fail closed.
