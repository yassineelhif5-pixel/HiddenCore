# Implementation status: INITIAL CRYPTOGRAPHIC LIBRARY ONLY

`backend/src/hidden_core/triad.py` now provides initial Ed25519 proof verification for Identity A (workload) and Identity B (approval), policy-version and optional previous-chain-hash checks, atomic nonce consumption through the replay-store abstraction, and a short-lived Identity C signed attestation with a PEP-side verification helper. This is a library primitive with unit tests, not a deployed independent verifier service. `HCTriadVerifier` also validates an Ed25519-signed PDP decision against a trusted PDP key-ID map before signing C's attestation. `PermitVerifier.execute()` can require that C attestation and bind it to a signed Ed25519 permit's request ID, PDP decision ID, workload, digest, action, resource and policy version when `require_triad_attestation=True`; this mode is opt-in and not enabled automatically by the API. See [P4 PEP binding](P4_TRIAD_PEP_BINDING.md). Automated mTLS certificate issuance/renewal, certificate revocation feeds, OIDC/WebAuthn approval sessions, remote trust-registry distribution, KMS/HSM integration, durable chain state and deployment-wide PEP integration remain unimplemented. An optional Caddy mTLS gateway profile validates client certificates and binds leaf fingerprints to agent identities; it is not a full certificate lifecycle service. See [P5 trust registry](P5_TRIAD_TRUST_REGISTRY.md).

# HC-TRIAD: Three-Identity Security Protocol

## Purpose

HC-TRIAD is a transparent, independently operated authorization protocol for sensitive HIDDEN CORE operations. It is not a hidden account, backdoor, recovery password, or secret bypass. All identities, decisions, key rotations, denials, and emergency procedures must be documented and auditable.

## Three independent identities

### Identity A — Workload / cryptographic chain account
- A dedicated non-human service identity, unique per workload and environment.
- Authenticates with mutual TLS (mTLS) using a short-lived X.509 client certificate.
- Signs a canonical request envelope with an Ed25519 private key held in a KMS/HSM or workload identity provider.
- Supplies a signed chain reference: request ID, previous event hash, workload identity, action, resource, timestamp, nonce, and expiry.
- The private key is never exported to application configuration or stored in source control.

### Identity B — Operator / approval account
- A separate human or service approval identity, never sharing Identity A's credentials or machine.
- Authenticates with OIDC Authorization Code + PKCE, phishing-resistant WebAuthn/passkey MFA, and a short-lived session.
- A password, where required by the identity provider, is verified using Argon2id (unique random salt and calibrated parameters); passwords are never encrypted or stored reversibly by HIDDEN CORE.
- For sensitive approvals, signs the exact request digest and decision with a separate Ed25519 key protected by the identity provider/KMS.
- Approval is bound to the request digest, action, resource, expiry, and one-time nonce; it cannot be replayed for another operation.

### Identity C — Independent verifier account
- A separate verifier service identity, isolated from the workload and operator execution environments.
- Uses its own mTLS certificate and Ed25519 verification key trust store.
- Verifies A's signature, B's approval signature, certificate validity/revocation, nonce/expiry, request digest, previous-chain hash, policy version, and risk decision.
- Has no permission to modify workload data or approve its own requests.
- Returns a signed, short-lived verification attestation to the Policy Enforcement Point (PEP).

## Authorization algorithm

For a sensitive operation, require all of the following:

1. A presents a valid mTLS identity and signs the canonical request envelope.
2. HC-RISK calculates the risk score using trusted adapter attributes.
3. If policy/risk requires approval, B independently reviews the exact operation and signs its digest. For low-risk operations, policy may explicitly waive human approval, but never waives A authentication or C verification.
4. C independently verifies both proofs, certificate status, request freshness, chain continuity, policy version, and the risk threshold.
5. The PEP executes only if the verifier attestation is valid, unexpired, bound to the same request digest, and the PDP decision is ALLOW.
6. The outcome and evidence are appended to a tamper-evident audit log. Failure, timeout, mismatch, missing evidence, or verifier unavailability results in DENY for protected operations.

Conceptual decision:

`ALLOW = A_valid AND (B_approved OR policy_waives_B) AND C_valid AND PDP_allow AND PEP_ready`

Any false or unknown term means DENY. The verifier must not trust a boolean such as `context_verified=true` supplied by an LLM or workload; it validates signed evidence itself.

## Cryptographic standards and rules

- Transport: TLS 1.3; mTLS for service-to-service traffic. Disable obsolete TLS versions and weak cipher suites.
- Workload and approval signatures: Ed25519. Use separate keys and key IDs for A, B, and C.
- Authenticated encryption: AES-256-GCM for sensitive stored payloads; a fresh cryptographically random 96-bit nonce for every encryption under a given key. Never reuse a nonce with the same key.
- Key derivation: HKDF-SHA-256 with explicit context labels and independent derived keys. Do not reuse signing keys as encryption keys.
- Password hashing: Argon2id with unique salts and parameters calibrated to the deployment; use a vetted identity provider where possible. Never use reversible password encryption, plaintext, MD5, or SHA-1.
- Integrity chain: SHA-256 hash chaining over canonical, versioned event envelopes; sign periodic checkpoints with a dedicated audit-signing key and export them to immutable/WORM storage.
- Randomness: use the operating system CSPRNG for keys, salts, nonces, and challenges.
- Key storage: KMS/HSM or managed workload identity. Secrets must not appear in Git, logs, telemetry, browser code, container images, or environment dumps.
- Rotation: support key IDs, overlapping trust during controlled rotation, revocation, expiry, and emergency replacement. Record every rotation as an audit event.
- Data minimization: encrypt restricted data at rest, redact secrets from logs, and retain only the minimum evidence required.

## Risk and enforcement rules

- HC-RISK critical (75–100): block by default; require a separately authorized break-glass workflow only if explicitly defined by organizational policy.
- HC-RISK high (50–74): require Identity B approval and Identity C verification.
- HC-RISK medium (25–49): monitor; policy may require approval depending on resource sensitivity.
- HC-RISK low (0–24): still require A authentication, C verification, and PDP authorization.
- Any signature mismatch, invalid certificate, revoked key, replayed nonce, expired proof, broken hash chain, policy version mismatch, or unavailable verifier: deny and alert.
- A break-glass path must be time-limited, multi-person approved, strongly authenticated, separately monitored, and fully auditable. It must never be a hidden bypass.

## Deployment boundaries

Run the verifier in a separate security boundary/account/project, with separate administrators and credentials. Use least privilege, network segmentation, immutable audit export, and independent monitoring. The PEP must be deployed at the resource boundary; a dashboard recommendation alone does not enforce a block.

## Implementation status

The current repository implements an initial HC-TRIAD cryptographic library: Ed25519 verification for Identity A workload proofs, optional Identity B approval proofs, signed PDP decision verification, policy-version and optional chain-hash checks, shared replay-store nonce consumption, and short-lived Identity C attestations. A reusable PEP verifier can require the attestation and resolve PDP/verifier keys from a versioned trust snapshot with activation, expiry and revocation timestamps. This is not yet a separately deployed verifier service and does not provide mTLS certificate lifecycle, KMS/HSM integration, OIDC/WebAuthn approval sessions, durable chain state, remote registry distribution, or automatic enforcement at every resource and LLM egress boundary. Do not make a production security claim until those controls are implemented and independently tested.
