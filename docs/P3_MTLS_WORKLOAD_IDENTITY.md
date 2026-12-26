# P3 — mTLS workload identity binding

## Scope

This increment adds an opt-in mTLS gateway profile and binds each agent identity to one or more exact client-certificate SHA-256 fingerprints. The existing per-agent bearer credential remains mandatory. This is a second proof, not a replacement for bearer authentication.

## Files and activation

- `caddy/Caddyfile.mtls` requests and validates presented client certificates against `certs/client-ca.pem`.
- `docker-compose.mtls.yml` selects that Caddyfile and defaults `HC_MTLS_REQUIRED=true`.
- `HC_MTLS_AGENT_CERTS` maps each agent ID to an array of SHA-256 fingerprints of its client certificate DER.
- `HC_MTLS_REQUIRED=true` makes the API reject an agent request unless both its bearer token and the gateway-forwarded certificate fingerprint match the server-side registry.

Start with the mTLS overlay:

```bash
docker compose -f docker-compose.yml -f docker-compose.mtls.yml config
docker compose -f docker-compose.yml -f docker-compose.mtls.yml up -d --build
```

Provide the client CA certificate at `./certs/client-ca.pem`. Keep the CA private key offline or in a managed PKI; never mount it into the gateway or commit it. The gateway also needs its normal server certificate and private key under `./certs/fullchain.pem` and `./certs/privkey.pem`.

## Provisioning a workload

Issue a client certificate from the trusted client CA using your organization’s PKI. The certificate should be short-lived and uniquely assigned to one workload and environment. Compute its SHA-256 fingerprint:

```bash
openssl x509 -in agent-client.crt -noout -fingerprint -sha256
```

Normalize the fingerprint to 64 hexadecimal characters (colons may be omitted) and add it to the agent registry in the deployment secret store:

```dotenv
HC_MTLS_REQUIRED=true
HC_MTLS_AGENT_CERTS={"agent:finance":["0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"]}
```

The example fingerprint is illustrative only. Never copy it as a real certificate identity. The workload must present the client certificate during TLS and continue to send its own `X-HC-Agent-ID` and `Authorization: Bearer ...` headers.

## Trust boundary

Caddy validates the certificate chain and overwrites `X-HC-Client-Cert-Fingerprint` with its TLS client-certificate fingerprint placeholder after deleting any client-supplied header of the same name. The API container is not published to the host; keep it on the private Compose network and do not expose port 8000. Do not deploy the mTLS profile behind another proxy unless it preserves the authenticated client-certificate context and the trust boundary is reviewed.

The API matches the gateway-provided fingerprint against the server-side agent registry using constant-time comparisons. It rejects missing certificates, unknown fingerprints, malformed registries and quarantined agents. The registry accepts multiple fingerprints per agent for an explicit certificate-overlap window. Remove an old fingerprint to revoke that exact certificate at the application layer.

## Rotation and limitations

1. Issue a new certificate from the trusted client CA.
2. Add the new fingerprint beside the old fingerprint.
3. Deploy the registry, switch the workload to the new certificate, and verify traffic.
4. Remove the old fingerprint and redeploy to revoke it.

This increment does not issue certificates, manage CA keys, automate renewal, distribute CRLs/OCSP status, or provide a centralized certificate inventory. Certificate expiry and CA trust are validated by the TLS gateway; exact certificate allowlisting/revocation is enforced by the API registry. The existing bearer token is still required. Use a managed PKI and independent operational monitoring for production deployments.

The default Compose profile remains bearer-authenticated and does not request client certificates. Enable the mTLS overlay only after provisioning the client CA and per-agent fingerprints.
