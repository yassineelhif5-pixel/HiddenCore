# Security Policy

HIDDEN CORE is experimental. Do not deploy it as a production security boundary or use it to protect sensitive or regulated data without independent assessment.

## Reporting

Do not open public issues containing exploit details, credentials, personal data, or sensitive document samples. Use GitHub private vulnerability reporting if enabled, or contact the maintainers privately through the repository owner profile.

## Design commitments

- No secret or undocumented backdoor access.
- Fail closed for policy errors on protected operations.
- Keep authentication and authorization separate.
- Never commit secrets; use a secret manager or environment injection.
- State the limits of audit integrity claims. A local hash chain cannot stop an attacker with full control of storage from rewriting the entire chain.
- Production use requires external identity, protected key storage, hardened deployment, monitoring, backups, and penetration testing.
