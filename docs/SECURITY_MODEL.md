# Security Model

## Assets

Enterprise documents and metadata; prompts and retrieved context; service identities and keys; policy definitions and audit events; deployment artifacts and runtime configuration.

## Threats

Prompt injection and malicious retrieved content; agent confused-deputy behavior; unauthorized document access or export; credential theft; artifact/configuration tampering; audit deletion; denial of service; reverse engineering and reconnaissance.

## Controls

Deterministic authorization external to the LLM; default deny and least privilege; authenticated service calls (OIDC/mTLS planned); enforcement at every protected connector; secret-manager-backed credentials; signed artifacts; protected audit storage; rate limiting, backups, and restricted administration.

## Limitations

The API uses gateway authentication, application/admin bearer tokens and per-agent credentials; it supports HMAC/Ed25519 workload request signatures and optional Redis-backed replay protection. Policies, telemetry and audit remain prototype/in-memory. Do not expose it directly to untrusted networks or connect production documents. A hash chain detects some tampering but cannot prevent an actor with full storage control rewriting the whole chain. Reverse-engineering resistance is defense-in-depth, not guaranteed code secrecy on an adversary-controlled host.
