# Relay Security and Threat Model

## Scope and trust boundaries

Relay is intended for small, controlled networks. TLS/WSS protects traffic
between each client and the Relay server.
The server terminates TLS, authenticates users, and routes plaintext messages
in memory. Therefore, the server host and its private key are trusted.

## Protected assets

- account names and password hashes;
- passwords while entered and transmitted;
- message contents and reply context;
- authenticated session identities and client roster;
- delivery/read acknowledgement integrity;
- TLS private key and certificate trust;
- server availability and bounded memory;
- security audit records.

## Threats, mitigations, and remaining risks

| Threat | Implemented mitigation | Remaining risk |
|---|---|---|
| Network eavesdropping | TLS for terminal TCP and WSS for browser traffic; certificate verification/pinning | A user who accepts the wrong self-signed certificate could trust an attacker. Verify the certificate fingerprint through a trusted channel. |
| Network tampering | TLS record integrity; strict JSON schemas and types | The trusted server can modify messages after decryption. Relay does not implement end-to-end signatures. |
| User impersonation | Username/password authentication before roster or messaging access; server-stamped session identity | Compromised credentials allow impersonation. There is no multi-factor authentication. |
| Password disclosure from storage | Per-user random salt and `scrypt` hashes; credential file ignored by Git | Weak passwords may still be guessed offline if hashes are stolen. Host filesystem permissions remain important. |
| Account enumeration | Generic `AUTH_FAILED`; dummy hash work for unknown users | Network timing can still vary; this is not a formally constant-time network service. |
| Online password guessing | Bounded failures, temporary per-username lockout, and audit events | An attacker can intentionally lock a known account. Lockout state resets with the process. |
| Forged sender identity | Router ignores client `DM.from` and stamps the authenticated session ID | A compromised authenticated session can send as that account until disconnected. |
| Forged read receipts | Only the stored recipient can acknowledge read; forwarding is idempotent | “Read” means displayed by the client, not understood by a human. |
| Message replay | Duplicate IDs are rejected while retained in the bounded store | An old ID may be reused after eviction or restart; there is no persistent replay ledger. |
| Cross-Site WebSocket Hijacking | Production server passes an explicit Origin allowlist | Misconfigured `--ws-origin` values could be too broad. The lab static page is served over HTTP. |
| Malformed or oversized input | Frame, field, body, identifier, and roster limits; strict fields | Many valid maximum-size messages can still consume resources. There is no per-client message-rate limiter. |
| Memory exhaustion | Message store is bounded by count | The store is count-bounded rather than byte-budgeted. |
| Connection/resource exhaustion | Setup/TLS timeouts and WebSocket queue/size limits | Thread-per-connection architecture is not designed for production-scale DoS resistance. |
| Abrupt network failure | EOF/error cleanup, idempotent disconnect, roster update | A silent half-open path may take time to detect because application heartbeats aren't implemented. |
| TLS private-key theft | Key is ignored by Git and remains on server | The development key is unencrypted on disk. Host compromise exposes it. |
| Audit disclosure/tampering | Audit records omit passwords and message bodies | Logs contain usernames, peer addresses, and timestamps and need filesystem protection. |
| Server compromise | Small dependency set, strict input handling, no persistent messages | Server compromise defeats transport confidentiality because the server is trusted. |

## Security assumptions

- Hosts and network are controlled by the operator.
- The certificate fingerprint is verified before trust.
- Only the certificate is distributed; the private key remains on the server.
- Users choose unique passwords of at least eight characters.
- `--insecure` is used only for isolated local debugging.

## Validation

Run `python selftest.py` after generating the local certificate. For remote
deployments, verify the certificate SANs and SHA-256 fingerprint through a
trusted channel before connecting.
