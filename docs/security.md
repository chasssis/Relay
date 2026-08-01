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
| Message delivered to the wrong person after reconnect | Peer ids are connection-scoped; neither client ever re-targets a message automatically, and `.retry`/the browser retry button refuse a recipient absent from the current roster | **Open.** The terminal still queues commands typed during backoff and runs them against the *next* generation, so a `.msg <old-id>` can reach whoever now holds that `username#NNNN`. The browser disables composing while disconnected and is not affected. Tracked for closure before the failure-evidence run. |
| Forged read receipts | Only the stored recipient can acknowledge read; forwarding is idempotent | “Read” means displayed by the client, not understood by a human. |
| Message replay | Duplicate IDs are rejected while retained in the bounded store | An old ID may be reused after eviction or restart; there is no persistent replay ledger. |
| Cross-Site WebSocket Hijacking | Production server passes an explicit Origin allowlist | Misconfigured `--ws-origin` values could be too broad. The lab static page is served over HTTP. |
| Malformed or oversized input | Frame, field, body, identifier, and roster limits; strict fields | Many valid maximum-size messages can still consume resources. There is no per-client message-rate limiter. |
| Memory exhaustion | Message store is bounded by count | The store is count-bounded rather than byte-budgeted. |
| Connection/resource exhaustion | Setup/TLS timeouts and WebSocket queue/size limits | Thread-per-connection architecture is not designed for production-scale DoS resistance. |
| Unreapable session behind a stalled write | Every accepted socket gets an `SO_SNDTIMEO` write deadline (`DEFAULT_WRITE_DEADLINE`, 10s); an expired write is fatal and evicts the session | A slow consumer is disconnected rather than throttled, and a peer that reads slowly but steadily is never disconnected. See "Bounded write deadline" below. |
| Abrupt network failure | EOF/error cleanup, idempotent disconnect, roster update, application heartbeat (`PING`/`PONG`) | A half-open path is detected within one heartbeat interval plus the PONG deadline (15s + 10s by default, configurable with `--heartbeat-interval` and `--heartbeat-timeout`), not instantly. |
| TLS private-key theft | Key is ignored by Git and remains on server | The development key is unencrypted on disk. Host compromise exposes it. |
| Audit disclosure/tampering | Audit records omit passwords and message bodies | Logs contain usernames, peer addresses, and timestamps and need filesystem protection. |
| Server compromise | Small dependency set, strict input handling, no persistent messages | Server compromise defeats transport confidentiality because the server is trusted. |

## Bounded write deadline

Relay writes to client sockets from several threads: the router, the roster
broadcaster, and — since the application heartbeat was added — a per-session
heartbeat worker. Every one of those writes goes through a per-session I/O lock
and then a blocking `sendall()`.

**The original limitation.** A blocking write with no deadline can stall for as
long as the kernel's retransmit timer allows, which is minutes. This predates
the heartbeat: any write to a peer that has stopped draining its receive window
could stall, and while it did, that session's roster sends and its close were
serialized behind it. The heartbeat made the consequence considerably worse
rather than creating it. A heartbeat worker that stalls inside its own `PING`
write never reaches its PONG deadline, so it can never reap the session it is
blocked on — the session survives in the registry and the roster far past the
interval-plus-deadline bound the documentation promises, and even an explicit
`disconnect()` of that session blocks behind the same lock.

The trigger is not a client that stops reading altogether: such a client also
stops answering PONG and is evicted normally, long before a small periodic
`PING` could fill a socket buffer. The trigger is a *slow consumer under
burst* — a throttled browser tab or a degraded link during roster churn.

**Why a write deadline and not a lock change.** The obvious alternative is to
stop serializing on the per-session I/O lock. That lock is a locked design
decision: it provides roster freshness ordering and router send-versus-close
ordering, and the concurrency tests depend on it. Restructuring it would
re-open invariants that are already tested, to solve a problem whose real cause
is an unbounded wire write rather than the lock itself. Bounding the write
fixes the cause, keeps the lock semantics untouched, and converts an
indefinite stall into an ordinary, already-handled write failure.

**How it is implemented.** `relay.heartbeat.set_write_deadline()` sets
`SO_SNDTIMEO` on every accepted socket, in both transports, before any thread
can write to it. `socket.settimeout()` is deliberately *not* used: the TCP
reader thread resets the socket timeout on every loop iteration, so a deadline
set that way would be clobbered almost immediately. `SO_SNDTIMEO` is a
kernel-level option those calls leave alone, and it governs precisely the
blocking-mode writes that can stall. The option is `struct timeval` on POSIX
and a `DWORD` of milliseconds on Windows; both are handled.

An expired write is **fatal for that connection**. It may have written a
partial frame, so the byte stream — and, on WebSocket, the library's framing
state — is no longer coherent. It is never retried and never skipped: the
session is evicted through the ordinary `Router.disconnect()` path. For the
same reason, roster broadcasts now distinguish a deliberate skip (no identity
yet, stale version, already delivered) from a genuine write failure, and
converge failures on `disconnect()` so a bounded stall cannot leave a ghost in
the roster.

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
