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
| Message delivered to the wrong person after reconnect | Peer ids are connection-scoped; neither client ever re-targets a message automatically. `.msg`, `.reply` and `.retry` all refuse a recipient absent from the *current* roster, so a command typed during backoff cannot be delivered to whoever now holds that `username#NNNN`. The browser disables composing while disconnected | A recipient present in the current roster under a reused id would still be addressed; ids are random per connection, so this needs a deliberate collision rather than an accident. |
| Forged read receipts | Only the stored recipient can acknowledge read; forwarding is idempotent | “Read” means displayed by the client, not understood by a human. |
| Message replay | Duplicate IDs are rejected while retained in the bounded store | An old ID may be reused after eviction or restart; there is no persistent replay ledger. |
| Cross-Site WebSocket Hijacking | Production server passes an explicit Origin allowlist | Misconfigured `--ws-origin` values could be too broad. The lab static page is served over HTTP. |
| Malformed or oversized input | Frame, field, body, identifier, and roster limits; strict fields | Many valid maximum-size messages can still consume resources. There is no per-client message-rate limiter. |
| Terminal control-sequence injection | Every remotely controlled value is passed through `_sanitize_terminal_text()` before terminal interpolation; controls render as visible escapes | The browser client renders through the DOM as text and is not affected. A pasted transcript still contains the escape text, and no attempt is made to normalise confusable/homoglyph characters. |
| Memory exhaustion | Message store is bounded by count | The store is count-bounded rather than byte-budgeted. |
| Connection/resource exhaustion | Setup/TLS timeouts and WebSocket queue/size limits | Thread-per-connection architecture is not designed for production-scale DoS resistance. |
| Unreapable session behind a stalled write | Every accepted socket gets an `SO_SNDTIMEO` write deadline (`DEFAULT_WRITE_DEADLINE`, 10s); an expired write is fatal and evicts the session | The bound is **per write, not per event**. `_broadcast_client_list()` walks recipients sequentially and its cleanup calls `disconnect()`, which broadcasts again, so K stalled recipients among N clients cost up to O(K·N) roster writes at up to 10s each before the roster settles. It terminates, but one roster event is not bounded by 10s. A slow consumer is disconnected rather than throttled, and a peer that reads slowly but steadily is never disconnected. See "Bounded write deadline" below. |
| Abrupt network failure | EOF/error cleanup, idempotent disconnect, roster update, application heartbeat (`PING`/`PONG`) | A half-open path is detected within one heartbeat interval plus the PONG deadline (15s + 10s by default, configurable with `--heartbeat-interval` and `--heartbeat-timeout`), not instantly. |
| TLS private-key theft | Key is ignored by Git and remains on server | The development key is unencrypted on disk. Host compromise exposes it. |
| Audit disclosure/tampering | Audit records omit passwords and message bodies | Logs contain usernames, peer addresses, and timestamps and need filesystem protection. |
| Observability disclosure | Dashboard is disabled by default, loopback-only with no remote-bind option, GET-only, `Host`-header checked against loopback before dispatch, and publishes an allowlisted set of fields that structurally excludes passwords and bodies | Anyone with loopback access or an SSH forward sees identities, connection ids, and counters. |
| Fault injection abuse | Disabled by default; requires BOTH `--enable-local-fault-injection` and `--fail-delivery-on N`; every relay bind address must resolve to loopback, the TCP address actually bound is re-checked before the injector is armed, and the WebSocket listener is loopback-gated too (it binds before arming); incompatible with `--dangerously-allow-insecure-remote`; one-shot and self-disarming | An operator who can already run the server with these flags can drop one delivery on a loopback deployment. The dashboard can display that a fault fired but has no endpoint that can arm one. |
| Server compromise | Small dependency set, strict input handling, no persistent messages | Server compromise defeats transport confidentiality because the server is trusted. |

## Terminal control-sequence injection

A message body, a peer identifier, or a server error detail is attacker-
controlled text that the terminal client prints. A terminal is not a passive
display: it interprets control sequences embedded in what it prints. Without a
defence, one DM could clear the screen, reposition the cursor and rewrite lines
that were already there, change the window title via an OSC sequence, ring the
bell, use backspace or carriage return to erase and overwrite what the client
itself had printed, forge additional output lines that look like they came from
Relay or from another user, or use Unicode bidirectional overrides to make text
display in an order other than the one it is stored in.

`client._sanitize_terminal_text()` is applied to every remotely controlled
value before it is interpolated into output: DM and reply bodies, receipt
context (message ids, recipients, stored bodies), server error codes and
details, peer and session identifiers, roster entries, and protocol
diagnostics. It renders controls visibly rather than executing them:

| Input | Rendered as |
|---|---|
| LF, CR, TAB | `\n`, `\r`, `\t` |
| C0 controls, ESC, BEL, DEL, C1 controls | `\xNN` |
| Bidi overrides and isolates (LRE/RLE/PDF/LRO/RLO, LRI/RLI/FSI/PDI, LRM/RLM, ALM) | `\uXXXX` |

Ordinary Unicode is left intact, so accented text, CJK, and emoji still display
normally. Sanitization happens before `_print_safe()`, which keeps its
existing narrow-console encoding fallback.

Because escaping expands text, a sanitized line is longer than the raw input;
this is deliberate. The guarantee is that one message cannot clear or rewrite
the terminal, change its title, ring the bell, forge extra output lines, or
visually reorder text.

Sanitized output is printed through `_print_safe()`, which keeps the
narrow-console encoding fallback. This matters beyond cosmetics: Python writes
to an interactive Windows console through `WriteConsoleW` and handles any
Unicode, but once stdout is redirected — which is exactly how a terminal
transcript is captured — it falls back to the locale encoding and raises on
anything outside it. A `UnicodeEncodeError` raised on the receiver thread is
caught by neither the `OSError` nor the `ProtocolError` handler, so without the
fallback a single emoji in a message body would end the connection generation
mid-capture.

### What is deliberately not escaped

Non-bidi invisible format characters — zero-width space and joiners
(U+200B–U+200D), word joiner (U+2060), BOM (U+FEFF), and the tag characters
(U+E0000–U+E007F) — pass through. They cannot drive a terminal; their only
plausible abuse is spoofing an identity by making two different strings look
alike.

**That safety depends on a specific invariant elsewhere**: `USERNAME_RE` in
`relay/auth.py` is `^[A-Za-z0-9_-]{1,32}$`, and `relay/registry.py` builds a
connection-scoped id by stripping everything outside `[A-Za-z0-9_-]` and
appending `#NNNN`. No format character can therefore reach a username or a peer
id, which is where an invisible character would actually enable impersonation.
Message bodies are the only remaining exposure, and there the impact is purely
visual. **If the username character set is ever widened, this reasoning stops
holding and the sanitizer must be extended to cover invisible format
characters.**

Escaping is also not injective: a body containing the literal text `\x1b`
renders identically to a real ESC. This is cosmetic — neither can break a line
or forge output — so no attempt is made to distinguish them.


## Authentication audit events

Every authentication attempt produces exactly one audit event, appended to the
JSONL audit log (`--audit-log`, default `logs/security.jsonl`) as one line:
`timestamp_utc`, `event`, `username` (canonical), and `peer`. Passwords and
message bodies never appear in an audit record. The catalog — the source of
truth is `AUDIT_EVENTS` in `relay/auth.py`, and a parity test keeps this table
matching it in both directions:

| Event | Emitted when |
|---|---|
| `auth_success` | Credentials verified; the account's failure count resets. |
| `auth_failure` | Wrong credentials, below the lockout threshold. |
| `auth_lockout` | The failure that reaches the threshold and starts the lockout window. |
| `auth_locked` | Any attempt — right or wrong password — while the account's lockout window is active. |

Lockout is per-username, in memory, and resets with the process. When the
observability dashboard is enabled, each audit event is mirrored to it under
the `auth` category with the same name, carrying the canonical username as
`identity` — the same disclosure the JSONL log already makes, and never the
password.

## Read-only observability dashboard

Disabled by default. `--observe-port PORT` starts a second listener that serves
a live dashboard: totals, an active-session table, outcome/code counters, and a
bounded feed of recent events.

**Trust boundary.** The dashboard has no authentication, so it is only ever
bound to `127.0.0.1`. There is deliberately no remote-bind option and no flag
that could add one. To view it from another machine, forward the port over SSH
and browse to the local end:

```console
ssh -N -L 12002:127.0.0.1:12002 operator@relay-host
# then open http://127.0.0.1:12002
```

Anyone who can reach the loopback port, or who can open that forward, is
trusted to see operational metadata. That is the whole access-control model.

**Read-only by construction.** Only `do_GET` is implemented, so every other
verb is refused by the HTTP layer itself. There is no endpoint that changes
server state and none that can arm a fault; the dashboard may display that a
one-shot fault fired, but it cannot fire one. No CORS header is ever sent.
Responses carry `Cache-Control: no-store`, a restrictive CSP with no inline
script or style, `X-Content-Type-Options: nosniff`, `Referrer-Policy:
no-referrer`, and `X-Frame-Options: DENY`.

**What it can and cannot reveal.** Event fields are a hard allowlist, with a
second latch rejecting known-secret names even if that allowlist is widened by
mistake. Passwords, message and reply bodies, raw AUTH messages, and raw
payloads are structurally excluded rather than filtered case by case, and error
detail is truncated. What it does show is operational metadata: internal
connection ids, public `username#NNNN` identities, transports, ages, heartbeat
RTT, connection state, last outbound sequence, and counts by outcome and code.
The router's own failed-authentication event carries no username; the audit
mirror does republish audit events with the canonical username (see the audit
catalog above), which is the same disclosure the JSONL audit log already makes.

**Bounds.** At most 200 recent events are retained and at most five concurrent
SSE viewers are accepted; a sixth gets 503. The publish path performs no I/O and
never waits, so a slow or stalled dashboard viewer cannot delay authentication
or message routing — only its own stream falls behind. `Last-Event-ID` resumes
a dropped stream without a gap.

**DNS rebinding.** Binding to loopback is not on its own sufficient. A page
served from an attacker-controlled hostname whose DNS record resolves to
`127.0.0.1` reaches this listener from the victim's own browser, and the browser
then treats the request as **same-origin** — so the deliberately absent CORS
header blocks nothing, because nothing is cross-origin. Every request is
therefore checked against the `Host` header before dispatch, covering the event
stream and the assets as well as the snapshot; a non-loopback `Host` gets 403.

The check is port-agnostic by design. The documented remote workflow is an SSH
local-forward such as `-L 9999:127.0.0.1:12002`, after which the browser sends
`Host: 127.0.0.1:9999`. Pinning the bound port would refuse exactly the
legitimate user the guard protects.


## Observability event catalog

Every event the server can publish to the dashboard, by `category.name`. The
source of truth is `EVENT_NAMES` in `relay/observability.py`; a parity test
keeps this table matching it in both directions, a source scan keeps the
publish call sites inside the catalog, and behavioural tests prove the router
emits these names on real traffic.

| Event | Severity | Meaning |
|---|---|---|
| `server.started` | info | The dashboard listener is up; `detail` records the port. |
| `server.insecure_mode` | warning/error | Plaintext mode is active — warning on loopback, error under the dangerous remote override. |
| `connection.accepted` | info | A transport accepted a connection, before authentication. |
| `connection.disconnected` | info | A connection ended; exactly once per connection, including pre-auth. |
| `auth.authenticated` | info | A session authenticated and joined the roster; `identity` is its `username#NNNN`. |
| `auth.failed` | warning | An AUTH attempt failed at the router. Carries the generic code and **no username**. |
| `auth.auth_success` | info | Audit mirror of the JSONL record; `identity` is the canonical username. |
| `auth.auth_failure` | warning | Audit mirror; wrong credentials below the lockout threshold. |
| `auth.auth_lockout` | warning | Audit mirror; the failure that started a lockout window. |
| `auth.auth_locked` | warning | Audit mirror; an attempt against a locked account. |
| `dm.accepted` | info | A DM was validated and retained; `msg_id` only, never the body. |
| `dm.delivered` | info | The recipient transport write completed. |
| `dm.read` | info | The recipient client reported displaying the message. |
| `dm.failed` | error | Terminal DM failure — rejection or delivery failure — with its stable code. |
| `protocol.error` | warning | A protocol violation, from the router or reported by a transport. |
| `heartbeat.rtt` | info | A PONG round-trip was measured; metadata only, never the ping id. |
| `heartbeat.timeout` | warning | A heartbeat deadline expired and the session was evicted. |
| `fault.armed` | warning | The one-shot fault injector was armed at startup (loopback only). |
| `fault.injected` | warning | The one-shot delivery fault fired; `msg_id` names the affected DM. |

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

**What the bound does and does not cover.** The deadline bounds one *write*,
not one *event*. `_broadcast_client_list()` walks recipients sequentially, and
the cleanup it performs calls `disconnect()`, which broadcasts again. So K
stalled recipients arriving in one burst produce roughly K nested walks: the
honest worst case for a single roster event is O(K x N) roster writes, each of
which may take up to the full deadline, before the roster settles. It always
terminates, because each `disconnect()` removes its session from the registry
before broadcasting, so every nested walk is strictly shorter than the one
above it. It is nonetheless not a 10-second bound on roster convergence, and
sizing the deadline should account for that. Making one roster event bounded
independently of N would require concurrent or queued roster delivery, which
is a larger change to the tested global-lock/I-O separation than this fix was
scoped to make.

## TLS objects and threads

OpenSSL does not formally warrant using one SSL object from two threads at
once, even split reader/writer. Relay's threading was audited against that
fact after the E2E harness demonstrated a real failure: a thread reading in
**timeout mode** (`settimeout` puts the fd in non-blocking mode, so
`SSL_read` runs WANT_READ retry loops with partially consumed internal
state) while another thread wrote lost the AUTH frame silently about one
connection in twenty, and under repetition surfaced as
`ssl.SSLError: [BIO: UNINITIALIZED]`.

The verified boundary, per component and connection state:

| Component | State | Read mode | Writers concurrent with a possible in-flight read |
|---|---|---|---|
| Server TCP | pre-auth | timeout (auth deadline) | **none** — AUTH replies, deadline expiry, and transport protocol errors are all written by the reader thread itself |
| Server TCP | post-auth | blocking (`settimeout(None)` before each receive) | router / heartbeat / roster threads, serialized against each other by the per-session I/O lock and wire lock |
| Server WS | all | delegated | the `websockets` library owns the socket: one internal receive thread, sends serialized by its own locking; Relay never touches the socket directly |
| Terminal client | all | blocking (set once at connect) | receiver's PONG/ACK_READ and controller commands, serialized by the send lock; the AUTH frame is written **before** the receiver thread starts |
| Benchmark tool | all | timeout | **none** — the tool is single-threaded on its socket |

Two facts follow. First, **the failing variant is unreachable in
production**: nowhere does a timeout-mode read overlap a write. Everywhere a
concurrent reader exists, it reads in blocking mode — parked in the kernel,
not mid-retry-loop — with all writers serialized against each other by a
lock. Second, that remaining pattern (blocking read ∥ lock-serialized
writes) is still not formally warranted by OpenSSL; it is the pattern much
of the threaded-TLS ecosystem quietly relies on. It is accepted here on the
variant distinction above plus the empirical record: hundreds of real-TLS
integration runs and the browser E2E suite have produced zero occurrences
in the blocking pattern, while the timeout-mode variant reproduced at ~5%
within sixty connections.

If this ever did fail, it would look like the harness failure looked: a
frame silently lost with both peers healthy and idle — the client waiting
for a response the server never got — or an `ssl.SSLError` naming internal
OpenSSL state on an otherwise sound connection. Either symptom on a TLS
session with concurrent activity should be read against this section before
being filed as a network or protocol bug. The clean fix, if it is ever
needed, is the one the E2E harness uses: confine every SSL call for a
connection to one thread and feed writers through a queue.

## Residual risks

What remains open by design or by scope, consolidated from the threat table
and the accepted-limitation notes above. Each is a documented decision, not an
oversight.

- **Local observability users are trusted.** The dashboard has no
  authentication; anyone with loopback access or an SSH forward sees
  identities, connection ids, and counters. That is the entire access-control
  model, chosen over inventing a remote admin-auth system.
- **An accepted message can become indeterminate.** If the sender's connection
  fails before a terminal outcome arrives, the client marks the message
  `UNKNOWN` and never resends it automatically; the explicit `.retry` (or the
  browser retry button) creates a new message ID. Avoiding accidental
  duplicates is valued over transparent resend.
- **In-memory state is lost on server restart.** Roster, message store,
  delivery state, and lockout counters all reset with the process. There is no
  persistence layer and no replay ledger, so a message ID evicted from the
  bounded store could in principle be reused.
- **No end-to-end encryption and no offline delivery.** TLS protects each hop;
  the server itself decrypts, routes, and is trusted. A message to an offline
  user fails rather than queues.
- **Reconnect is a new identity, not a resumed session.** Peer ids are
  connection-scoped `username#NNNN` values; a reconnect reauthenticates and
  receives a fresh one. Commands typed during backoff execute against the next
  connection generation — mitigated by the roster guards on `.msg`, `.reply`,
  and `.retry`, which refuse a recipient absent from the current roster.
- **Roster convergence under multiple stalled writers is O(K·N).** The write
  deadline bounds one write, not one roster event; K stalled recipients cost
  up to K nested walks before the roster settles (see "Bounded write
  deadline").
- **Terminal escaping is visible but not injective**, and non-bidi invisible
  format characters pass through. Safe while `USERNAME_RE` stays
  `^[A-Za-z0-9_-]{1,32}$`; widening the username character set invalidates
  that reasoning (see "What is deliberately not escaped").
- **No per-client rate limiting.** Frame, field, and roster bounds cap the
  size of any single input, but a client may send many maximum-size valid
  messages; the thread-per-connection design is not sized for adversarial
  load.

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
