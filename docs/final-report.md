# Relay — Secure Networked Messaging

**Final report**

---

## 1. Introduction

Relay solves a concrete problem: authenticated, confidential, directed
messaging with verifiable delivery for a small, controlled network. It is a
secure messaging system — one of the assignment's Advanced project options —
consisting of one server and two interchangeable clients: a terminal client
speaking length-framed JSON over TLS/TCP, and a browser client speaking the
same JSON protocol over secure WebSockets (WSS). Both transports feed one
routing core, so every participant sees the same identities, roster,
directed messages, replies, and delivery/read acknowledgements regardless of
client type.

The project began as an extension of a small open-source socket-chat
tutorial; its protocol, authentication, security controls, routing model,
WebSocket transport, browser interface, tooling, and test suite were
substantially redesigned and expanded, and the result was rebuilt and
re-verified as the v3 system described here.

## 2. Architecture

The system is one server process and any number of client processes across
hosts. Inside the server, two transport listeners decode their framing and
hand identical validated messages to a shared router:

```text
                    Relay server (Host A)
  +-----------------------------------------------------------+
  |  TCP+TLS listener :12000        WSS listener :12001       |
  |        \                             /                    |
  |         +--------- Router ----------+                     |
  |         | one code path, any transport                    |
  |    +----+------+-------------+-----------+                |
  |    |           |             |           |                |
  | Authenticator  ClientRegistry  MessageStore  Heartbeats   |
  |  scrypt+lockout  id -> session   bounded,      per-session |
  |       |            roster        monotonic     PING/PONG  |
  |  JSONL audit log                 outcomes                 |
  |                                                           |
  |  optional read-only dashboard, 127.0.0.1 only (:12002)    |
  +-----------------------------------------------------------+
        ^  TLS + framed JSON            ^  WSS + JSON
        |                               |
   Terminal clients               Browser clients
   (Host A and Host B)            (Host B)
```

**Multi-host deployment.** The demonstration topology runs the server and a
static web host on Host A and three simultaneous participants across both
hosts — a terminal client on Host B, a browser on Host B, and a terminal
client on Host A. The development certificate generator emits subject
alternative names for the LAN address (`make_certs.py --ip <A-IP>`), only
the certificate — never the key — is copied to Host B through a trusted
channel with SHA-256 fingerprint comparison, and the browser's page origin
is allowlisted explicitly (`--ws-origin http://<A-IP>:8080`). The exact
two-host procedure, including preflight and post-demo cleanup, is
`docs/demo-runbook.md`; its rehearsal-record form is where the two-host
observations are recorded rather than assumed.

**Concurrency model.** The server is thread-per-connection with a global
state lock that is never held during I/O. Writes to one client are
serialized by a per-session I/O lock and a wire lock that also stamps every
server message with `server_time` and a per-connection `server_seq`. Every
accepted socket gets a kernel-level `SO_SNDTIMEO` write deadline (10 s), so
one stalled peer cannot indefinitely block roster broadcasts, heartbeats,
or its own eviction — an expired write is fatal for that connection and
converges on the ordinary disconnect path.

**Trust boundary.** TLS terminates at the server, which routes plaintext in
memory; the server host and its private key are trusted. Relay provides
transport encryption, not end-to-end encryption, and states this in its
threat model rather than implying otherwise.

## 3. Protocol Design

Relay v3 is a custom application-layer protocol: UTF-8 JSON objects, framed
on TCP by a four-byte big-endian length prefix and carried natively in WSS
text frames. Eleven message types — five client→server (`AUTH`, `DM`,
`ACK_READ`, `PONG`, `EXIT`) and seven server→client (`AUTH_SUCCESS`,
`AUTH_FAILED` as a validated legacy shape the v3 server never emits,
`CLIENT_LIST`, `DM`, `DM_OUTCOME`, `ERROR`, `PING`), with `DM` in both
directions — are documented message-by-message in `docs/protocol-spec.md`
(purpose, required fields, success and error responses, examples), and a
parity test keeps that catalog equal to the code's schema tables in both
directions.

Validation is strict and directional: separate client and server schemas,
unknown fields rejected, exact types enforced (a bool is not an int), and
hard limits — 65,536-byte frames, 4,096-character bodies, 32-character
usernames, 128-character correlation ids, 1,000 roster entries. Every
server message carries the envelope `server_time` (RFC 3339 UTC) and
`server_seq` (a per-connection counter starting at 1); both clients
hard-reject sequence gaps, so a dropped or reordered server write is a
detected protocol failure rather than silent divergence.

The normal authenticated flow, as documented in the specification (this
diagram satisfies the assignment's sequence-diagram requirement):

```text
Client A                         Server                         Client B
   | AUTH ------------------------>|                               |
   |<---------------- AUTH_SUCCESS |                               |
   |<---------------- CLIENT_LIST  |                               |
   |                               |<------------------------- AUTH |
   |                               |----------------> AUTH_SUCCESS  |
   |<---------------- CLIENT_LIST  |----------------> CLIENT_LIST   |
   | DM -------------------------->|                               |
   |<----- DM_OUTCOME/ACCEPTED     |                               |
   |                               |--------------------------> DM  |
   |<----- DM_OUTCOME/DELIVERED    |                               |
   |                               |<-------------------- ACK_READ  |
   |<----- DM_OUTCOME/READ         |                               |
   | EXIT ------------------------>|                               |
   |<connection closes>            |----------------> CLIENT_LIST   |
```

Failures are structured, not ad hoc: an eleven-code wire-error catalog
(`AUTH_FAILED`, `UNSUPPORTED_VERSION`, `AUTH_TIMEOUT`, `AUTH_REQUIRED`,
`SERVER_FULL`, `PROTOCOL`, `HEARTBEAT_TIMEOUT`, `DUPLICATE_MESSAGE_ID`,
`INVALID_REPLY`, `UNKNOWN_RECIPIENT`, `DELIVERY_FAILED`), also
parity-tested against the code, with correlation ids extracted through a
bounded-copy helper that can never reflect passwords or bodies back onto
the wire.

## 4. Security

**Authentication (Requirement 4A).** Username/password over the encrypted
channel only. Credentials are stored as salted `scrypt` records (N=2^14,
r=8, p=1, 32-byte digest, 16-byte random salt) — never plaintext — and
verified with a constant-time comparison; unknown usernames pay the same
dummy-hash cost as real ones, and every failure returns the same generic
`AUTH_FAILED`, so neither the response text nor the obvious timing channel
confirms whether an account exists. The router stamps the authenticated
identity onto every routed message and ignores any client-supplied sender
field. Each connection gets one authentication attempt within a 10-second
deadline; identities are connection-scoped (`name#NNNN`), so a public id
cannot be replayed into an old conversation after a disconnect.

**Confidentiality (Requirement 4B).** TLS for terminal clients, WSS for
browsers, with the development certificate pinned by the clients
(`--cafile`) and verified against its subject alternative names. The
browser's Origin is checked against an explicit allowlist (cross-site
WebSocket hijacking defence). Plaintext mode exists for isolated protocol
debugging only and fails closed: `--insecure` is refused unless every
address the bind host resolves to is loopback, the client re-checks the
peer it actually reached before sending a password, and the browser client
has no plaintext override at all for non-loopback hosts.

**Security Menu items implemented (five of seven).**

- *Password hashing* — salted scrypt with vetted parameters, constant-time
  verification, dummy work for unknown users.
- *Account lockout* — five consecutive failures lock the account for 30
  seconds; attempts during lockout are refused and audited.
- *Audit logging* — every authentication attempt appends one JSONL record
  (UTC timestamp, event, canonical username, peer address; never a
  password or message body) under a four-event catalog that a parity test
  keeps matched to the code in both directions.
- *Session management* — connection-scoped identities, a 10-second
  authentication deadline, a single-attempt authentication state machine,
  heartbeat eviction of dead sessions, and clean `EXIT` semantics.
- *Replay attack protection* — duplicate message ids are rejected while
  retained in the bounded history (an accepted message is never evicted
  before its outcome resolves), on top of TLS record-layer anti-replay.
  Stated limit: the ledger is in-memory, so an id could in principle be
  reused after eviction or a server restart.

Role-based access control and permission systems were deliberately not
implemented: a symmetric direct-messaging application has no natural
authorization surface (any authenticated user may message any roster
member — that is the product), and a bolted-on role model would add
protocol and threat-model surface without serving the application.

**Beyond the menu.** Three less common controls: every remotely
controlled string the terminal client prints is sanitized so control
sequences render as visible escapes instead of driving the terminal; the
optional observability dashboard publishes through a hard field allowlist
(passwords, bodies, and raw payloads are structurally excluded), binds
loopback only, and validates the HTTP `Host` header against loopback to
defeat DNS rebinding; and the deterministic fault injector refuses to arm
unless the address actually bound is loopback — re-checked after `bind()`,
so a DNS move between check and bind cannot expose it.

## 5. Reliability

Four mechanisms, where the assignment requires one:

- **Heartbeats.** After authentication the server probes each session
  (`PING`/`PONG`, default 15-second interval, 10-second answer deadline).
  A missed deadline produces a correlated fatal `HEARTBEAT_TIMEOUT` and
  eviction through the ordinary disconnect path, bounding how long a
  half-open TCP connection can look alive.
- **Acknowledgement ledger.** Every DM has a monotonic outcome —
  `ACCEPTED → DELIVERED → READ`, or `FAILED` with a stable code — reported
  to the sender with the original message id, and rendered as visible text
  labels in both clients.
- **Bounded reconnection.** Both clients share one policy: delays of
  0.5/1/2/4/8/10/10/10 seconds with ±20 % jitter, a hard stop after eight
  attempts, then a manual reconnect control. The budget refreshes only
  after 30 seconds continuously online — authenticating alone does not,
  because a server that accepts and immediately drops clients would
  otherwise be retried forever. Fatal outcomes (`AUTH_FAILED`,
  `UNSUPPORTED_VERSION`, repeated protocol violations) are never retried.
- **Bounded writes.** The 10-second `SO_SNDTIMEO` deadline (Section 2)
  turns an indefinite send stall into an ordinary detected failure.

One design decision governs failure handling end to end: **an
indeterminate message is never resent automatically.** When a connection
dies, in-flight DMs become locally `UNKNOWN`; an explicit retry — `.retry`
in the terminal, a button in the browser — always allocates a new message
id. Duplicates by automatic resend are impossible by construction, and the
recorded failure run measured the cost of that honesty: failure detected
in 0.05 s, reauthentication as a new identity in 0.88 s, and exactly one
delivery of the explicitly retried message.

## 6. Testing

**Method.** The suite is Python `unittest`, run by a custom runner that
adds two guarantees a bare run lacks: any test that leaks a running thread
fails by name, and skips are a first-class count — on CI a single skipped
test fails the build, because a skipped test is a test that cannot fail.
CI runs the core suite on Linux (Python 3.10/3.12/3.13) and on Windows
(the `SO_SNDTIMEO` write deadline has a deliberate Windows/POSIX split, so
both arms execute), plus a separate job driving real Chromium over real
WSS against a real server subprocess. Many tests were strengthened by
mutation: the test was proven to fail against deliberately broken code
before being trusted green, and the documentation catalogs (wire codes,
message types, audit events, observability events) are parity-tested
against the code in both directions.

**Totals** (2026-08-02, exit 0): core suite `summary: 425 run, 0 skipped,
0 failed, 0 errors`; browser end-to-end suite `Ran 8 tests, OK`.

**The assignment's three required tests.**

- *Normal operation* — covered continuously by the TCP/TLS/WebSocket
  integration suites (startup, authentication, cross-transport messaging,
  receipts) and shown live as demonstration step 3.
- *Invalid input* — protocol strictness is pinned by unit tests (unknown
  types, wrong types, oversized frames, bad versions); live, the client
  refuses an unknown recipient before anything reaches the network, and a
  committed probe tool sends three malformed frames over real TLS, each
  drawing a correlated fatal `ERROR` while the server keeps serving.
  Nothing crashes.
- *Failure scenario* — a controlled delivery failure is recorded end to
  end in `docs/failure-injection.md` with SHA-256-hashed artifacts: what
  happened (a one-shot injector closed the recipient's transport
  immediately before the delivery write), how the system detected it (the
  real send-failure path: sender received retryable
  `DM_OUTCOME/FAILED: DELIVERY_FAILED` in 0.05 s; the dead session was
  evicted and the roster updated), and how it responded (the browser
  reconnected under backoff as a new identity in 0.88 s; the affected
  message was never resent automatically, and an explicit retry delivered
  it exactly once under a new id).

**Defects the process caught** — kept as evidence that the testing was
adversarial, not ceremonial:

| Defect | How found | Class | Resolution |
|---|---|---|---|
| Browser refreshed its reconnect budget on every successful auth, so a flapping server was retried forever | Review probe (21 generations at "attempt 1/8") | Policy bug | Only 30 s stable online refreshes; nine-socket test |
| Dashboard "last sequence" column rendered but never populated | Phase review | Seam blindness | Router→hub integration tests added |
| Fault-injection test passed even against a faked failure path | Reviewer mutation | Vacuous test | Fixture records write attempts; close-before-write asserted |
| A genuine delivery failure published no `dm.failed` event | Writing the event catalog | Missing wiring | Confirmed red, then fixed |
| Join overlay stayed on screen after login (`[hidden]` vs author CSS) | First real-browser E2E run | Seam blindness | `[hidden]{display:none !important}` |
| Test harness silently lost ~1/20 AUTH frames (concurrent SSL use in timeout mode) | Escalating instrumentation | Undefined behaviour in harness | All SSL calls confined to one thread; production boundary audited |
| "A retry always creates a new id" — the system's headline invariant — had no test at all | Review pass 2 mutation | Missing test | Pinned by an assertion proven to fail under that mutation |

**Honest disclosure.** In roughly 21 suite runs on 2026-08-01, exactly one
uncaptured run reported `1 errors`; it never reproduced across 18
consecutive captured clean runs and the erroring test cannot be named. The
cause is unknown — not assumed environmental — and the process changed so
that every totals-bearing run captures its output.

**Performance evaluation (Requirement 8).**
*What was measured:* application-level send-to-`DELIVERED` latency — one
framed DM through TLS decode, validation, routing, bounded-store
retention, the recipient's transport write, and the outcome write back to
the sender. *How:* `tools/measure_latency.py`, 200 samples after 20
warmup, over real TLS on loopback, on an otherwise idle machine; every CSV
row is stamped with commit, platform, and settings
(`docs/evidence/latency-loopback-tls.{md,csv}`, captured at the commit then
hashed `6322868`, now `a21d367` after a later history rewrite that changed
hashes without changing trees — see the note in the evidence file).
*Results:*

| Statistic | Send→DELIVERED, loopback TLS |
|---|---|
| median | 0.175 ms |
| min | 0.129 ms |
| p95 | 0.317 ms |
| max | 0.401 ms |

*Interpretation:* loopback is the controlled floor, not a network claim —
it shows protocol, validation, and routing overhead is sub-millisecond at
the median, so latency observed in deployment is dominated by the network
path rather than by Relay's message handling. As arithmetic (not a
measured throughput claim), the median implies a sequential ceiling around
5,700 messages/second on this path. The same tool supports the two-host
topology (`--host`, commit-stamped evidence), so a LAN capture can extend
the table without code changes.

## 7. Threat Analysis

**Protected Assets.** Account credentials and their hashes; message
contents and reply context; session identities and roster integrity;
delivery/read acknowledgement integrity; the TLS private key; server
availability; the audit trail.

**Threats.** Network eavesdropping and tampering; online password
guessing and credential theft; user impersonation and forged sender
identities; replay of captured messages; malformed or oversized input;
terminal control-sequence injection via message bodies; cross-site
WebSocket hijacking of browser sessions; resource exhaustion.

**Mitigations.** TLS/WSS on every supported path with pinned-certificate
verification; scrypt-hashed credentials, generic failure responses, dummy
hashing, and temporary account lockout; server-stamped sender identity and
connection-scoped acknowledgement authorization; duplicate-id rejection
within the bounded history; strict directional schemas with hard size
limits; terminal sanitization rendering control sequences as visible
escapes; an explicit WebSocket Origin allowlist; bounded stores,
timeouts, write deadlines, and heartbeat eviction.

**Remaining Risks.** The server is trusted — it reads plaintext after
TLS, and there is no end-to-end encryption or offline delivery. There is
no per-client rate limiting: a valid authenticated client can send many
maximum-size messages, and the thread-per-connection design is not sized
for adversarial load. In-memory state (roster, message history, lockout
counters) resets on restart, so an evicted or pre-restart message id
could in principle be reused. Account lockout can be triggered
deliberately to lock a known user out for its window. A user who accepts
the wrong self-signed certificate defeats transport authentication —
fingerprint verification through a trusted channel is procedure, not
code. The full threat model, including per-threat rows and accepted
limitations, is `docs/security.md`.

## 8. Lessons Learned

**A test that cannot fail is the central defect class.** The recurring
failure mode was not wrong code but tests that could not catch it: skipped
tests quietly removing coverage, assertions satisfiable by broken
implementations, and — the starkest case — a headline invariant with no
test at all for five phases. The countermeasures that worked were
mechanical: skips fail the build, and a test is not trusted until it has
been seen red against deliberately broken code.

**Unit coverage does not imply seam coverage.** Four separate defects
lived between proven-correct units: a dashboard column no one wired up, a
reconnect policy that matched in constants but diverged in semantics, a
sanitizer proven correct while most call sites went unguarded, and a login
overlay that every logical test passed while real CSS kept it on screen.
The fix each time was a test at the integration seam, ending with a real
browser driving the real server.

**Claims must be verified against code, not memory.** Three demo-runbook
review passes kept finding steps that narrated the wrong mechanism — an
eviction credited to heartbeats that actually happens on transport close,
a server response the client-side guard makes unreachable. The rule that
survived: before demonstrating or documenting a behaviour, run it, and
quote what it actually printed.

**Work drifts toward what is comfortable to verify.** The one item a
close-out list silently dropped was the least mechanical one — the
two-host work requiring hardware and human hands. Checklists stayed
honest only when checked against the tree, not against recollection.

**Record uncertainty instead of discarding it.** One suite run in ~21
reported an error that never reproduced; it is disclosed above as
unexplained rather than explained away, and it changed the process:
totals-bearing runs are always captured now, because an uncaptured red run
is unactionable.

**If continued:** browser-side stalled-socket detection (the browser
answers heartbeats but does not expect them), per-client rate limiting,
and a persistent replay ledger across restarts.

---

## Generative AI Use

Generative AI (Anthropic's Claude) was used significantly in this project:
it implemented code, tests, and documentation drafts; ran adversarial
review passes over each phase; and drafted this report — all under the
author's direction, with the author selecting the design, setting the
process rules (including mutation-verified tests and capped review
passes), arbitrating every review finding, and operating the physical
demonstrations and evidence captures. The author understands all submitted
code and can explain and modify any part of it. The complete prompt log
was retained by the author and is available on request.
