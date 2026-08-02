# Relay v3 — Progress Checkpoint

## Post-Phase 11 — polish, spec parity, demo probes, report (2026-08-01/02)

The closing pass after Phase 11, run as reviewed commits:

- **Polish (`d518f48`).** The deferred README testing section written
  (core suite, browser E2E, CI, evidence pointers with exact figures);
  README structure fixed (observability/plaintext sections un-nested from
  "Origins", plaintext sections merged, quick-start command list
  completed); four strictly behavior-preserving code cleanups, including
  `MAX_CLIENTS` unified to one home in `relay/protocol.py`. Two
  adversarial review passes (pass 1 corrected two README claims; pass 2
  clean).
- **Spec parity (`0994b51`).** PING and PONG had been live wire messages
  with no catalog section since the heartbeat phase — a Requirement 3
  gap that survived because only the wire-code list was parity-pinned.
  Both are now documented, plus a legacy section for the never-emitted
  `AUTH_FAILED` shape, and
  `test_message_catalog_matches_protocol_types` pins the catalog to
  `relay.protocol.TYPES` both directions (mutation-verified red in both
  directions first). Totals 424 → 425.
- **Demo probes (`d6773cb`).** `tools/demo_invalid_input.py`: three
  malformed frames over real TLS, each on a throwaway connection,
  drawing correlated fatal errors validated against the server schema —
  the server-side invalid-input layer the roster guard makes unreachable
  from well-behaved clients, now demonstrable live. Optional runbook
  step added with the verbatim captured output.
- **Report and coverage.** `docs/final-report.md` — the eight assignment
  sections, rubric-weighted, written from this checkpoint, with the
  threat analysis under the template headings, the five implemented
  Security Menu items claimed explicitly, the defect table, and the
  unexplained-run disclosure stated exactly as recorded below.
  `docs/assignment-coverage.md` maps every requirement to
  implementation, verification, and evidence.

Remaining for the operator: the two-host rehearsal on real hardware
(fill the runbook's rehearsal-record form) and the
`docs/evidence/failure-terminal.png` photograph.

## Phase 11 — Demonstration and assignment alignment

The work backing the assignment's Multi-Host Communication category (20
points — explicitly not satisfiable on one machine) and the live half of the
Final Demonstration (15 points; the captured loopback failure run is the
other half).

**`docs/demo-runbook.md`** is the deliverable: exact two-host commands with
a single `<A-IP>` placeholder, three simultaneous participants across both
hosts, preflight for each host, a demonstration order mapped step-by-step
to the assignment's demonstration checklist (the mapping table makes the
coverage checkable rather than claimed), post-demo hygiene (trust-store
removal, firewall rules, cert regeneration), and a rehearsal-record form —
deliberately a fill-in form like the failure-evidence template, because the
two-host topology is the one with zero automated coverage.

Claims in the runbook were verified against the real commands, not recalled:

- `make_certs.py --ip <A-IP>` appends to the argparse default, so one flag
  yields `DNS:localhost,IP:127.0.0.1,IP:<A-IP>` — run and confirmed
  verbatim (the multi-host SAN helper was already pinned by
  `tests/test_make_certs.py`); the evidence-run certificate was backed up
  and restored around the check, fingerprint intact.
- The injector's LAN refusal was run and its exact error line quoted:
  `fault injection requires a loopback relay bind, not <A-IP> -> <A-IP>` —
  the first drafted line had the wrong format and was corrected to what the
  command actually prints.
- The `--ws-origin http://<A-IP>:8080` requirement comes from the default
  allowlist covering only localhost origins (server.py).
- Browser WSS trust is documented as a trust-store import with removal
  afterwards; the `https://<A-IP>:12001` interstitial visit is the
  fallback. This is the one runbook mechanism not verifiable on a single
  machine — it is framed as guidance, and the rehearsal form records what
  actually worked.

**Phase 11 review corrections** (adversarial pass against the code, all
fixed in the runbook):

- The server start command omitted `--observe-port 12002` while
  demonstration step 6 shows the dashboard — the flag defaults to
  disabled, so following the exact commands would have left step 6 with
  nothing to show. The command now includes it.
- Killing the terminal client was narrated as heartbeat eviction, but a
  killed process still closes its TCP connection and `relay/tcp.py` evicts
  on that close immediately — the examiner would see an instant roster
  update while hearing a 15 s + 10 s story. The kill now demonstrates
  immediate transport-close eviction; the network drop (the true half-open
  case) demonstrates the heartbeat, and the rehearsal form records the two
  separately.
- The rehearsal form gained the "which browser trust method worked" row
  this section already claimed it had.
- The wrong-password step now says the client exits on `AUTH_FAILED`
  (fatal, deliberately not retried) and is rerun — it does not re-prompt.

**Phase 11 review pass 2** (operator walk-through of the runbook in
sequence, plus browser-side reconnect verification against `web/chat.js`):

- The network-drop demo promised reconnection but never said how long the
  operator has: the eight backoff delays in `chat.js` sum to ~45 s
  (±20 % jitter, roughly 36–55 s), after which the status reads
  `gave up after 8 attempts` — and the runbook never mentioned the
  "reconnect now" recovery button. An examiner watching the browser hit
  gave-up with no scripted recovery is a live-demo trap; step 5 now
  states the timing budget and the button (which reuses the credentials
  still in page memory).
- The browser has no stalled-socket timer — `chat.js` answers PINGs but
  never expects them, reacting only to socket close/error. The drop demo
  works because downing Host B's *own* interface makes the OS error the
  socket promptly; an upstream break would leave the page saying
  "online" until TCP timeout. Step 5 now instructs cutting the network
  on Host B itself and states the asymmetry honestly — it is the same
  half-open blindness the server-side heartbeat exists to solve.
- The dashboard-via-SSH-tunnel-from-Host-B suggestion conflicted with
  step 5, which cuts Host B's network and would kill the tunnel
  mid-demo; the runbook now says to prefer Host A's own browser.
- Smaller fixes: Preflight B now says the certificate copy goes into the
  clone's `certs/` directory because that is `client.py`'s `--cafile`
  default and the only client-side file needed; step 3 names the
  observable for "the third participant did not receive the DM"
  (absence of output in alice's terminal); step 6 notes the injector
  refusal is safe to run while the real server holds port 12000
  (`parser.error` fires at validation, before any bind — verified in
  `server.py`); post-demo hygiene now covers the untracked
  `selftest-demo.log` and the demo-account entries in
  `logs/security.jsonl`.

Verified clean by the same walk: the zero-skip selftest at Preflight A
step 5 depends on the certificates generated at step 2 (the TLS
integration tests skip without them), and the runbook already orders
them correctly; the firewall list already includes port 8080 for the
0.0.0.0-bound `http.server`; the Host A third participant targets
`<A-IP>:12000`, which is exactly the server's bind, so no
loopback-vs-LAN-interface subtlety arises.

**Phase 11 review pass 3** (closing pass: consistency confirmation plus
one fresh-eyes sweep):

- Step 4 promised a live server round trip — `.msg no-such-id#0000` drawing
  `DM_OUTCOME/FAILED (UNKNOWN_RECIPIENT)` — but the terminal client's
  Phase 10 roster guard (`_recipient_is_current` in `client.py`) refuses
  any DM whose recipient id is not in the current roster *before sending*,
  and the browser only addresses peers by clicking roster entries, so no
  participant in the demo can put an unknown recipient on the wire. Live,
  the examiner would have seen the guard's local refusal line while
  hearing a server-response story. Step 4 now demonstrates the guard
  itself (exact refusal line quoted, its confidentiality rationale
  narrated), notes the server enforces the same rule independently with
  `UNKNOWN_RECIPIENT` pinned by `tests/test_router.py`, and adds the bare
  `.msg` usage-error as the second invalid input.
- Confirmed on this pass: heartbeat narration's "15 s + 10 s by default"
  matches `relay/heartbeat.py` (`DEFAULT_INTERVAL`/`DEFAULT_PONG_DEADLINE`);
  the `manage_users.py` command forms are valid, including the post-demo
  `remove` relying on the `--file` default being the same
  `config/users.json`; the `certutil -delstore` CN note matches
  `make_certs.py` (`CN = last --dns value`, default `localhost`); the
  browser outcome labels `accepted → ✓ delivered → ✓✓ read` match
  `web/chat.js` verbatim; `client.py` defaults (`--port 12000`,
  `--cafile certs/dev.crt`) match the no-flag commands; the latency figure
  matches `docs/evidence/latency-loopback-tls.md`.

**Sequence-diagram confirmation (directive sub-item): done.**
`docs/protocol-spec.md` "Normal authenticated message flow" carries one
complete auth → `AUTH_SUCCESS`/`CLIENT_LIST` → `DM` →
`DM_OUTCOME/ACCEPTED` → delivery → `DM_OUTCOME/DELIVERED` → `ACK_READ` →
`DM_OUTCOME/READ` → `EXIT` flow between two clients and the server. The
assignment's sequence-diagram requirement is satisfied by that section.

Remaining for the operator: the two-host rehearsal on real hardware (fill
the rehearsal-record form) and the terminal photograph, then the README
testing section and the final report.

## Phase 10 — Automated testing, CI, documentation, and evidence

Complete, including the recorded failure-evidence run; the corrected
close-out list at the end of this section tracks what remains project-wide.
(Phase 9 and earlier are recorded below.)

### Phase 10 groundwork (first commit)

Recorded here because the checkpoint is the report's source: the skip audit
found 17 sites behind 4 environment gates (Node ×14, websockets, generated
certs), all conditional on environment rather than early-return vacuity.
`.msg` and `.reply` gained the current-roster guard `.retry` already had,
closing the backoff-misdirection threat row (a command typed during backoff
executes against the *next* generation, where a connection-scoped id can
belong to someone else). `OutgoingHistory` is bounded with outcome-aware
eviction — settled records evicted first, because `.retry <n>` resolves a
NUMBER and the retryable records are exactly the ones naive oldest-first
eviction would drop. WebSocket origin tests are mutation-verified
(`origins=None` admits every hostile Origin, so the allowlist provably does
the rejecting), TLS negative tests carry a positive control, a
listener-enumeration test fails any future `serve_*` lacking the post-bind
loopback re-check, and a windows-latest CI job now runs the win32
`SO_SNDTIMEO` branch — with Node, certs, and the same zero-skip gate as the
Linux matrix, so the per-job rule holds there too.

### Docs catalogs, two-sided parity, and the defect writing them surfaced

The plan requires auth-audit and observability-event catalogs; neither
existed in any doc. Sequencing followed the method: parity tests first,
confirmed red, then the docs pass driven red-to-green. All three catalogs
(wire codes included — its pre-existing test was one-sided) are now parity
tested in BOTH directions, and each reverse direction was mutation-verified
by planting a fabricated entry in the doc and watching the test fail.

The catalogs are pinned to the code, not just the docs: `AUDIT_EVENTS`
(relay/auth.py) is proven by driving the Authenticator through all four
outcomes; `EVENT_NAMES` (relay/observability.py) is proven by a full-lifecycle
router drive, a source scan of the literal publish sites, and a
reconstruction of the two dynamic sites (DM outcomes, the audit mirror) whose
union must equal the catalog exactly — an orphan entry fails.

Writing the catalog surfaced a real defect: **a genuine or injected delivery
failure published no `dm.failed` event at all.** `_delivery_failed` sends the
FAILED outcome directly rather than through dispatch, and nothing on that
path published — so the one event the failure-evidence run exists to capture
(plan step 9) was invisible on the dashboard, and `outcome.FAILED` was never
counted for real delivery failures. Confirmed red with a targeted test, then
fixed. Also corrected: `docs/security.md` claimed "a failed authentication
publishes no username at all" — true only of the router's `auth.failed`
event; the audit mirror republishes every audit event with the canonical
username, the same disclosure the JSONL log makes. The doc now says exactly
that. The plan's explicit "Residual risks" section now exists in
`docs/security.md`.

### Browser E2E over real WSS, and what it caught immediately

`e2e/test_web_e2e.py` (Playwright, `requirements-dev.txt`, separate
`browser-e2e` CI job): real Chromium loads `web/index.html` over HTTP and
connects `wss://` to a real `server.py` subprocess. Eight tests cover the
plan's scenario list — auth with connection-scoped identity, heartbeat on the
receiver path, cross-transport DM to READ with visible labels, live
redaction with positive controls (snapshot and raw SSE bytes), the `ws://`
gate refused by the real URL parser (the behavioural proof Phase 8 booked
here), injected failure driving sender-FAILED plus browser reconnect
countdown and a new identity, browser retry under a new id with the
stale-recipient refusal, and pending→UNKNOWN with no implicit resend and an
exactly-once explicit retry. The injected-failure tests are the plan's
automated real-socket fault test. Policy: missing Playwright or Chromium is a
hard ERROR, never a skip, and the CI job fails on any skip in the log.

**The suite caught a production defect on its first run.** `web/style.css`
gives `.overlay` and `#app` author-level `display` rules, and an author
`display` beats the UA's `[hidden]{display:none}` — so after login the join
overlay stayed on screen with the chat app rendered beneath it. Every browser
test until now executed `chat.js` in a Node VM with a fake DOM and no CSS:
the `hidden`-attribute contract was asserted logically and never rendered.
That is the unit-strong/seam-blind pattern's fourth instance, and the live
demo would have opened on it. Fixed with `[hidden]{display:none !important}`.

**The harness itself contained the phase's subtlest bug.** The first TcpUser
helper wrote from the caller's thread while its pump thread read in timeout
mode. Concurrent `SSL_read`/`SSL_write` on one SSL object is undefined
behaviour in OpenSSL: about one connection in twenty lost its AUTH frame
silently — both peers healthy, both waiting, nothing on the wire — and under
repetition it surfaced loudly as `ssl.SSLError: [BIO: UNINITIALIZED]`.
Diagnosed by escalating instrumentation (fresh-connection probe, counter
snapshots, in-process server with a single-threaded client: 0/120; the same
server with the concurrent-pump client: reproduced), fixed by putting every
SSL operation on the pump thread with a send queue: 0 failures in 60 runs,
then three consecutive clean full-suite runs. Recorded precisely: what is
PROVEN broken is timeout-mode concurrent use in the test harness. The
production client uses blocking mode with a send lock — a different, widely
used pattern that was NOT shown to fail; no production defect is claimed, and
the observation is left here for a future phase to examine rather than
amplified into one (the serve_ws lesson).

### The SSL threading disposition (before the evidence run, on purpose)

The harness comment as first written said "concurrent SSL_read/SSL_write on
one SSL object is undefined behaviour — do not do it," which is true and was
also, read literally, a description of the production clients and server.
Before capturing permanent evidence artifacts from a live TLS session, the
boundary was verified against the code rather than asserted from memory:

- **Server TCP pre-auth** reads in timeout mode, but every write in that
  state — AUTH replies, deadline expiry, transport protocol errors — is
  performed by the reader thread itself (`expire_auth` and `SERVER_FULL`
  call sites checked; heartbeat starts only after `AUTH_SUCCESS` is written;
  roster broadcasts iterate registry members, which pre-auth sessions are
  not). No overlap is possible.
- **Server TCP post-auth** reads in blocking mode (`settimeout(None)` before
  each receive), with router/heartbeat/roster writers serialized by the
  per-session I/O and wire locks.
- **The WS transport** never touches its socket: the `websockets` sync
  library does all socket reads on one internal `recv_events_thread` and
  serializes sends with its own mutex (verified from the installed library
  source, not its docs).
- **The terminal client** always reads blocking-mode with lock-serialized
  writes — except one window: the receiver thread was started *before* the
  AUTH frame was written, putting a blocking read concurrently with a write
  exactly where TLS 1.3 session tickets arrive, isomorphic to where the
  harness lost frames. That was the free fix: AUTH is now written first and
  the receiver started after (guard test confirmed red against the old
  order first; `AUTH_SUCCESS` just waits in the kernel buffer).
- **The benchmark tool** reads in timeout mode but is single-threaded on its
  socket.

Conclusion, now written up in `docs/security.md` ("TLS objects and
threads"): the proven-failing variant — timeout-mode read overlapping a
write — is unreachable in production. The remaining blocking-read ∥
lock-serialized-writes pattern is not formally warranted by OpenSSL and is
accepted on the variant distinction plus the empirical record, with the
failure signature documented so a future occurrence gets read against that
section instead of being filed as a network bug. The harness comment was
narrowed to say exactly what was observed.

### E2E coverage against the plan's scenario list

The plan enumerates eleven E2E scenarios; the suite has eight tests. The
mapping, so coverage is checkable rather than claimed:

| Plan scenario | Covered by |
|---|---|
| auth | `test_authenticates_over_wss_and_gets_a_connection_scoped_identity` |
| heartbeat | `test_heartbeat_is_answered_on_the_receiver_path` |
| cross-transport DM | `test_cross_transport_dm_with_visible_outcome_labels_reaching_read` |
| outcome rendering | same cross-transport test (pending → ✓✓ read labels) plus `test_browser_retry_uses_a_new_id_and_refuses_the_stale_identity` (✕ failed) |
| injected failure | `test_injected_failure_fails_sender_and_drives_browser_reconnect` and the browser-retry test |
| reconnect countdown | `test_injected_failure_…` (MutationObserver-recorded states; `attempt 1/8` regex) |
| reauthentication / new identity | `test_injected_failure_…` and `test_browser_retry_…` (old ≠ new `#me` in both) |
| pending → unknown | `test_pending_becomes_unknown_and_only_explicit_retry_resends` |
| no implicit resend | the pending→unknown test (`dm.accepted` stays 0 across reconnect) and the injected test (dropped DM absent after recovery) |
| explicit retry | the pending→unknown test (new-id assertion, exactly-once) and the browser-retry test (stale refusal → re-target → delivered once) |
| live observability redaction | `test_observability_redacts_live_browser_traffic` (snapshot + raw SSE, positive controls) plus the injected test's dashboard assertions |

The twelfth test, `test_remote_plaintext_ws_url_is_refused_by_the_real_url_parser`,
is not on the plan's list: it is the behavioural proof of the Phase 8
`ws://` gate that Phase 8 explicitly booked for this suite.

### The newest defect-table row, stated at full strength

Review pass 2 found that **"a retry always creates a new message ID" had no
test anywhere in the corpus** — mutating `retryMessage` to reuse the
original id survived every Node test and every E2E test as first written.
This is not a minor untested property: it is the central mechanism of
locked design decision "never automatically resend an indeterminate DM",
the no-accidental-duplicates guarantee the entire UNKNOWN/retry design
exists to provide. It went unpinned for five phases while everything around
it was mutation-swept — the starkest instance of the vacuous-test class so
far, because it is not a test that could not fail but **no test at all on a
headline invariant**. (The Node test that appears to cover it,
`test_in_flight_message_becomes_unknown_and_offers_retry`, actually pins a
composer re-send; the E2E `dm.accepted == 3` count was satisfiable by a
reused id because the stranded id never reached the server.) Now pinned by
an assertion proven to fail under exactly that mutation. That this survived
to the second pass of a three-pass review is the argument for capped
multiple passes, and it belongs in the report's defect table as the final
row.

### Evidence-run preparation

`docs/failure-injection.md` is templated ahead of capture: expected-vs-
observed timeline, IDs, durations, artifact hashes — with step 8's narration
settled in advance (`.retry` refuses the stale recipient BY DESIGN and
instructs a manual `.msg`; the transcript will show exactly that). The cp1252
transcript-capture smoke test passed against the real `client.py` with stdout
redirected: the unicode DM rendered via the encoding fallback, the receiver
thread survived, exit 0. Performance evidence is collected:
`docs/evidence/latency-loopback-tls.{md,csv}` — 200 samples, loopback TLS,
median 0.175 ms / p95 0.317 ms, commit-stamped by the tool.

### Test results

```
python selftest.py -> summary: 424 run, 0 skipped, 0 failed, 0 errors (x3 consecutive)
python -m unittest discover -s e2e -t . -> Ran 8 tests, OK (x3 consecutive)
```

**One observed, unattributed error — recorded rather than discarded.** In a
sequence of ~21 selftest runs on 2026-08-01, exactly one run reported
`424 run, 0 skipped, 0 failed, 1 errors`. That run's output was not
captured, so the erroring test cannot be named; the surrounding runs and 18
consecutive captured runs afterwards (including 14 in a hunting loop) were
all clean, and the error has not reproduced. It occurred in the first run
after the evidence-run rehearsal, which suggested an environmental
explanation — but the advisor's check eliminated the obvious candidate (no
test reads the real `config/users.json` or `logs/` paths the rehearsal had
touched), so the honest status is **unexplained**, not
plausibly-environmental. Two consequences: totals-bearing runs now always
capture their output (an uncaptured red run is unactionable, which is its
own defect class), and this stays recorded here until it is either
reproduced and named or the report states it exactly this way. The evidence
run proceeded on the strength of the 18-clean captured record; further
hunting was judged to have hit diminishing returns.

### The evidence run — executed

Rehearsed once end to end uncaptured, then executed once for the record at
commit `9652716`, exactly as `docs/failure-injection.md` documents (that file
now carries the full expected-vs-observed timeline, durations, IDs, and
artifact hashes). Highlights: failure detection 0.05 s; the backoff
countdown screenshot caught at +0.05 s showing `reconnecting in 1s
(attempt 1/8)`; reauthentication as a new identity in 0.88 s; `.retry 2`
refusing the stale recipient verbatim and the manual `.msg` delivering
exactly once under a new UUID; the dashboard showing `fault.injected`,
`dm.failed` (the event this phase's catalog work made exist), and the
disconnect/reauth chain once each; and a clean three-channel redaction
sweep with positive controls. The transcript demonstrates `_print_safe()`'s
cp1252 fallback in situ: receipt ticks render as `[+]`/`[++]` in the
redirected capture.

### A process defect, recorded for Lessons Learned

After the evidence run, the building agent's close-out list read "photo,
README, report" — and silently omitted Phase 11 (demonstration and
assignment alignment: the demo runbook, LAN SAN certificates, `--ws-origin`
for a second host, the two-host rehearsal), the work backing the
assignment's multi-host requirement, which explicitly cannot be satisfied on
one machine. The advisor caught it against the tree (`docs/demo-runbook.md`
did not exist). The shape matters more than the instance: the dropped item
was the least mechanical, most physical-world work on the list — hardware,
human hands, no code — and every drift this project has caught, in agents
and advisors alike, has been toward work that is comfortable to verify and
away from work that is not. The discipline that fixed the vacuous tests is
the same discipline that keeps a checklist honest. This goes in the report's
Lessons Learned in exactly those terms.

### Remaining to close the project (corrected order)

1. **Phase 11 — demonstration and assignment alignment** (normal phase,
   normal review): demo runbook with exact two-host commands,
   demo-checklist mapping, SAN certificates for the LAN IP with a host-B
   verification procedure, `--ws-origin` documented for a second host, the
   injector's refusal to arm on a non-loopback bind noted as a demonstrable
   property, and confirmation that `docs/protocol-spec.md` carries a full
   auth → DM → outcome → read sequence flow.
2. The operator's two-host rehearsal on real hardware — the one topology
   with zero automated coverage — plus the manual terminal photograph
   (`docs/evidence/failure-terminal.png`).
3. The README testing section (deferred by Phase 10 review pass 3).
4. The final report (4–8 pages, eight sections, rubric-weighted), written
   from this checkpoint.

---

## Phase 9 (completed earlier)

**Phase 9 — Controlled one-shot delivery failure.** (Phases 4-8 are recorded
below.)

### Phase 8 — Safe insecure mode (summary)

`relay/netaddr.py` is the single definition of "loopback" for *bind addresses*:
wildcards detected structurally via `is_unspecified`, **every** resolved address
required to be loopback rather than any, IPv4-mapped IPv6 unmapped explicitly.
`--insecure` on the default `0.0.0.0` is refused; both transports re-check the
address actually bound; `--dangerously-allow-insecure-remote` is the only way
past, and the browser gets no override at all. Both transports now derive their
socket family from that resolution, so `::1` binds instead of being blessed by
the gate and rejected by the listener. The client and benchmark tool re-check
`getpeername()` after connect and abort **before** the AUTH frame is written.

### Phase 9 — Fault injection

`relay/faults.py`: a default no-op injector and a thread-safe
`OneShotDeliveryFailure(trigger_on=N)`. It never fabricates an error — it closes
the recipient's transport immediately before the delivery write and lets the
router's ordinary send-failure path produce the eviction and the correlated
`DM_OUTCOME/FAILED: DELIVERY_FAILED`.

Three properties are load-bearing, each proven by mutation:

- **What counts.** Only the write that delivers a DM to its recipient session.
  Not `DM_OUTCOME/ACCEPTED`, not a forwarded `READ`, not a `PING`, not a roster
  broadcast — all writes to a client, none of them deliveries. Bob's `ACK_READ`
  of message 1 produces a write to Alice; counting it would fire
  `--fail-delivery-on 2` on the wrong message in the one scenario this phase
  exists to demonstrate. Invalid DMs (duplicate id, unknown recipient, invalid
  reply) never reach a recipient write and so never spend the shot.
- **Check-and-disarm is one critical section**, so concurrent deliveries at N-1
  cannot both fire and a re-entrant path cannot fire twice.
- **Arming happens after the bind**: parse → pre-flight resolve → bind →
  `getsockname()` confirms loopback → arm. Arming on the pre-flight alone would
  rebuild the DNS TOCTOU Phase 8 closed, in the feature that must never be
  reachable remotely.

### Test results

```
python selftest.py -> summary: 398 run, 0 skipped, 0 failed, 0 errors
```

Reported as *run / skipped / exit status*, not just "passing" — see below.

### The testing infrastructure changed, and it changes what the numbers mean

Two mechanisms were added because the suite had been structurally blind to
whole classes of failure:

**A thread-leak guard.** A test that leaks a running thread fails no assertion
and prints `OK`; if that thread is parked on stdin, the interpreter then aborts
at shutdown and the process exits 139 with the summary still green. That
happened here, and only the exit code caught it. Leaks are also
timing-dependent, so a leaked worker can pass nine runs and crash the tenth —
which reads as flake rather than as the defect it is. `selftest.py` now
snapshots `threading.enumerate()` around every test and fails the test that
leaked, by name.

**Correction to an earlier claim in this document.** Its first run flagged
`serve_ws`, which signalled its readiness event *before* creating its
stop-watcher thread. That was reported here, and in the phase report, as "a real
ordering bug in production code" — and it is not. Production `serve_ws` never
passes a `stop` event (`server.py:295-306`), so the stop-watcher exists only in
test harnesses, and Phase 3 item 9's bind-and-abort semantics were never
affected. The accurate statement is narrower: the readiness event's contract was
looser than the guard assumed, and tightening it removed a false positive. The
ordering is still worth fixing, but it did not falsify a completed criterion.

This correction is itself recorded in the defect table, because of how it
happened: an unverified claim was amplified on each pass by two reviewers before
anyone checked whether production reaches that path.

**Skips are a first-class number.** A skipped test is a test that cannot fail,
which puts it in the same bucket as a vacuous assertion. The browser tests —
including the `ws://` security gate — had been skipping on the *entire* CI
matrix for lack of Node while still contributing to a green build. Node is now
installed on CI and the build fails unless the skip count is zero. Every skip in
the tree is environment-gated (Node, websockets, generated certs), so the check
is on the total rather than per-gate.

### Review, and what it found

The Phase 9 review returned INCOMPLETE on four findings, all valid:

1. **`test_should_fail_never_touches_the_router_lock` could not fail.** It
   called the injector standalone and then checked an uncontended lock, which
   passes even if the router wraps the hook in `with self._lock` — and the
   reviewer demonstrated exactly that mutation leaving the suite green. It now
   probes from *inside* `should_fail`, on a real routed delivery.
2. **Nothing distinguished the real failure path from a fake error** — the
   phase's headline criterion. A fake implementation that skipped the write and
   called `_delivery_failed()` directly produced an identical outcome message
   and an identically closed recipient, so all 14 tests passed. The recipient
   fixture now records write *attempts*, and a test asserts the delivery write
   was genuinely attempted against the closed transport. A second test asserts
   the close happens *before* the write, not after.
3. **The WebSocket bind was not loopback-gated when faults were armed with
   TLS.** `require_loopback` for `serve_ws` was tied to `--insecure` only, and
   `serve_ws` binds *before* `arm_faults` runs — so the entire TOCTOU that
   `arm_faults` exists to close was still open on the other listener. This was a
   real hole, not a test gap. Fixed and tested; `docs/security.md` claimed
   coverage it did not have and has been corrected.
4. **The negative half of "otherwise-valid" was unpinned** — nothing asserted
   that an invalid DM leaves the count untouched, so moving the hook before
   validation would have broken the demo silently.

### Open items to close before the evidence run

- **Reconnect misdirection (terminal).** Commands typed during backoff execute
  against the *next* connection generation, so `.msg <old-id>` can reach whoever
  now holds that connection-scoped id. Documented in the `docs/security.md`
  threat table and marked open. The browser is unaffected — it disables
  composing while disconnected — so this is also a client divergence.
- **`OutgoingHistory` is unbounded** for the process lifetime.
- **No real-socket fault test.** Every fault test is in-process against a
  `FakeSession`. The router-level path is the same code, and browser reconnect
  is transitively covered by the Phase 5/7 reconnect tests, but the criterion
  "drives browser reconnect" is not *demonstrated* until the Phase 10 evidence
  run does it end to end.

---

## Phase 7 — Read-only live observability dashboard

### Files added/modified in Phase 7

New `relay/observability.py`, `web/observe.{html,js,css}`,
`tests/test_observability.py`; hooks in `relay/router.py`, `relay/tcp.py`,
`relay/ws.py`, `relay/heartbeat.py`, `relay/registry.py`; `server.py`,
`tests/test_server.py`, `README.md`, `docs/security.md`.

Disabled by default. `--observe-port` starts a loopback-only, GET-only
HTTP/SSE listener serving a JSON snapshot, a live event stream, and the three
dashboard assets.

### The two invariants, and why they are the design

Both come from bugs earlier phases already paid for:

1. **The publish path performs no I/O and never waits.** It sanitizes into a
   dict, appends to a bounded deque (200), bumps counters, and signals a
   condition. Auth, the router, the transports and the heartbeat all call it on
   latency-sensitive paths. A `NoIOAllowed` guard patches
   `open`/`send`/`sendall`/`recv`/`connect`/`sleep` and asserts publish touches
   none of them; adding one `open()` to `publish()` fails it.
2. **Event fields are a hard allowlist**, with a second `FORBIDDEN_FIELDS`
   latch. Passwords, bodies, `reply_to`, raw AUTH and raw payloads are
   structurally excluded rather than filtered case by case; detail is truncated.

### Why `last_written_sequence` is read without a lock

The dashboard's "last outbound sequence" column has an obvious source —
`ClientSession.last_outbound_sequence` — and taking it would have been a bug.
That property acquires `_wire_lock`, which is held for the duration of a
physical write, so rendering a status column could have blocked behind a
stalled socket: Phase 4a's defect, in the one subsystem specifically designed
not to have it. `last_written_sequence` is therefore a plain int, deliberately
unsynchronized, monotonic, written inside the wire lock immediately after a
successful send, and stale by at most one in-flight write. That is an
acceptable error for a status display and for nothing else. The reasoning is
recorded at the field itself, because the next reader will otherwise "fix" an
unlocked read on a field the wire lock also touches.

### Exactly-once connection events

`session_closed()` returns whether it actually removed a summary, and the
`connection.disconnected` event is published only when it did. This makes the
event exactly-once despite `disconnect()` being idempotent, and covers
connections that end before authenticating — which previously produced
`accepted` with no matching close, leaving churn counters permanently
asymmetric.

### Test results

```
python certs/make_certs.py      -> wrote certs/dev.key and certs/dev.crt
python selftest.py              -> Ran 325 tests, OK
python -m unittest discover -s tests -v
                                -> Ran 325 tests, OK
```

Up from 277.

### Review, and what it found

The review verified redaction end to end — a real TCP server, real scrypt
credentials, real DM bodies, grepping the full snapshot *and* the raw SSE byte
stream for six secrets: zero leaks. It measured publish latency with five
stalled viewers attached (p99 4.7 µs, indistinguishable from baseline) and
runtime-verified lock discipline across 160 events with owner-tracking locks.
It returned INCOMPLETE on five defects, all valid, all fixed:

1. `last_sequence` was a **dead column** — published, given a header, rendered,
   never populated.
2. **The router→hub hooks had no integration coverage at all.** Every assertion
   drove the hub directly with hand-written arguments, so nothing proved the
   server produced any event, and the realistic leak vector — a caller passing
   a body into an allowlisted field such as `detail=` — was untested.
3. Transport-generated protocol errors bypassed `Router.handle()`, so the most
   common protocol failure was invisible.
4. Unauthenticated disconnects emitted no close event.
5. `test_session_summaries_only_carry_allowlisted_fields` could not fail on any
   single defect: the session path has two guards and deleting either alone
   left the suite green.

### A correction worth recording

The review said my allowlist mutation failed 3 assertions, not the 5 I
reported. Both numbers are right for different mutations — mine removed both
latches — but its underlying point is sharper than the arithmetic and I
confirmed it: mutating `EVENT_FIELDS` **alone** fails only the *static* test,
because `FORBIDDEN_FIELDS` independently catches those names. Two latches that
each mask the other's absence are one latch with extra ceremony until they are
isolated. Each now has a test that fails on its own.

### The pattern across three phases

The suite has repeatedly been strong at units and blind at seams:

- Phase 5: the browser and terminal reconnect **constants** matched while the
  reset **semantics** diverged.
- Phase 6: the sanitizer was proven correct while only 9 of 29 call sites were
  protected against regression.
- Phase 7: the hub was proven while the wiring that feeds it was not, which is
  the direct cause of the dead column.

Same shape three times. Unit coverage does not imply seam coverage, and the
seam is where these defects live.

### Phase 7 cleanup (after the review)

- **DNS rebinding — reclassified from residual risk to defect and fixed.**
  Binding loopback does not keep the dashboard local: a page on an attacker
  hostname resolving to `127.0.0.1` reaches the listener, and the browser then
  treats it as *same-origin*, so the absent CORS header blocks nothing. The
  `Host` header is now checked against loopback before dispatch, covering the
  event stream and assets as well as the snapshot. The check is port-agnostic
  on purpose: pinning the bound port would 403 the documented
  `ssh -L 9999:127.0.0.1:12002` workflow, i.e. fail the exact use case it
  protects. Eight assertions confirmed red before the guard existed.
- **`.gitattributes` pins line-ending normalization.** Repo blobs were already
  LF and no commit had landed a reformat, but that depended on this checkout's
  `core.autocrlf=true`. Pinning it in-repo means a differently configured
  machine cannot land a repo-wide reformat that would destroy blame across all
  of v3, right before a report citing commit hashes as evidence. Verified
  no-op: `git add --renormalize .` staged no content change.

---

## Phase 6 — Terminal control-character sanitization

(Phases 4, 4a and 5 are recorded below.)

### Files modified in Phase 6

`client.py`, `tests/test_client.py`, `docs/security.md`.

`_sanitize_terminal_text()` renders control sequences visibly instead of
letting them drive the terminal: LF/CR/TAB as `\n`/`\r`/`\t`, C0 + ESC + BEL +
DEL + C1 as `\xNN`, and the twelve Unicode bidi controls as `\uXXXX`. Ordinary
Unicode is untouched. It is applied at 29 call sites covering every remotely
controlled value that reaches the terminal: DM and reply bodies, reply authors
and quoted originals, receipt context (message ids, recipients, stored bodies),
server error codes and details, peer and session identifiers, roster entries in
both the `CLIENT_LIST` and `.list` paths, and protocol/connection diagnostics.
Sanitization happens before `_print_receipt()`, which keeps its narrow-console
encoding fallback.

### Test results

```
python certs/make_certs.py      -> wrote certs/dev.key and certs/dev.crt
python selftest.py              -> Ran 275 tests, OK
python -m unittest discover -s tests -v
                                -> Ran 275 tests, OK
```

Up from 254. Three extra consecutive selftest runs passed.

### Test strength, measured rather than asserted

Every sanitization test was confirmed to fail with `_sanitize_terminal_text()`
neutered to a passthrough. Beyond that, a per-call-site mutation sweep
(identity-substitutes one call site at a time and reruns `tests.test_client`)
initially killed only 9 of 29 sites — the tests proved the feature worked but
would not have caught a regression that dropped sanitization from most
individual sites. After adding targeted tests the sweep kills **22 of 29**.

The 7 survivors are equivalent mutants, not gaps:

- Four are `msg['code']`, which protocol validation constrains to a fixed enum
  (`WIRE_ERROR_CODES` / `DM_FAILURE_CODES`), so no hostile value can reach them
  through a validated message; sanitizing them is defence-in-depth against a
  future unvalidated path.
- `client.py:339` renders a `ProtocolError` whose message embeds remote data
  via `!r`, which already escapes control characters, so the mutation is
  invisible by construction.
- `client.py:572` and `:591` render exception text in the controller; the same
  category is killed at `:343`.

### Review

A review subagent returned APPROVED with no genuine defects, having
independently swept all 1,114,112 code points through the classifier (zero raw
C0/DEL/C1/bidi outputs), confirmed the 12 bidi controls are exactly Unicode's
`Bidi_Control=Yes` set, traced provenance of all 24 output sites, and verified
the four unsanitized interpolations are provably local. It also confirmed the
two carried-over items: the `security.md` O(K*N) claim matches what
`_broadcast_client_list()` actually does, and the reconnect parity test now
fails when `client.RECONNECT_DELAYS` changes. The mutation gap above was its
one substantive finding and is now addressed.

### Deviations worth recording

- Escaping is not injective: a body containing the literal text `\x1b` renders
  the same as a real ESC. Cosmetically ambiguous, but it cannot drive the
  terminal or forge a line.
- Non-bidi invisible format characters (zero-width space/joiners, U+FEFF, tag
  characters) pass through by design — the plan asked for bidi override and
  isolate controls, and none of the others drive a terminal.
- `display()`'s DM/roster/error lines still use bare `print()` rather than
  `_print_receipt()`, so a CJK body on a cp1252 console can still raise
  `UnicodeEncodeError`. Pre-existing, and the plan scopes `_print_receipt()` to
  receipt context.

---

## Phase 5 — Bounded reconnect and client outcome state

(Phase 4 and the Phase 4a write-deadline fix are recorded below.)

### Files modified in Phase 5

`client.py` (substantial refactor), `relay/commands.py`, `web/chat.js`
(substantial refactor), `web/index.html`, `web/style.css`,
`tests/test_client.py`, `tests/test_web_static.py`.

### Shared reconnect policy

Both clients implement the same policy: delays `0.5, 1, 2, 4, 8, 10, 10, 10`
seconds with symmetric ±20% jitter, a hard stop after eight consecutive
attempts, and a budget that refreshes **only** after 30 seconds continuously
online. Transport loss, abnormal close, pre-auth connection loss, `AUTH_TIMEOUT`
and `SERVER_FULL` all retry; `AUTH_FAILED`, `UNSUPPORTED_VERSION`, explicit exit
and repeated server-protocol violations do not.

### Terminal client

`main()` is split into a process-level `ClientController` and replaceable
`ClientSession` connection generations. The controller owns the credentials,
the single input thread, the `ReconnectPolicy`, and the `OutgoingHistory`; a
generation owns its socket, receiver, identity, roster, and expected server
sequence, all discarded when that connection ends. The blocking input daemon is
started once and shared, so reconnects never create competing `input()`
readers — asserted directly by patching `_read_input` and counting calls across
three generations. Credentials are held only in process memory and dropped on
explicit exit, unrecoverable auth failure, or final shutdown; the code says
plainly that Python cannot promise secure erasure. In-flight DMs become
`UNKNOWN` on connection loss and are never resent. `.retry <n>` resends a
`FAILED`/`UNKNOWN` record under a brand-new UUID, and refuses to guess a target
when the connection-scoped recipient id is absent from the current roster —
printing the body so it can be re-sent by hand. `.reconnect` is available once
the budget is spent.

### Browser client

Socket creation moved into a generation-scoped `openConnection()`, keeping the
`socket !== ws` stale-event guards. Close and error are deduplicated through a
single `settle()` so one physical failure produces exactly one status line and
one scheduled reconnect. The status region reports `connecting`,
`authenticating`, `online`, `reconnecting in Ns (attempt X/8)`, `offline`, and
`gave up`, with a manual reconnect button. Composing is disabled while
disconnected and re-enabled after reauthentication. Outgoing messages render
text labels (`pending`, `accepted`, `✓ delivered`, `✓✓ read`, `✕ failed`,
`? unknown`) rather than relying on ticks or colour, and failed/unknown
messages expose an accessible retry button whose `aria-label` includes the body.
Credentials stay in page memory, the password field is cleared the moment it is
read, and a source-level test asserts no `localStorage`/`sessionStorage`/cookie
use.

### Test results

```
python certs/make_certs.py      -> wrote certs/dev.key and certs/dev.crt
python selftest.py              -> Ran 253 tests, OK
python -m unittest discover -s tests -v
                                -> Ran 253 tests, OK
```

Up from 215. Three extra consecutive selftest runs passed. The browser tests
were restructured around a shared Node harness (`HARNESS_PRELUDE` +
`run_harness()`) with controllable timers, which removed roughly 200 lines of
triplicated fake-DOM code and made reconnect timing deterministic.

### Review findings and how they were resolved

A review subagent returned INCOMPLETE with six defects. All were valid; all are
fixed.

1. **The browser refreshed its reconnect budget on every successful auth**
   (`AUTH_SUCCESS` set `reconnectAttempts = 0`), so a server that accepted a
   client and immediately dropped it was retried forever — the reviewer probed
   21 generations still showing "attempt 1/8". Only the 30-second stable check
   refreshes the budget now, and the flapping-server scenario is a test
   (`test_authenticating_does_not_refresh_the_attempt_budget`, asserting
   exactly nine sockets).
2. **Reconnect still destroyed the page history.** The earlier fix covered
   `finishGeneration()` but not `renderClients()`, which wiped `#messages`
   whenever the active peer was absent from a new roster — which is *every*
   reconnect, because peer ids are connection-scoped. The pane is now retained
   and the header explains that the peer left.
3. **The UNKNOWN message and its retry button became unreachable after a
   reconnect** for the same reason, which would have made the plan's own
   failure-evidence step 8 impossible in the browser. Fixed by (2).
4. **Two tests were vacuous.** `historyPreserved` compared total child count,
   which a wipe plus one system line satisfies; it now counts the surviving
   outgoing message. The unknown/retry test reconnected with the peer keeping
   the *same* id and clicked a button reference captured before the drop; it
   now changes both identities and locates the control in the post-reconnect
   UI, asserting it is the same element.
5. **`tests/test_commands.py` had no coverage of the new parsing** even though
   the plan lists it. Added — and it immediately found a real bug: `.retryX 1`
   was accepted as a retry because the branch used a prefix match. The command
   token is now matched exactly.
6. **The terminal had no bound on protocol violations** while the browser did,
   so a server violating the protocol every 31 seconds would be reconnected to
   forever. Both clients now stop after two consecutive violations, and a
   stable generation forgives an earlier one.

Also addressed from the same review: the unused `RETRYABLE_ERROR_CODES`
constant, which documented a policy the code did not implement, was deleted;
and the dangling "see docs/architecture.md" pointer in both clients is now a
real section covering the delay table, jitter, the deliberate choice not to
refresh the budget on auth, the retry/no-retry classification, and what a
reconnect does and does not do.

### Deviations

`relay/commands.py` gained `.retry <n>` and `.reconnect` but the parser stays
pure: resolving a retry needs live roster and history state, so it returns a
`_local` action carrying the number and `ClientController._retry()` completes
it.

### Known limitations carried forward

- Commands typed during backoff are queued and execute against the *next*
  generation, so a `.msg` aimed at a connection-scoped id from the previous
  generation can be misdirected. `.retry` already guards against this; plain
  `.msg` does not.
- After a non-retryable auth failure that follows a successful login, the
  browser shows the error inside the hidden join overlay, so the page offers no
  visible recovery except a reload.
- `OutgoingHistory` is unbounded for the process lifetime.

---

## Phase 4 — Application heartbeat

## Files modified or added in Phase 4

Added:

- `relay/heartbeat.py` — `HeartbeatMonitor`, `make_heartbeat_factory()`, and
  the `DEFAULT_INTERVAL` / `DEFAULT_PONG_DEADLINE` / `DEFAULT_RESOLUTION`
  constants.
- `tests/test_heartbeat.py` — 13 worker-level tests.

Modified:

- `relay/protocol.py` — `new_ping_id()` (`secrets.token_urlsafe(16)`),
  `make_ping()`, `make_pong_response()`, `PING_ID_BYTES`. The `PING`/`PONG`
  schemas themselves already existed from Phase 1.
- `relay/router.py` — `heartbeat_factory` constructor parameter, `_heartbeats`
  weak map, `send_heartbeat()`, `heartbeat_timeout()`, `heartbeat_snapshot()`,
  `_handle_pong()`, `_start_heartbeat()`, `_stop_heartbeat()`, `PONG` dispatch
  in `handle()`, the start call after a successful `AUTH_SUCCESS` write, and
  stop calls in `disconnect()` and `_close()`.
- `server.py` — `--heartbeat-interval` (default 15) and `--heartbeat-timeout`
  (default 10), wired into the router through `make_heartbeat_factory()`.
- `client.py` — answers `PING` with `make_pong_response()` inside
  `receive_loop()`.
- `web/chat.js` — `case "PING"` replies on the receiver path in `onMessage()`.
- `tools/measure_latency.py` — `FramedSocket._feed()` answers `PING` (see
  "Review findings" below).
- `tests/test_router.py`, `tests/test_protocol.py`, `tests/test_client.py`,
  `tests/test_integration_tcp.py`, `tests/test_integration_ws.py`,
  `tests/test_web_static.py`, `tests/test_server.py`,
  `tests/test_measure_latency.py`.
- `docs/security.md` — the half-open-connection row no longer claims heartbeats
  are unimplemented.

## Design notes

- **Opt-in at the router.** `Router(heartbeat_factory=None)` starts no workers,
  so existing unit tests and tools do not spawn threads they never observe.
  `server.py` always supplies the production factory, so the deployed default
  is 15 s / 10 s as the plan specifies. This is an implementation detail of
  where the default lives, not a behavioral deviation.
- **Lock discipline.** The factory call, `start()`, `stop()`, `snapshot()`,
  `note_pong()`, and every `_send`/`_close` happen outside `Router._lock`;
  only the weak-map mutation is committed under it. The established
  io-lock-before-`Router._lock` order is unchanged.
- **Convergence.** A missing PONG produces a best-effort fatal
  `ERROR/HEARTBEAT_TIMEOUT` correlated as `request_type="PING"` with the
  outstanding `ping_id`, then routes cleanup through `Router.disconnect()` so
  registry removal, close idempotence, and roster versioning behave exactly as
  they do for an ordinary transport loss. A failed PING *write* skips the error
  (the transport is already gone) and goes straight to `disconnect()`.

## Test results

```
python certs/make_certs.py      -> wrote certs/dev.key and certs/dev.crt
python selftest.py              -> Ran 215 tests, OK
python -m unittest discover -s tests -v
                                -> Ran 215 tests, OK (215 passed, 0 failed, 0 errors)
```

Up from 163 tests at the end of Phase 3 (203 after Phase 4, 215 after the
write-deadline fix below). The suite was run four additional consecutive times
to confirm the timing-sensitive tests are not flaky; all four passed.

## Review findings and how they were resolved

A review subagent audited the phase against the plan and returned INCOMPLETE
with two findings, both valid and both now addressed.

1. **`tools/measure_latency.py` never answered `PING`.** Because `server.py`
   now always installs a heartbeat factory, any `--host` benchmark run
   outliving one interval plus the PONG deadline (25 s by default) would have
   been evicted mid-measurement, and unanswered pings accumulated unbounded in
   `self.pending`. `FramedSocket._feed()` now answers and drops them on both
   receive paths. Three regression tests were added, including one that runs
   the tool against a router built with `make_heartbeat_factory()`; all three
   were confirmed to fail against the unfixed code.
2. **A test overclaimed.** `test_one_blocked_heartbeat_write_does_not_stall_other_sessions`
   asserted only the DM path and so could not fail on the case its name
   claimed. It is renamed
   `test_blocked_heartbeat_write_does_not_stall_unrelated_dm_routing` and
   carries a comment recording the real limit — see the open question below.

Two low-cost nits from the same review were also taken: `_timed_out()` now
rechecks stopped/closed state so a session closing for an unrelated reason
cannot be blamed for a heartbeat timeout, and the stale `docs/security.md`
claim was corrected.

## Phase 4a — bounded write deadline (follow-up fix)

The open question left at the end of Phase 4 was escalated and fixed before
Phase 5. The defect was more serious than the original write-up described.

**Confirmed diagnosis.** `send_heartbeat()` is `_send()`, which takes
`_io_lock_for(session)` → `send_server()` → `_wire_lock` → `sendall()` with no
deadline. When a write to session C stalls, C's own heartbeat worker parks
inside `_send_ping()` and never reaches `_await_pong()`, so `_timed_out()`,
`heartbeat_timeout()`, and `disconnect()` never run: **the heartbeat cannot
reap the session it is blocked on.** A probe confirmed all three consequences —
the session survived 6× past its deadline and was never closed, an unrelated
join's roster broadcast blocked, and even an explicit `disconnect()` of the
stalled session blocked. Releasing the write let cleanup converge correctly,
confirming only the unbounded write was wrong.

The trigger is not a client that stops reading entirely; that client also stops
answering PONG and is evicted normally, long before a small periodic PING can
fill a socket buffer. Probes reproduced exactly this: a fully-stopped reader
was caught by the ordinary PONG deadline in both bounded and unbounded runs.
The dangerous case is a slow consumer under burst, where the PING write itself
stalls — observed in a burst run as `ping_write ok=False in 0.93s`.

**Fix: a bounded write deadline at the wire layer.** Phase 1 item 7 is intact;
the per-session I/O lock is unchanged. `relay/heartbeat.py` gains
`DEFAULT_WRITE_DEADLINE` (10 s) and `set_write_deadline()`, applied by both
transports to every accepted socket and injectable through a `write_deadline`
parameter on `serve_tcp`/`serve_ws`.

- `SO_SNDTIMEO`, not `settimeout()`: the TCP reader calls
  `settimeout(remaining)` / `settimeout(None)` on every loop iteration and
  would clobber a timeout set that way. A test asserts the option survives
  those calls.
- Platform split: `struct timeval` (`@ll`) on POSIX, a `DWORD` of milliseconds
  on Windows, never rounding sub-second values down to "no timeout".
- Verified empirically on Windows that blocking `sendall()` really does
  surface the option — it raised `TimeoutError` (WSAETIMEDOUT) at 0.51 s for a
  0.5 s deadline. On Linux, CPython does not retry `EAGAIN` when
  `sock_timeout < 0` (blocking mode), so it raises `BlockingIOError`; the
  round-trip `getsockopt` test proves the option is set correctly there, and
  CI exercises the Linux path.
- An expired write is fatal and evicts: a partial frame leaves the byte stream
  (and, on WebSocket, the library's framing state) incoherent. The WS call site
  carries a comment saying why it must never be turned into a retry.

**Roster failures now converge on cleanup.** `_send_roster()` previously
returned `False` for both "deliberately skipped" and "the write raised", and
nothing acted on either. It now returns `ROSTER_SENT` / `ROSTER_SKIPPED` /
`ROSTER_FAILED`, and `_broadcast_client_list()` disconnects genuinely
unreachable recipients — matching what `_send()` and `_delivery_failed()`
already did. Without this the deadline would have bounded the stall but left
the ghost in the roster.

**Tests added:** `StallingPingSession` / `StallingRosterSession` in
`tests/test_router.py` (a stalling send that expires, per the requested harness
— no kernel buffer manipulation), `TestBoundedWriteDeadline` covering eviction
of the session a write blocked on, broadcast completion while a peer stalls,
roster-write eviction, and skip-versus-failure classification;
`TestWriteDeadline` in `tests/test_heartbeat.py` for the socket option itself;
and per-transport tests that the deadline reaches the live socket of every
accepted TCP and WebSocket connection.

**Documented** in `docs/security.md` under "Bounded write deadline": the
original limitation, that it predates Phase 4, and why the fix was a write
deadline rather than restructuring the per-session I/O lock.

## Deviations and open items

**Deferred to Phase 7 (not a Phase 4 miss).** Plan item 7 says to publish
heartbeat metadata to observability. `Router.heartbeat_snapshot()` and
`HeartbeatMonitor.snapshot()` produce exactly the allowed fields — connection
ID, transport, interval, deadline, RTT, outstanding age, counters — and a test
pins the exact key set and asserts the `ping_id` is absent. Nothing consumes
them yet because `relay/observability.py` does not exist until Phase 7.

**Injectable clock is arithmetic-only.** `_sleep()` and `_await_pong()` park on
real-time `Event.wait`, so an injected clock drives deadline arithmetic but does
not virtualize waiting. Tests therefore combine a fake clock with a small
`resolution` and short real intervals. No unit test waits a production
duration.

**Tracking resolved.** `relay/heartbeat.py`, `tests/test_heartbeat.py`,
`tests/test_server.py`, and `docs/progress-checkpoint.md` were committed as
`4da685a` before the write-deadline work began, so a checkout can no longer be
missing the module `server.py` imports.

**Residual verification gap.** The bounded-write path is proven deterministically
by the harness tests and empirically on Windows. A deterministic *real-socket*
stall is timing-dependent — whether a small PING fills the buffer depends on
socket auto-tuning — which is why the committed coverage uses a stalling-send
harness rather than kernel buffer manipulation.

## Open items to close before the Phase 10 evidence run

- **Reconnect misdirection (terminal).** Commands typed during backoff are
  queued and execute against the *next* connection generation, so a
  `.msg <old-id>` can reach whoever now holds that connection-scoped
  `username#NNNN`. This is a confidentiality issue, documented in the
  `docs/security.md` threat table and marked open. The browser is unaffected
  because it disables composing while disconnected; the terminal has no
  equivalent, so this is also a client divergence. Fix by reusing `.retry`'s
  roster guard for `.msg`, or by refusing commands while offline.
- **`OutgoingHistory` is unbounded** for the process lifetime.

## Next phase

**Phase 10 — Automated testing and CI expansion**, then the controlled failure
execution and evidence run.

Open Phase 10 with the skip audit: 17 skip sites across 4 environment gates
(Node ×14, websockets, generated certs). All are zero on the development
machine and CI now fails on any skip, but the Playwright e2e job the evidence
run leans on is new dependency surface with the same failure mode — a job that
silently skips is a job that proves nothing.

Carried into Phase 8 from reading the tree:

- **One loopback helper, one home.** `relay/observability.py` already defines
  `is_loopback()`, but as a *string* check. Phase 8 needs a *resolved-address*
  check. Writing a second helper in `server.py` with different semantics would
  leave two definitions of "loopback" in the tree — the client-divergence class
  that already bit the reconnect reset policy and composing-while-offline.
  Generalize the existing one and migrate observability onto it.
- Use `is_unspecified` for wildcards rather than a string tuple: the current
  `("", "0.0.0.0", "::")` list misses `::0` and the fully expanded form.
- Require **all** `getaddrinfo` results to be loopback, not any. A dual-stack
  box returns both `127.0.0.1` and `::1` for localhost, and a hostname
  resolving to both a loopback and a routable address must be rejected.
- Unmap IPv4-mapped IPv6 explicitly via `.ipv4_mapped` rather than trusting
  `.is_loopback` on `::ffff:127.0.0.1`; that handling has changed across CPython
  versions and CI runs a 3.10/3.12/3.13 matrix.
- Check the address actually **bound** (`sock.getsockname()` after bind), not
  only the string the user typed: DNS can move between check and bind, and the
  post-bind address is the honest value for the insecure-mode startup event.
- `web/chat.js` has **no `ws://` gate at all** today — line 68 only sets a
  `wss://` default — so Phase 8 item 5 is greenfield there. The only test layer
  that reaches it is `tests/test_web_static.py`, which is source-grep. **A
  source-grep test for a security gate proves a string exists, not that the
  gate rejects anything** — the vacuous-test class caught three times already.
  Book the behavioural proof for the Playwright e2e in Phase 10 and do not
  let the grep sit in the count as if it were coverage.
- **Sequencing seam:** Phase 8 item 3 requires the dangerous remote-insecure
  override to be incompatible with fault injection, but `relay/faults.py` does
  not exist until Phase 9. Do not fake this with a placeholder flag. Implement
  the exclusion in Phase 9 where both flags exist; it is recorded here so it is
  not silently dropped in the gap.
