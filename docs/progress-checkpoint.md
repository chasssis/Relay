# Relay v3 — Progress Checkpoint

## Phase just completed

**Phase 4 — Application heartbeat.**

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
python selftest.py              -> Ran 203 tests, OK
python -m unittest discover -s tests -v
                                -> Ran 203 tests, OK (203 passed, 0 failed, 0 errors)
```

Up from 163 tests at the end of Phase 3. The suite was run four additional
consecutive times to confirm the new timing-sensitive tests are not flaky; all
four passed.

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

## Deviations and open items

**Open question for the next phase.** A blocked physical write to one session
still serializes that session's own roster sends and its close, because
`_broadcast_client_list()` walks recipients sequentially and each
`_send_roster()` takes that recipient's I/O lock. DM routing between unrelated
sessions is unaffected, and this behavior predates Phase 4 — the pre-existing
`test_blocked_session_send_does_not_freeze_unrelated_routing` already scoped
its guarantee to DM routing. What Phase 4 changes is that a heartbeat is the
first writer that can block on a *schedule* rather than only on user traffic.
Fixing it would mean restructuring the per-session I/O lock, which the plan
explicitly locks down ("Keep the router's per-session higher-level I/O lock for
roster freshness and router send-vs-close ordering; do not change the tested
global-lock/I/O separation"), so it was not changed here. Phase 5 multiplies
roster churn through reconnects, so this is worth an explicit decision before
that work starts.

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

**Still untracked in git:** `relay/heartbeat.py`, `tests/test_heartbeat.py`,
`tests/test_server.py`, and `docs/progress-checkpoint.md`. A commit that misses
`relay/heartbeat.py` would break `server.py`'s import outright.

## Next phase

**Phase 5 — Bounded reconnect and client outcome state** (`client.py`,
`relay/commands.py`, `web/chat.js`, `web/index.html`, `web/style.css`,
`tests/test_client.py`, `tests/test_commands.py`, `tests/test_web_static.py`).
