# Controlled Failure Execution and Evidence

> **Status: EXECUTED 2026-08-01.** The *Expected* column was written before
> the run (the template predates the capture; see git history), so capture
> filled in a form rather than improvising a narrative afterwards. The run
> was rehearsed once end to end, uncaptured, then executed once for the
> record; no expectation needed rewording. The capture method — including
> the one piece of scaffolding — is declared under "Capture method" below.

## Objective and protected property

One deterministic, loopback-only TLS scenario demonstrating the protected
reliability property end to end: **a failed delivery is never silent and never
duplicated.** The sender receives a correlated terminal outcome
(`DM_OUTCOME/FAILED`, code `DELIVERY_FAILED`, retryable), the dead recipient
is evicted from the roster, the browser recipient reconnects under bounded
backoff with a fresh connection-scoped identity, the affected message is
**never resent automatically**, and an explicit retry delivers exactly once
under a new message ID.

The automated twin of this scenario runs in CI on every push:
`e2e/test_web_e2e.py` (`TestInjectedDeliveryFailure`) drives the same injector
against a real Chromium over real WSS. This manual run exists to produce
*human-verifiable* evidence — screenshots, a transcript, and dashboard
captures — not to be the only proof.

## Environment

| Item | Value |
|---|---|
| Commit | `9652716d552993c20438bf3cf35e9e8f785094cc` (clean working tree) |
| OS | Windows 11 Pro 10.0.22631 |
| Python | 3.13.2 |
| Browser | Chromium 151.0.7922.34 (via Playwright) |
| Certificate | SHA-256 `9ed1167803cf9ab4c5d2bc0ed1fc43e7f106d3eae86a79f33e91319d124f62e1`, notAfter Aug 1 06:47:52 2027 GMT |
| Heartbeat settings | defaults: 15 s interval / 10 s PONG deadline |
| Fault settings | `--enable-local-fault-injection --fail-delivery-on 2` |
| Test totals before the run | 424 run, 0 skipped, 0 failed, 0 errors, exit 0 — three consecutive captured runs immediately prior (the last of 18 consecutive clean captured runs; one earlier uncaptured run that day reported 1 error, unreproduced — recorded in the checkpoint) |

> **Commit hashes and the 2026-08-04 history rewrite.** The commit above is
> the one that existed when this run was captured. The repository history was
> later rewritten to remove co-author trailers from commit messages, which
> changed every commit hash while leaving every tree byte-identical. The
> commit recorded here is now `1aebd0ffdb6b0de0ae340cef356235744b912822`;
> its content is unchanged. The recorded hashes in this document are
> deliberately left as captured rather than rewritten to match — an evidence
> record states what was observed, and the artifact SHA-256 hashes below are
> unaffected by any of this.

## Topology and exact commands

Three terminals plus one browser tab, all on loopback TLS:

```console
python server.py --host 127.0.0.1 --observe-port 12002 \
  --enable-local-fault-injection --fail-delivery-on 2
python -m http.server 8080 -d web
python client.py --host 127.0.0.1 --username alice
```

Bob joins from the browser at `http://127.0.0.1:8080` (server field
`wss://127.0.0.1:12001`); the observability dashboard is open at
`http://127.0.0.1:12002`. Alice's terminal is the transcript source: it is
captured with stdout redirected to `docs/evidence/failure-terminal.txt`
(pre-verified to survive cp1252 redirection — see the smoke test note below).

### Capture method

The run used exactly the commands above. Bob's browser and the dashboard tab
were driven by Playwright (the plan directs browser automation for the
browser/dashboard captures), and Alice's commands were typed into the real
`client.py` over its stdin with stdout redirected to the transcript file. One
piece of scaffolding, declared for honesty: on Windows, `getpass` reads the
console device rather than stdin, so the password prompt alone was redirected
to stdin by a five-line wrapper before `client.main()` ran unchanged.
Everything in the transcript after the prompt is the unmodified client.
Accounts `alice`/`bob` were provisioned fresh (scrypt records equivalent to
`tools/manage_users.py add`) with passwords that appear nowhere in this
document, so the redaction sweep in step 10 greps for values that could only
leak from the live system. Timestamps in the timeline are the driver's UTC
clock; durations are measured between driver actions and first observation
polling at 50 ms granularity.

## Timeline — expected versus observed

`--fail-delivery-on 2` counts **only recipient delivery writes**: DM 1 is the
baseline (delivery #1) and DM 2 fires the injector. `DM_OUTCOME` and read
receipts are writes to a client but not deliveries, so they do not advance
the count.

| # | Step | Expected | Observed (UTC, 2026-08-01) |
|---|---|---|---|
| 1 | Record environment | table above filled in | 19:30:36Z — table above; server console shows `[faults] one-shot delivery failure on #2 (armed) (loopback only)` |
| 2 | Alice (terminal) and Bob (browser) authenticate | both in roster with heartbeat RTT visible on the dashboard | 19:30:37Z alice#0420 (TLS/TCP), 19:30:38Z bob#9556 (WSS); 19:30:53Z dashboard shows RTT for both (alice 0.33 ms, bob 0.58 ms — 14.9 s after join, one 15 s heartbeat interval) |
| 3 | Baseline DM 1, Alice → Bob | terminal shows `ACCEPTED → DELIVERED → READ` for msg `f57453f4-da09-4449-a182-772427ffd8ae` | 19:30:53.08Z — full chain in 0.02 s (Bob had the conversation open, so READ followed immediately) |
| 4 | DM 2, Alice → Bob | injector fires once: `fault.injected` on the dashboard; Bob's socket closes before the delivery write | 19:30:53.13Z — `fault.injected` (warning, `DELIVERY_FAILED`, bob#9556) appears once; injector self-disarms |
| 5 | Alice's outcome for DM 2 | correlated `DM_OUTCOME/FAILED`, code `DELIVERY_FAILED`, retryable | +0.05 s after send: `[!] failed (DELIVERY_FAILED: recipient transport write failed) (message 49c0f1f0-2852-4326-82b7-42285cc9138b -> bob#9556: …) — .retry 2` |
| 6 | Bob's browser | bounded backoff: `reconnecting in Ns (attempt 1/8)`, then automatic reauthentication | +0.05 s: status reads `relay::signal [reconnecting in 1s (attempt 1/8)]`, composer disabled — screenshot `failure-browser-reconnect.png` |
| 7 | Bob returns | NEW connection-scoped id (`bob#9556` → `bob#4927`); DM 2 was **not** resent | +0.88 s: bob#4927 online after automatic reauthentication; DM 2's body appears 0 times in Bob's page; Alice's roster shows bob#9556 leave and bob#4927 join |
| 8 | Alice retries explicitly | **`.retry <n>` refuses the stale recipient** — see the note below — so the transcript shows a manual `.msg bob#4927 <body>`, which delivers `ACCEPTED → DELIVERED → READ` exactly once under a new message id `00483221-0d32-4988-ad57-15ce9d721aaf` | 19:30:54.02Z: `.retry 2` prints `! bob#9556 is not connected now — resend with: .msg <id> Second message - …`; the manual `.msg` reaches READ in 0.06 s; Bob's page shows the body exactly once |
| 9 | Dashboard events | sanitized `fault.injected`, `dm.failed`, `connection.disconnected`, `connection.accepted` (new conn), `heartbeat.rtt` | 19:30:55Z — all present exactly once each (`fault.injected=1`, `dm.failed=1`, `connection.disconnected=1`, plus `fault.armed`, both `heartbeat.rtt` events and the reauth chain) — screenshot `failure-observability.png` |
| 10 | Redaction sweep | Alice's password, Bob's password, and both DM bodies absent from dashboard output and audit log | 19:30:57Z — both passwords and both bodies absent from the `/api/snapshot` JSON, the raw `/api/events` SSE byte stream, and `logs/security.jsonl` (fresh log for this run); positive controls: both identities present in the snapshot, `alice`/`bob` present in the audit log |

### What step 8 actually shows, and why

`.retry <n>` resends a FAILED/UNKNOWN record **only when the original
connection-scoped recipient id is still in the current roster**. Bob's id is
new after his reconnect, so `.retry` — by design — refuses to guess, prints
the stored body, and instructs the operator to re-send by hand. The
transcript therefore shows a manual `.msg <new-id> <body>` rather than a
`.retry` completing. This is the stale-recipient guard working, not a retry
failure: the same guard is what closed the reconnect-misdirection row in the
threat table. The write-up must narrate the transcript as it is.

### Durations

| Measure | Expected bound | Observed |
|---|---|---|
| Failure detection (DM 2 send → Alice's FAILED outcome) | well under 1 s (loopback write failure) | 0.05 s |
| Bob offline → reconnect scheduled | immediate on socket close | countdown visible ≤ 0.05 s after the DM 2 send |
| Bob offline → reauthenticated | first backoff delay 0.5 s ± 20 % + auth round-trip | 0.88 s |

## Tracked artifacts

| File | Caption | SHA-256 |
|---|---|---|
| `docs/evidence/failure-terminal.txt` | Alice's full terminal transcript (copyable, independently verifiable). Under cp1252 redirection the receipt ticks render through the encoding fallback as `[...]`/`[+]`/`[++]` — the exact `_print_safe()` behaviour the pre-run smoke verified; an interactive console shows `✓`/`✓✓`. | `64dfc222f62bb3d4ff86aacc74881f51d343acc29186cf7131179ad846840658` |
| `docs/evidence/failure-terminal.png` | Terminal window staged at the FAILED outcome and the manual re-send | **pending — manual step** (see below) |
| `docs/evidence/failure-browser-reconnect.png` | Bob mid-backoff: `reconnecting in 1s (attempt 1/8)`, the delivered baseline message, the `~ connection closed` line, emptied roster, old identity bob#9556 | `a8728ab8b4497f41e1483fd7161f1ecf133cbbb759d93f063285797c10c58f88` |
| `docs/evidence/failure-observability.png` | Dashboard: totals, session table (alice#0420 with RTT, reauthenticated bob#4927), full counter table, and the event feed showing `fault.armed` → baseline chain → `fault.injected`/`connection.disconnected`/`dm.failed` → reauth → retry chain | `e2ed90f3284f5ec0bf7876ba1bd71f9857e6e366f80a9d4e3359f8984d7536c4` |

Browser and dashboard screenshots were captured by automation after the
state was stable, as the plan directs. The one remaining artifact is
`failure-terminal.png`: the plan asks for a manually photographed terminal
window staged at the failure and retry lines. To produce it, open a console,
run the client as documented, and reproduce steps 3–8 (or simply display
`docs/evidence/failure-terminal.txt` in the console), then screenshot the
window and record its SHA-256 here. The `.txt` transcript is the
authoritative, diffable record either way.

**Pre-run smoke test:** the transcript capture pipeline
(`python client.py … > docs/evidence/failure-terminal.txt` on a cp1252
console) is exercised **before** the real run with a message containing
non-cp1252 text, because redirected stdout falls back to the locale encoding
— the exact scenario `_print_safe()` exists for. Result: **passed on
2026-08-01** — the real `client.py`, stdout redirected to a file on a cp1252
console, received a DM containing `✓`, an emoji, and CJK text; the transcript
rendered them as `?` via the encoding fallback, the receiver thread survived
(a plain-ASCII follow-up DM appears after them in the transcript), and the
client exited 0 with no traceback.

## Safety statement

Fault injection is **disabled by default**; arming it requires *both*
`--enable-local-fault-injection` and `--fail-delivery-on N`; every relay bind
address must resolve to loopback, the actually-bound address is re-checked
after `bind()` on both listeners before the injector is armed, and the
combination is rejected alongside `--dangerously-allow-insecure-remote`. The
injector is one-shot and self-disarming, and the read-only dashboard can
display that it fired but has no endpoint that could arm one.

## Remaining limitations

- The injector drops exactly one delivery; it does not model partial writes,
  slow consumers (covered by the bounded write deadline), or network
  partitions.
- No transparent resend or session replay was attempted — deliberately. An
  automatic resend across a reconnect would risk silent duplicates precisely
  when the system is least certain what the recipient received; the explicit
  new-ID retry keeps the human in the loop and the ledger honest.
- Accepted messages can still become indeterminate (`UNKNOWN`) if the
  *sender's* connection fails before the outcome arrives; that path is
  demonstrated by the automated E2E suite rather than this manual run.
