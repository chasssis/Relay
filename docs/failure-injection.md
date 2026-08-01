# Controlled Failure Execution and Evidence

> **Status: TEMPLATE — the evidence run has not been executed yet.**
> Every `⟨capture: …⟩` marker is a value to be filled in during the run.
> The *Expected* column is written **before** the run, from the plan and the
> automated tests, so capture fills in a form rather than improvising a
> narrative afterwards. If an observation contradicts an expectation, the
> discrepancy is the finding — record it, do not reword the expectation.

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
| Commit | `⟨capture: git rev-parse HEAD⟩` |
| OS | `⟨capture: e.g. Windows 11 Pro 10.0.22631⟩` |
| Python | `⟨capture: python --version⟩` |
| Browser | `⟨capture: exact Chrome/Chromium version⟩` |
| Certificate | `⟨capture: SHA-256 fingerprint + notAfter from certs/dev.crt⟩` |
| Heartbeat settings | default 15 s interval / 10 s PONG deadline unless noted |
| Fault settings | `--enable-local-fault-injection --fail-delivery-on 2` |
| Test totals before the run | `⟨capture: N run, 0 skipped, exit 0 — three consecutive runs⟩` |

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

## Timeline — expected versus observed

`--fail-delivery-on 2` counts **only recipient delivery writes**: DM 1 is the
baseline (delivery #1) and DM 2 fires the injector. `DM_OUTCOME` and read
receipts are writes to a client but not deliveries, so they do not advance
the count.

| # | Step | Expected | Observed (timestamped) |
|---|---|---|---|
| 1 | Record environment | table above filled in | `⟨capture⟩` |
| 2 | Alice (terminal) and Bob (browser) authenticate | both in roster with heartbeat RTT visible on the dashboard | `⟨capture⟩` |
| 3 | Baseline DM 1, Alice → Bob | terminal shows `ACCEPTED → DELIVERED → READ` for msg `⟨capture: DM1 id⟩` | `⟨capture⟩` |
| 4 | DM 2, Alice → Bob | injector fires once: `fault.injected` on the dashboard; Bob's socket closes before the delivery write | `⟨capture⟩` |
| 5 | Alice's outcome for DM 2 | correlated `DM_OUTCOME/FAILED`, code `DELIVERY_FAILED`, retryable | `⟨capture⟩` |
| 6 | Bob's browser | bounded backoff: `reconnecting in Ns (attempt 1/8)`, then automatic reauthentication | `⟨capture⟩` |
| 7 | Bob returns | NEW connection-scoped id (`⟨capture: old id⟩` → `⟨capture: new id⟩`); DM 2 was **not** resent | `⟨capture⟩` |
| 8 | Alice retries explicitly | **`.retry <n>` refuses the stale recipient** — see the note below — so the transcript shows a manual `.msg ⟨new id⟩ ⟨body⟩`, which delivers `ACCEPTED → DELIVERED → READ` exactly once under a new message id `⟨capture: retry id⟩` | `⟨capture⟩` |
| 9 | Dashboard events | sanitized `fault.injected`, `dm.failed`, `connection.disconnected`, `connection.accepted` (new conn), `heartbeat.rtt` | `⟨capture⟩` |
| 10 | Redaction sweep | Alice's password, Bob's password, and both DM bodies absent from dashboard output and audit log | `⟨capture: grep commands + results⟩` |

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
| Failure detection (DM 2 send → Alice's FAILED outcome) | well under 1 s (loopback write failure) | `⟨capture⟩` |
| Bob offline → reconnect scheduled | immediate on socket close | `⟨capture⟩` |
| Bob offline → reauthenticated | first backoff delay 0.5 s ± 20 % + auth round-trip | `⟨capture⟩` |

## Tracked artifacts

| File | Caption | SHA-256 |
|---|---|---|
| `docs/evidence/failure-terminal.txt` | Alice's full terminal transcript (copyable, independently verifiable) | `⟨capture⟩` |
| `docs/evidence/failure-terminal.png` | Terminal staged at the FAILED outcome and the manual re-send | `⟨capture⟩` |
| `docs/evidence/failure-browser-reconnect.png` | Bob mid-backoff: countdown, attempt counter, disabled composer | `⟨capture⟩` |
| `docs/evidence/failure-observability.png` | Dashboard: `fault.injected`, `dm.failed`, disconnect/reconnect, counters | `⟨capture⟩` |

Screenshots are captured only after the state is stable; the terminal window
is photographed manually and its text preserved as the `.txt` transcript so
the evidence stays accessible and diffable.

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
