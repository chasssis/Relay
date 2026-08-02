# Assignment Coverage Matrix

One page mapping every assignment requirement to where it is implemented,
what verifies it, and where it is documented. Companion to
`docs/final-report.md`; written so a grader can find any claim in seconds.
The demonstration checklist is deliberately not restated here — its
step-by-step mapping lives in `docs/demo-runbook.md` ("Assignment
checklist mapping").

## Technical requirements

| Requirement | Implemented in | Verified by | Documented in / evidence |
|---|---|---|---|
| 1 — Multi-host communication | `server.py` (non-loopback bind), `certs/make_certs.py` (LAN SANs via `--ip`), `--ws-origin` allowlist | Manual by design — the two-host topology is the one with no automated coverage, so verification is the runbook's rehearsal-record form; the SAN helper is pinned by `tests/test_make_certs.py` | `docs/demo-runbook.md` (topology, preflight, record form) |
| 2 — Multiple participants | `relay/registry.py` (roster of `name#NNNN` identities), `CLIENT_LIST` broadcasts | `tests/test_integration_tcp.py`, `tests/test_integration_ws.py` (concurrent clients, cross-transport), `e2e/test_web_e2e.py` | Runbook topology: three simultaneous participants across two hosts |
| 3 — Custom application protocol | `relay/protocol.py` (framing, strict directional schemas, envelope) | `tests/test_protocol.py`, including two-sided parity tests pinning the documented message catalog to `TYPES` and the wire-code list to `WIRE_ERROR_CODES` | `docs/protocol-spec.md` (all 11 message types, limits, sequence flow) |
| 4A — Authentication | `relay/auth.py`: salted scrypt (N=2^14, r=8, p=1), constant-time compare, dummy hash for unknown users, generic failures, per-username lockout (5 → 30 s) | `tests/test_auth.py` | `docs/security.md`; audit trail `logs/security.jsonl` (redaction proven in the evidence run) |
| 4B — Confidentiality | TLS (`relay/tcp.py`) and WSS (`relay/ws.py`); loopback-only plaintext gate (`relay/netaddr.py`) with post-bind and post-connect re-checks | `tests/test_integration_tls.py` (with positive controls), `tests/test_netaddr.py`, `tests/test_server.py`, E2E over real WSS | `docs/security.md`; README "Development-only plaintext mode" |
| 5 — Reliability | `relay/heartbeat.py` (PING/PONG + `SO_SNDTIMEO` write deadline); bounded reconnect in `client.py` and `web/chat.js`; monotonic outcome ledger in `relay/router.py` + `relay/store.py` | `tests/test_heartbeat.py`, `tests/test_router.py`, `tests/test_client.py`, `tests/test_web_static.py` (policy parity), `e2e/test_web_e2e.py` | `docs/architecture.md` (reconnect policy); `docs/security.md` ("Bounded write deadline"); observed timings in `docs/failure-injection.md` (0.05 s detection, 0.88 s reauth) |
| 6 — Threat analysis | — (a report deliverable) | — | `docs/final-report.md` §7 under the template headings; full model in `docs/security.md` |
| 7 — Testing | `selftest.py` (thread-leak guard, first-class skip count); `.github/workflows/ci.yml` (Linux 3.10/3.12/3.13 + Windows + browser E2E, all zero-skip) | `summary: 425 run, 0 skipped, 0 failed, 0 errors`, exit 0; `Ran 8 tests, OK`. Test 1 → integration suites + demo step 3; Test 2 → protocol strictness tests + demo step 4 (incl. `tools/demo_invalid_input.py`); Test 3 → the recorded failure run | README "Testing"; `docs/final-report.md` §6; `docs/failure-injection.md` |
| 8 — Performance evaluation | `tools/measure_latency.py` (commit-stamped, remote-capable) | `tests/test_measure_latency.py` | `docs/evidence/latency-loopback-tls.{md,csv}`: median 0.175 ms, p95 0.317 ms, 200 samples; interpretation in `docs/final-report.md` §6 |

## Required design documents

| Deliverable | Location |
|---|---|
| Architecture diagram | `docs/architecture.md` (deployment + sequence + class diagrams); ASCII deployment view in `docs/final-report.md` §2 |
| Sequence diagram | `docs/protocol-spec.md` "Normal authenticated message flow" (reproduced in the report §3) |
| Protocol specification | `docs/protocol-spec.md` |

## Security Menu (optional additional features)

| Menu item | Status | Where |
|---|---|---|
| Password hashing | Implemented — salted scrypt, constant-time compare, dummy hash for unknown users | `relay/auth.py`, `tests/test_auth.py` |
| Account lockout | Implemented — 5 failures → 30 s per-username, attempts audited | `relay/auth.py` |
| Audit logging | Implemented — JSONL, 4-event catalog parity-tested both directions, no secrets | `relay/auth.py`, `docs/security.md` |
| Session management | Implemented — connection-scoped identities, 10 s auth deadline, single-AUTH state machine, heartbeat eviction, clean `EXIT` | `relay/router.py`, `docs/protocol-spec.md` (session state) |
| Replay attack protection | Partial — duplicate-ID rejection within the bounded history + TLS record-layer anti-replay; in-memory limit stated | `relay/store.py`, `docs/security.md` threat table |
| Role-based access control | Not implemented — no natural authorization surface in symmetric DM; reasoning in the report §4 | — |
| Permission systems | Not implemented — same reasoning | — |
