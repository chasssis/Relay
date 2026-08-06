# Relay Two-Host Demonstration Runbook

This runbook backs the two rubric categories that cannot be earned on one
machine: **Multi-Host Communication (20 points)** — the assignment states
"everything running locally on one machine" is not acceptable — and the live
half of **Final Demonstration (15 points)**. Every command below is exact;
replace `<A-IP>` with Host A's LAN address (e.g. `192.0.2.50`) and nothing
else. Do not mark a step done unless it was observed on the final equipment.

The loopback failure-evidence run (`docs/failure-injection.md`) is the other
half of the demonstration story: deterministic, captured, hash-recorded. This
runbook is the live, multi-host half. They are deliberately different
topologies — the injector *refuses* to arm on the LAN bind, and showing that
refusal is part of the security demonstration (step 6).

## Topology

```text
        Host A (server + web origin)              Host B (participants)
  +----------------------------------+      +-----------------------------+
  | server.py                        |      | client.py  (TLS/TCP :12000) |
  |   TLS/TCP        <A-IP>:12000 <--+------+                             |
  |   WSS            <A-IP>:12001 <--+------+ Chrome     (WSS :12001,     |
  |   dashboard  127.0.0.1:12002     |      |   page from http://<A-IP>:  |
  |     (loopback ONLY, by design)   |      |   8080)                     |
  | python -m http.server :8080      |      +-----------------------------+
  | client.py (third participant,    |
  |   connects to <A-IP>:12000)      |      certs/dev.crt (cert ONLY) is
  +----------------------------------+      copied A -> B; dev.key never
                                            leaves Host A.
```

Three simultaneous participants (assignment requirement 2): a terminal
client on Host B, a browser on Host B, and a terminal client on Host A —
all authenticating to the one server over TLS/WSS. No `--insecure` flag
appears anywhere in this runbook.

## Preflight — Host A

1. **Clean tree, recorded commit.** `git status --short` must be empty;
   record `git rev-parse HEAD` in the evidence manifest.
2. **Generate the SAN certificate for the LAN address.** The `--ip` flag
   *appends* to the default, so one flag yields both loopback and LAN SANs
   (verified behaviour, pinned by `tests/test_make_certs.py`):

   ```console
   python certs/make_certs.py --ip <A-IP>
   # wrote certs/dev.key and certs/dev.crt with SANs:
   #   DNS:localhost,IP:127.0.0.1,IP:<A-IP>
   ```

   Record the fingerprint and expiry; you will compare this value on Host B:

   ```console
   python -c "import hashlib,ssl;print(hashlib.sha256(ssl.PEM_cert_to_DER_cert(open('certs/dev.crt').read())).hexdigest())"
   ```
3. **Provision three demonstration accounts** (non-personal names, fresh
   passwords that appear in no document):

   ```console
   python tools/manage_users.py --file config/users.json add alice
   python tools/manage_users.py --file config/users.json add bob
   python tools/manage_users.py --file config/users.json add carol
   ```
4. **Open the firewall for the demo only.** Windows will prompt on first
   listen; alternatively pre-create inbound rules for TCP 12000, 12001, 8080
   and delete them afterwards (see "After the demo").
5. **Run the suite, captured.** `python selftest.py > selftest-demo.log 2>&1`
   — the summary line must read `N run, 0 skipped, 0 failed, 0 errors`.
   Record the totals in the manifest.
6. **Start the server with the browser origin allowlisted.** The default
   Origin allowlist covers only localhost; a page served from
   `http://<A-IP>:8080` needs its origin passed explicitly:

   ```console
   python server.py --host <A-IP> --ws-origin http://<A-IP>:8080 --observe-port 12002
   python -m http.server 8080 -d web        # second terminal
   ```

   `--observe-port` is included because demonstration step 6 shows the
   dashboard; it is disabled by default. Passing `--ws-origin` *replaces*
   the localhost defaults, which is fine here — the only browser in this
   topology loads the page from `http://<A-IP>:8080`. Note what the
   dashboard does with `--host`: nothing — it **always binds 127.0.0.1**
   regardless, and there is no flag that can expose it remotely. View it on Host A's own browser at
   `http://127.0.0.1:12002`, or from Host B via
   `ssh -N -L 12002:127.0.0.1:12002 <user>@<A-IP>` if an SSH server is
   available (prefer Host A's own browser: demonstration step 5 cuts
   Host B's network, which would kill that tunnel mid-demo). The refusal is demonstrable: the listener rejects any
   non-loopback bind by construction (`relay/observability.py`).

## Preflight — Host B

1. Clone the repository (same commit) and `python -m pip install -r
   requirements.txt`.
2. **Copy `certs/dev.crt` from Host A into the clone's `certs/`
   directory — the certificate only, never `dev.key`.** That path
   matters: it is `client.py`'s `--cafile` default, which is why the
   demonstration commands below need no `--cafile` flag; it is the only
   local file the client needs (`config/users.json` is server-side
   only). Verify the copy byte-for-byte with the same fingerprint
   command as Host A step 2; the two hex strings must be identical. This is
   the trusted-channel fingerprint verification `docs/security.md` requires.
3. **Terminal client trust needs nothing further** — `client.py` pins the
   copied certificate via `--cafile` and verifies the hostname against the
   SAN.
4. **Browser trust for WSS:** Chrome/Edge will not show a click-through for
   a failed WebSocket handshake, so import the certificate into the user
   trust store for the demo:

   ```console
   certutil -addstore -user Root certs\dev.crt
   ```

   (Remove it after the demo — see "After the demo". Fallback if you cannot
   import: browse to `https://<A-IP>:12001` once, compare the interstitial's
   fingerprint to the recorded value, and accept; then reload the chat
   page.)

## The demonstration, in rubric order

Each step names the assignment demonstration-checklist item it satisfies.

1. **Architecture + protocol** *(checklist: architecture diagram, protocol
   specification).* Show `docs/architecture.md` (deployment diagram, router
   internals) and `docs/protocol-spec.md` — the directional message catalog
   and the full auth → DM → `DM_OUTCOME/ACCEPTED → DELIVERED` →
   `ACK_READ` → `DM_OUTCOME/READ` sequence flow (the "Normal authenticated
   message flow" diagram). Mention v3's server envelope: every server
   message carries `server_time`/`server_seq`, and clients hard-reject
   sequence gaps.

2. **Multi-host, multiple participants, authentication** *(checklist:
   communication between different hosts; multiple users; authentication
   mechanism).*
   - Host B terminal: `python client.py --host <A-IP> --username bob`
     — enter a **wrong password first**: the response is the generic
     `AUTH_FAILED` (no username/password oracle) and the client exits
     rather than retrying a credential that cannot succeed; rerun the
     command and authenticate properly.
   - Host B browser: open `http://<A-IP>:8080`, server field
     `wss://<A-IP>:12001`, join as carol.
   - Host A terminal: `python client.py --host <A-IP> --username alice`.
   - Show the same three-entry roster on all three participants across both
     hosts, each with a connection-scoped `name#NNNN` identity.

3. **Normal operation** *(checklist: expected functionality; security
   mechanism — TLS/WSS in use).* Cross-host DM terminal→browser and
   browser→terminal; show the sender's visible outcome labels progress
   `accepted → ✓ delivered → ✓✓ read` for one message id; reply to a
   message and show the quoted context; confirm the third participant did
   not receive the directed DM — the observable is *absence*: alice's
   terminal, which prints every DM addressed to her, prints nothing,
   because the server routes a DM only to its addressee. Point at the browser's padlock/`wss://`
   URL and the terminal's certificate verification as the confidentiality
   evidence.

4. **Invalid input** *(checklist: failure handling half 1).* From the
   terminal, send `.msg no-such-id#0000 hello` — the client refuses it
   **before anything reaches the network**: peer ids are
   connection-scoped, so an id absent from the current roster may belong
   to nobody — or to someone else — and sending anyway would be a
   confidentiality failure. The guard prints
   `! no-such-id#0000 is not connected now — that id was from an earlier
   connection and may belong to someone else. Use .list and address a
   current client.` Nothing crashes and the other participants keep
   chatting. Narrate the second layer: the server enforces the same rule
   independently and answers an unknown recipient with a correlated
   `DM_OUTCOME/FAILED (UNKNOWN_RECIPIENT)` — unreachable from a
   well-behaved client precisely because of this guard, so it is pinned
   by the automated suite (`tests/test_router.py`) rather than shown
   live. Follow with a bare `.msg` to show the usage-error path
   (`usage: .msg <id> <text>`).

   Optional scripted third layer, if time allows: three malformed frames
   over a real TLS connection, exercising the framing, type, and version
   validation in front of the router — server-side rejections no
   well-behaved client can trigger, complementing the suite-pinned
   `UNKNOWN_RECIPIENT` layer above. Run from either host; each probe uses
   its own throwaway connection and no account, so the chatting
   participants are untouched (output below is the loopback capture; the
   `target:` line echoes `--host`):

   ```console
   python tools/demo_invalid_input.py --host <A-IP>
   # target: <A-IP>:12000 (TLS)
   # probe 1/3: not JSON
   #     -> ERROR/PROTOCOL (fatal), request_type=None, server_seq=1
   #     -> detail: 'bad frame body: Expecting value: line 1 column 1 (char 0)'
   #     -> server closed this connection only
   # probe 2/3: unknown message type
   #     -> ERROR/PROTOCOL (fatal), request_type='FLOOD', server_seq=1
   #     -> detail: "unknown client message type: 'FLOOD'"
   #     -> server closed this connection only
   # probe 3/3: unsupported protocol version
   #     -> ERROR/UNSUPPORTED_VERSION (fatal), request_type='AUTH', server_seq=1
   #     -> detail: 'unsupported protocol version'
   #     -> server closed this connection only
   # all 3 probes drew correlated fatal errors; every reply passed the strict server schema; the server survived every probe
   ```

   Narrate two things: probe N+1 connecting at all is the live proof the
   server survived probe N, and the dashboard's recent-events feed
   (step 6) now shows the three `protocol.error` events the probes
   produced.

5. **Failure scenario + reliability** *(checklist: reliability mechanism;
   failure handling half 2).* This is the live variant of the captured
   loopback evidence:
   - Abruptly kill Host B's terminal client (close the window / Task
     Manager). The OS still closes the TCP connection, so the server sees
     the close and evicts the session **immediately** — every remaining
     roster updates at once. Narrate it as such; do not credit the
     heartbeat here.
   - Disconnect Host B's network **on Host B itself** (toggle its Wi-Fi /
     pull its cable) with the browser online. Do it on Host B for a
     reason: downing the local interface makes the OS error the browser's
     socket promptly, so the backoff banner appears within a second or
     two. The browser has no stalled-socket timer of its own — it answers
     PINGs but never expects them — so a break elsewhere on the path
     (unplugging Host A, say) can leave it saying "online" until its own
     TCP timeout, which is exactly the half-open blindness the
     *server-side* heartbeat exists to solve. On the server: no close
     ever arrives, so within one heartbeat interval plus the PONG
     deadline (15 s + 10 s by default) it evicts the browser's session
     and Host A's roster updates — narrate application-level PING/PONG,
     because a half-open TCP connection can look healthy for minutes.
     Meanwhile the browser shows `reconnecting in Ns (attempt X/8)` with
     bounded backoff. **Timing budget:** the eight delays sum to about
     45 s (±20 % jitter, so roughly 36–55 s) — restore the network within
     that window to see an automatic reauthentication under a NEW
     `name#NNNN`. If the demo overruns and the status reads
     `gave up after 8 attempts`, this is not a failure: a **reconnect
     now** button appears next to the status and reuses the credentials
     still in page memory — click it and narrate the bounded budget. If
     a DM was in flight it shows `? unknown` with a retry control — retry
     sends it under a new message id, never silently. State the honest
     bound: server-side detection is within interval+deadline, not
     instant.

6. **Security properties worth thirty seconds each** *(checklist: security
   mechanism).*
   - Fault injection **refuses the LAN bind** — run on Host A and read the
     error aloud:

     ```console
     python server.py --host <A-IP> --enable-local-fault-injection --fail-delivery-on 2
     # server.py: error: fault injection requires a loopback relay bind, not <A-IP> -> <A-IP>
     ```

     Safe to run while the real server still holds port 12000: the
     refusal happens at argument validation, before any bind, so the
     quoted error — not an address-in-use complaint — is what appears.
     The deterministic failure demo in `docs/failure-injection.md` exists
     because this gate confines the injector to loopback.
   - The dashboard on Host A shows live traffic with **no message bodies
     and no passwords** — the field allowlist is structural, and
     `logs/security.jsonl` shows the same for the audit trail.
   - Optional, time permitting: a Wireshark capture on
     `tcp.port == 12000 || tcp.port == 12001` showing TLS handshakes and
     that a distinctive message body is absent from packet bytes.

7. **Testing results** *(checklist: testing results).* Show the captured
   `selftest-demo.log` summary (`N run, 0 skipped, 0 failed, 0 errors`),
   the CI matrix (3 Linux Pythons + Windows + browser E2E, all zero-skip),
   and the performance evidence
   (`docs/evidence/latency-loopback-tls.md`: median 0.175 ms loopback TLS,
   the controlled floor).

## Assignment checklist mapping

| Assignment demonstration checklist | Runbook step |
|---|---|
| Communication between different hosts | 2 |
| Multiple users, clients, or devices | 2 (three participants, two hosts) |
| Authentication mechanism | 2 (wrong password first, then success) |
| Security mechanism | 3 (TLS/WSS) and 6 (gates, redaction) |
| Reliability mechanism | 5 (heartbeat eviction, bounded reconnect, explicit retry) |
| Failure handling | 4 (invalid input) and 5 (abrupt loss) |
| Testing results | 7 |
| Architecture diagram | 1 |
| Protocol specification | 1 |

## After the demo

- Remove the browser trust-store entry on Host B:
  `certutil -delstore -user Root <cert-serial-or-CN>` (CN is the last
  `--dns` value, `localhost`).
- Delete the temporary firewall rules on Host A.
- Regenerate a loopback-only certificate on Host A if the LAN-SAN one
  should not linger: `python certs/make_certs.py`.
- The demo accounts live only in `config/users.json` (git-ignored); remove
  them with `python tools/manage_users.py remove <name>` if the file is
  kept.
- `selftest-demo.log` is untracked in the repository root — move it into
  the evidence manifest location (it is the artifact demonstration step 7
  shows), or delete it.
- `logs/security.jsonl` on Host A now contains audit entries naming the
  demo accounts (git-ignored, redacted, no secrets); rotate or delete it
  if the machine is shared.

## Rehearsal record

| Item | Value |
|---|---|
| Rehearsed on final equipment | 2026-08-06. Host A: physical PC, Windows 11 Pro 10.0.22631, Python 3.13.2. Host B: VirtualBox VM (bridged adapter), Ubuntu 24.04, Python 3.12. Distinct RFC 1918 addresses on one LAN subnet (real addresses redacted from published evidence per policy; see `docs/evidence/d2/manifest.md`) |
| Commit | `dc6cb99` (clean tree; `selftest-demo.log`: 425 run, 0 skipped, 0 failed, 0 errors) |
| Certificate fingerprint verified identical on both hosts | Yes — SHA-256 `d2fc0f8f08f5e72b9ababc943f40cccd301a7683d9440193de33f6598cf80eb3` on both, compared side by side before any client connected |
| Browser WSS trust method that worked | Interstitial fallback. Firefox's Authorities import of the self-signed leaf did **not** enable WSS; browsing `https://<A-IP>:12001` once → Advanced → accept → `426 Upgrade Required`, then the chat page connected. (`certutil` is Windows-only; Host B is Ubuntu.) |
| Cross-host DM round trip observed | Message `9e528647-1b11-4518-aa75-fa2b4acbeb6e`, `alice#5268 → bob#8953`, chain `accepted → ✓ delivered → ✓✓ read`; browser DM + quoted `.reply` also observed |
| Immediate eviction on client kill observed | **Not exercised this rehearsal** — the session exercised the network-drop path instead; run the client-kill variant at the final demo |
| Heartbeat eviction on network drop observed | Yes — VirtualBox "Cable Connected" unchecked; roster on Host A shrank to `alice#5268` within the heartbeat interval + PONG deadline window (~25 s observed) |
| Browser reconnect across network drop observed | Yes — bounded backoff banner (`attempt X/8`), then automatic reauthentication under NEW identities: `carol#3828 → carol#9698` (browser), `bob#8953 → bob#7497` (terminal) |
| Injector refusal on LAN bind observed | `server.py: error: fault injection requires a loopback relay bind, not <A-IP> -> <A-IP>` — at argument validation, while the real server held the port |

This table is deliberately a form, like the failure-evidence template: the
two-host rehearsal is the one topology with zero automated coverage, so its
observations are recorded rather than assumed.
