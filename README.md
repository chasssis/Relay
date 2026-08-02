# Relay

Relay is a secure, multi-client messaging server with terminal and browser
clients. It routes directed messages over TLS and secure WebSockets while
providing authenticated identities, live participant lists, replies, and
delivery and read acknowledgements.

## Highlights

- TLS for terminal clients and WSS for browser clients
- Password authentication with salted `scrypt` hashes
- Temporary lockout after repeated authentication failures
- Structured security audit events without passwords or message contents
- A shared protocol across TCP and WebSocket transports
- Strict message validation, size limits, and duplicate-ID rejection
- Terminal and responsive browser clients
- Automated unit and integration tests

Relay uses transport encryption, not end-to-end encryption. The server is a
trusted endpoint and can read messages after TLS decryption. See
[Security](docs/security.md) for the complete trust model.

## Requirements

- Python 3.10 or newer
- OpenSSL for development certificate generation

Create a virtual environment and install the single runtime dependency:

```console
python -m venv .venv
.\.venv\Scripts\activate
python -m pip install -r requirements.txt
```

On Linux or macOS, activate with `source .venv/bin/activate`.

## Quick start

Generate a certificate for local development:

```console
python certs/make_certs.py
```

Create two accounts. Password entry is hidden:

```console
python tools/manage_users.py add alice
python tools/manage_users.py add bob
```

Start the server:

```console
python server.py --host 127.0.0.1
```

Open two additional terminals and connect:

```console
python client.py --username alice
python client.py --username bob
```

Available commands:

```text
.list
.msg <client-id> <message>
.reply <received-message-number> <message>
.retry <outgoing-message-number>
.reconnect
.exit
```

## Browser client

Serve the static client:

```console
python -m http.server 8080 -d web
```

Visit `https://127.0.0.1:12001` once and trust the local development
certificate. The expected `426 Upgrade Required` response confirms the WSS
endpoint is reachable. Then open `http://127.0.0.1:8080`.

## Remote clients

Generate a certificate containing every hostname or address clients use:

```console
python certs/make_certs.py --ip 192.168.1.50 --dns relay.local
```

Start Relay on all interfaces and allow the browser client's exact origin:

```console
python server.py --host 0.0.0.0 --ws-origin http://192.168.1.50:8080
```

Copy only `certs/dev.crt` to terminal-client hosts through a trusted channel.
Keep `certs/dev.key` on the server. Connect with:

```console
python client.py --host 192.168.1.50 --username alice --cafile certs/dev.crt
```

The certificate name or IP must match the address passed to `--host`.

For the exact two-host demonstration procedure — preflight on each host,
certificates, firewall rules, and post-demo cleanup — see the
[demo runbook](docs/demo-runbook.md).

## Testing

Two suites cover the project, and both are enforced skip-free: a skipped test
is a test that cannot fail, so CI fails a build on any skip rather than
letting missing tooling silently remove coverage.

### Core suite

```console
python certs/make_certs.py
python selftest.py
```

The core suite — 424 tests at the time of writing, reported as
`summary: 424 run, 0 skipped, 0 failed, 0 errors` — covers authentication and
lockout, protocol validation and framing, routing authorization, replies and
acknowledgements, TLS negotiation and TCP/WebSocket interoperability,
heartbeats, the bounded write deadline, reconnect policy, disconnect
handling, listener lifecycle, loopback address classification, fault
injection, observability redaction, and browser-source invariants. The
browser-behaviour tests execute `web/chat.js` inside a Node sandbox against
the real file; every skip in the tree is environment-gated (Node, the
`websockets` package, generated certificates) and all gates are satisfied in
CI.

`selftest.py` is a thin runner over `unittest discover` that adds two checks a
bare run does not make: it fails any test that leaks a running thread,
attributing the leak to the test by name, and it prints the explicit
`summary:` line above so the skip count cannot be overlooked.

### Browser end-to-end suite

```console
python -m pip install -r requirements-dev.txt
python -m playwright install chromium
python -m unittest discover -s e2e -t .
```

Eight Playwright tests drive real Chromium against a real `server.py`
subprocess over WSS: authentication with a connection-scoped identity,
heartbeats answered on the receiver path, a cross-transport DM carried to
READ with visible outcome labels, live dashboard redaction verified against
the snapshot and the raw SSE bytes with positive controls, the `ws://`
insecure-URL gate exercised through the browser's real URL parser, and an
injected delivery failure driving a sender-side FAILED outcome, browser
reconnection, and an exactly-once explicit retry under a new message id.
Missing Playwright or Chromium is an error, never a skip.

### Continuous integration

`.github/workflows/ci.yml` runs the core suite on a Python 3.10/3.12/3.13
Linux matrix and on Windows — the `SO_SNDTIMEO` write deadline has a
deliberate Windows/POSIX split, so both arms run — plus the browser E2E suite
as a separate job. Every job fails on a non-zero skip count.

### Recorded failure evidence

A controlled delivery-failure run — injection, detection, reconnection,
explicit retry, and the dashboard events — is recorded end to end, with
SHA-256 hashes of the captured artifacts, in
[docs/failure-injection.md](docs/failure-injection.md); the transcript and
screenshots live in `docs/evidence/`. Performance evidence from
`tools/measure_latency.py` is in
[docs/evidence/latency-loopback-tls.md](docs/evidence/latency-loopback-tls.md):
median 0.175 ms and p95 0.317 ms send-to-DELIVERED latency over 200 loopback
TLS samples.

## Live observability (optional, loopback only)

```console
python server.py --observe-port 12002
# then open http://127.0.0.1:12002
```

Read-only: totals, active sessions, outcome/code counters, and a bounded feed
of recent events. It is disabled unless you pass the flag, always binds
`127.0.0.1`, and has no endpoint that can change server state. Message bodies
and passwords are never published to it. To view it from another host, forward
the port rather than exposing it:

```console
ssh -N -L 12002:127.0.0.1:12002 operator@relay-host
```

See `docs/security.md` for the trust boundary and what the dashboard can reveal.

## Development-only plaintext mode

For isolated protocol debugging, both clients can explicitly disable TLS.
`--insecure` is accepted **only when every address the bind host resolves to
is loopback**. The default bind is `0.0.0.0`, so a bare `--insecure` is
refused rather than silently exposing plaintext to the network:

```console
python server.py --insecure --host 127.0.0.1     # allowed
python server.py --insecure                      # refused (0.0.0.0)
python client.py --host 127.0.0.1 --username alice --insecure
```

The same gate applies to `client.py` and `tools/measure_latency.py`. Each has
an explicit `--dangerously-allow-insecure-remote` escape hatch that requires
`--insecure`, prints a prominent warning, and is intended only for an isolated
lab network. Do not use plaintext mode on untrusted networks.

The browser client has **no such override**. It accepts `ws://` only for
`localhost`, `127.0.0.0/8`, or `::1`; anything else must be `wss://`. A page
can be opened by anyone, so a UI control that disables transport encryption is
not offered at all.

## Project structure

```text
relay/              Core authentication, protocol, routing, and transports
web/                Browser client and observability dashboard
tests/              Unit and integration tests
e2e/                Browser end-to-end tests (Playwright + Chromium)
tools/              Account and latency utilities
certs/              Development certificate generator
config/             Credential-store example
docs/               Architecture, protocol, security, and evidence documentation
server.py           Server entry point
client.py           Terminal client
selftest.py         Test runner
```

## Documentation

- [Architecture](docs/architecture.md)
- [Protocol specification](docs/protocol-spec.md)
- [Security and threat model](docs/security.md)
- [Two-host demonstration runbook](docs/demo-runbook.md)
- [Recorded failure-injection evidence](docs/failure-injection.md)

## Origins

Relay began as an extension of
[Tiago Valdrich's python-socket-chat](https://github.com/TiagoValdrich/python-socket-chat)
tutorial project. Its protocol, authentication, security controls, routing
model, WebSocket transport, browser interface, tooling, and test suite were
substantially redesigned and expanded.
