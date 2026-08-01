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

## Testing

```console
python certs/make_certs.py
python selftest.py
```

The suite covers authentication, lockout, protocol validation, framing,
routing authorization, TLS, TCP/WebSocket interoperability, acknowledgements,
replies, disconnect handling, listener lifecycle, and browser source
invariants.

## Project structure

```text
relay/              Core authentication, protocol, routing, and transports
web/                Browser client
tests/              Unit and integration tests
tools/              Account and latency utilities
certs/              Development certificate generator
config/             Credential-store example
docs/               Architecture, protocol, and security documentation
server.py           Server entry point
client.py           Terminal client
selftest.py         Test runner
```

## Documentation

- [Architecture](docs/architecture.md)
- [Protocol specification](docs/protocol-spec.md)
- [Security and threat model](docs/security.md)

## Development-only plaintext mode

For isolated protocol debugging, both clients can explicitly disable TLS:

```console
python server.py --host 127.0.0.1 --insecure
python client.py --host 127.0.0.1 --username alice --insecure
```

Do not use plaintext mode on untrusted networks.

## Origins

Relay began as an extension of
[Tiago Valdrich's python-socket-chat](https://github.com/TiagoValdrich/python-socket-chat)
tutorial project. Its protocol, authentication, security controls, routing
model, WebSocket transport, browser interface, tooling, and test suite were
substantially redesigned and expanded.

### Live observability (optional, loopback only)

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

### Plaintext (`--insecure`) is loopback-only

`--insecure` disables TLS and is accepted **only when every address the bind
host resolves to is loopback**. The default bind is `0.0.0.0`, so
`python server.py --insecure` is now refused rather than silently exposing
plaintext to the network:

```console
python server.py --insecure --host 127.0.0.1     # allowed
python server.py --insecure                      # refused (0.0.0.0)
```

The same gate applies to `client.py` and `tools/measure_latency.py`. Each has an
explicit `--dangerously-allow-insecure-remote` escape hatch that requires
`--insecure`, prints a prominent warning, and is intended only for an isolated
lab network.

The browser client has **no such override**. It accepts `ws://` only for
`localhost`, `127.0.0.0/8`, or `::1`; anything else must be `wss://`. A page can
be opened by anyone, so a UI control that disables transport encryption is not
offered at all.
