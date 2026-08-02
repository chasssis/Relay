# Relay Application Protocol Specification

**Version:** 3.0
**Transport:** TLS over TCP or secure WebSocket (WSS)
**Encoding:** UTF-8 JSON objects

## Framing and limits

TCP uses a four-byte unsigned big-endian body length followed by one UTF-8 JSON
object. WebSocket text frames carry the same JSON object without the length
prefix. Binary WebSocket messages are rejected.

| Limit | Value |
|---|---:|
| Encoded message frame | 65,536 bytes |
| Username | 1–32 characters |
| Password in authentication request | 1–128 characters |
| Client/session ID | 1–64 characters |
| Message ID or reply ID | 1–128 characters |
| Message body | 1–4,096 characters |
| Client list | 1,000 entries |

Unknown fields, missing fields, incorrect JSON types, empty required strings,
and values beyond these limits are protocol errors. Client and server messages
use separate strict schemas. Client messages never include the server envelope.

Every server message includes `server_time`, an RFC 3339 UTC timestamp ending in
`Z`, and `server_seq`, a positive per-connection sequence. The first successful
physical write is sequence 1; each successful write advances by exactly one.
Failed writes do not consume a sequence. `CLIENT_LIST` also includes the positive
router `roster_version` used to prevent stale roster delivery.

## Session state

```text
CONNECTED_UNAUTHENTICATED
    | AUTH + valid credentials
    v
AUTHENTICATED
    | EXIT, socket loss, heartbeat timeout, protocol-fatal TCP input
    v
CLOSED
```

Only `AUTH` is accepted before authentication. A client cannot send
server-originated types. An authenticated session cannot authenticate again.

## Message catalog

### `AUTH`

**Direction:** client → server
**Purpose:** Authenticate an account and establish a connection-scoped
identity.

| Required field | Type | Meaning |
|---|---|---|
| `type` | string | `"AUTH"` |
| `protocol_version` | integer | `3` |
| `request_id` | string | Correlates authentication errors |
| `username` | string | Provisioned account name |
| `password` | string | Password sent only inside TLS/WSS |

**Success response:** `AUTH_SUCCESS`
**Error response:** `ERROR/AUTH_FAILED` for all bad, unknown, or temporarily
locked credentials, or `ERROR/UNSUPPORTED_VERSION`. Authentication failure is
intentionally generic to reduce account enumeration.

```json
{"type":"AUTH","protocol_version":3,"request_id":"a1","username":"alice","password":"example only"}
```

### `AUTH_SUCCESS`

**Direction:** server → client
**Purpose:** Confirm authentication and assign the live session ID.

| Required field | Type | Meaning |
|---|---|---|
| `type` | string | `"AUTH_SUCCESS"` |
| `id` | string | Unique live ID such as `alice#4821` |

**Success response:** followed by `CLIENT_LIST`
**Error response:** not applicable; failure uses `ERROR/AUTH_FAILED`.

```json
{"type":"AUTH_SUCCESS","id":"alice#4821","server_time":"2026-07-30T12:34:56.123456Z","server_seq":1}
```

### `AUTH_FAILED` (legacy, never emitted)

**Direction:** server → client
**Purpose:** Legacy failure shape retained from the v3 migration so a
client can fail cleanly if it ever receives one. The v3 server reports
every authentication failure as `ERROR` with code `AUTH_FAILED` and never
constructs this type; it remains in the server schemas for validation
tolerance only.

| Required field | Type | Meaning |
|---|---|---|
| `type` | string | `"AUTH_FAILED"` |
| `code` | string | Must be exactly `AUTH_FAILED` |
| `detail` | string | Bounded generic explanation |

**Success response:** not applicable
**Error response:** this is itself a failure report; clients treat it as
fatal for the connection, exactly like `ERROR/AUTH_FAILED`.

```json
{"type":"AUTH_FAILED","code":"AUTH_FAILED","detail":"authentication failed","server_time":"2026-07-30T12:34:56.123456Z","server_seq":1}
```

### `CLIENT_LIST`

**Direction:** server → authenticated clients
**Purpose:** Publish the current authenticated participant roster after a
successful login, exit, or detected disconnect.

| Required field | Type | Meaning |
|---|---|---|
| `type` | string | `"CLIENT_LIST"` |
| `clients` | array of strings | Sorted live session IDs |
| `roster_version` | positive integer | Monotonic router roster revision |

**Success response:** none
**Error response:** clients cannot send this type; doing so receives
`ERROR/PROTOCOL`.

```json
{"type":"CLIENT_LIST","clients":["alice#4821","bob#1024"],"roster_version":2,"server_time":"2026-07-30T12:34:56.123456Z","server_seq":3}
```

### `DM`

**Direction:** authenticated sender → server → authenticated recipient
**Purpose:** Deliver one directed message or reply.

| Required field | Type | Meaning |
|---|---|---|
| `type` | string | `"DM"` |
| `id` | string | Sender-generated unique message ID and correlation ID |
| `to` | string | Live recipient session ID |
| `body` | string | Message text |
| `reply_to` | string or null | Earlier message ID between the same physical endpoint sessions |

The client request must not contain `from`; the server adds the authenticated
sender ID only to the forwarded server message. Reply authorization checks both
public IDs and the sender/recipient connection IDs captured for the referenced
message. Reusing either public ID cannot resume an earlier conversation.

**Success responses:** correlated `DM_OUTCOME/ACCEPTED`, followed by
`DM_OUTCOME/DELIVERED` after the recipient transport write completes. A later
valid read acknowledgement produces `DM_OUTCOME/READ`.
**Failure responses:** duplicate IDs, invalid replies, unknown recipients,
message-history admission pressure, and recipient write failures produce
correlated `DM_OUTCOME/FAILED`. Authentication and protocol-state failures still
use general `ERROR` messages. If the bounded history contains only in-flight DMs,
the new DM is rejected with retryable `SERVER_FULL`; an accepted DM is never
evicted before its delivery attempt resolves.

```json
{"type":"DM","id":"d6e4","to":"bob#1024","body":"hello","reply_to":null}
```

### `DM_OUTCOME`

**Direction:** server → original sender
**Purpose:** Report the monotonic server outcome for one correlated DM.

| Required field | Type | Meaning |
|---|---|---|
| `type` | string | `"DM_OUTCOME"` |
| `msg_id` | string | Correlated DM ID |
| `outcome` | string | `ACCEPTED`, `DELIVERED`, `READ`, or `FAILED` |
| `code` | string or null | Stable failure code for `FAILED` only |
| `detail` | string or null | Bounded failure explanation for `FAILED` only |
| `retryable` | boolean | Whether an explicit new-ID retry may be appropriate |

`READ` is terminal and cannot regress to `DELIVERED`, including when the read
acknowledgement races ahead of completion reporting for the recipient write.
`FAILED` changes client message state only from `PENDING` or `ACCEPTED`.
A duplicate submission reuses the original correlation ID, so its
`DUPLICATE_MESSAGE_ID` failure rejects that second attempt without changing an
already accepted, delivered, or read message; compatible clients retain the
established state and show the rejection as a separate event. `DELIVERY_FAILED`
and capacity-related `SERVER_FULL` failures are retryable; duplicate IDs,
invalid replies, and unknown connection-scoped recipients are not.

```json
{"type":"DM_OUTCOME","msg_id":"d6e4","outcome":"DELIVERED","code":null,"detail":null,"retryable":false,"server_time":"2026-07-30T12:34:57.000000Z","server_seq":5}
```

### `ACK_READ`

**Direction:** actual recipient → server
**Purpose:** Report that the recipient client displayed the message.

| Required field | Type | Meaning |
|---|---|---|
| `type` | string | `"ACK_READ"` |
| `request_id` | string | Correlates request errors |
| `msg_id` | string | Correlated DM ID |

**Success response:** server sends one correlated `DM_OUTCOME/READ` to the
original sender only while that exact physical sender connection remains
registered. The acknowledgement is accepted only from the exact physical
recipient connection recorded when the DM was accepted. Reusing either public
ID after disconnect does not resume the old message. Unknown, duplicate,
unauthorized, or terminal-failure read acknowledgements are ignored so they
cannot forge or regress message status.

```json
{"type":"ACK_READ","request_id":"r1","msg_id":"d6e4"}
```

### `EXIT`

**Direction:** authenticated client → server
**Purpose:** End the session cleanly and publish a new roster.

| Required field | Type | Meaning |
|---|---|---|
| `type` | string | `"EXIT"` |
| `request_id` | string | Correlates request errors |

**Success response:** connection closes; remaining clients receive
`CLIENT_LIST`.
**Error response:** `ERROR/AUTH_REQUIRED` if sent before authentication.

```json
{"type":"EXIT","request_id":"e1"}
```

### `PING`

**Direction:** server → authenticated client
**Purpose:** Application-level liveness probe. TCP alone can leave a
half-open connection looking healthy for minutes; an unanswered probe
bounds that window to one heartbeat interval plus the PONG deadline
(defaults 15 s + 10 s, configurable with `--heartbeat-interval` and
`--heartbeat-timeout`). Probing starts only after `AUTH_SUCCESS`.

| Required field | Type | Meaning |
|---|---|---|
| `type` | string | `"PING"` |
| `ping_id` | string | Cryptographically random correlation ID, 1–128 characters |

**Success response:** a `PONG` echoing `ping_id` before the PONG deadline.
Both clients answer on their receive path, so liveness never depends on
user input.
**Error response:** a missed deadline produces a best-effort fatal
`ERROR/HEARTBEAT_TIMEOUT`, correlated with `request_type` `"PING"` and the
outstanding `ping_id`, and the session is evicted; remaining clients
receive a new `CLIENT_LIST`.

```json
{"type":"PING","ping_id":"3v9lJ2mPUq2VYFO0Rrbz9g","server_time":"2026-07-30T12:35:10.000000Z","server_seq":7}
```

### `PONG`

**Direction:** authenticated client → server
**Purpose:** Answer one specific liveness probe.

| Required field | Type | Meaning |
|---|---|---|
| `type` | string | `"PONG"` |
| `ping_id` | string | Echo of the probe's correlation ID |

**Success response:** none on the wire. The server records the round trip;
when the dashboard is enabled it is published as a `heartbeat.rtt` event
and the session's RTT column.
**Error response:** before authentication, a correlated
`ERROR/AUTH_REQUIRED`. An unmatched or duplicate `ping_id` is deliberately
ignored — only the outstanding probe keeps a session alive, and a late
answer is not a protocol failure.

```json
{"type":"PONG","ping_id":"3v9lJ2mPUq2VYFO0Rrbz9g"}
```

### `ERROR`

**Direction:** server → client
**Purpose:** Report a protocol or routing error.

| Required field | Type | Meaning |
|---|---|---|
| `type` | string | `"ERROR"` |
| `code` | string | Stable machine-readable category |
| `detail` | string | Bounded human-readable explanation |
| `request_type` | string or null | Safely extracted top-level request type |
| `request_id` | string or null | Safely extracted request correlation ID |
| `fatal` | boolean | Whether the connection cannot continue |

**Success response:** not applicable
**Error response:** this is the general error response.

Wire code catalog:

- `AUTH_FAILED`
- `UNSUPPORTED_VERSION`
- `AUTH_TIMEOUT`
- `AUTH_REQUIRED`
- `SERVER_FULL`
- `PROTOCOL`
- `HEARTBEAT_TIMEOUT`
- `DUPLICATE_MESSAGE_ID`
- `INVALID_REPLY`
- `UNKNOWN_RECIPIENT`
- `DELIVERY_FAILED`

```json
{"type":"ERROR","code":"PROTOCOL","detail":"invalid client message","request_type":"EXIT","request_id":"e1","fatal":false,"server_time":"2026-07-30T12:34:57.000000Z","server_seq":4}
```

## Normal authenticated message flow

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

## Security properties and boundaries

- Passwords are accepted only within TLS/WSS in the supported deployment.
- The server stores salted `scrypt` records and compares derived hashes in
  constant time.
- Authentication is bound to one connection; the router stamps the sender ID
  rather than trusting `DM.from`.
- Duplicate DM IDs are rejected, limiting application-level replay within the
  bounded in-memory history.
- TLS provides transport confidentiality and integrity. It is not end-to-end
  encryption; the server is a trusted endpoint.
