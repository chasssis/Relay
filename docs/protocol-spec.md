# Relay Application Protocol Specification

**Version:** 2.0 draft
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
and values beyond these limits are protocol errors.

## Session state

```text
CONNECTED_UNAUTHENTICATED
    | AUTH + valid credentials
    v
AUTHENTICATED
    | EXIT, socket loss, protocol-fatal TCP input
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
| `username` | string | Provisioned account name |
| `password` | string | Password sent only inside TLS/WSS |

**Success response:** `AUTH_SUCCESS`
**Error response:** `AUTH_FAILED` for all bad, unknown, or temporarily locked
credentials. The response is intentionally generic to reduce account
enumeration.

```json
{"type":"AUTH","username":"alice","password":"example only"}
```

### `AUTH_SUCCESS`

**Direction:** server → client
**Purpose:** Confirm authentication and assign the live session ID.

| Required field | Type | Meaning |
|---|---|---|
| `type` | string | `"AUTH_SUCCESS"` |
| `id` | string | Unique live ID such as `alice#4821` |

**Success response:** followed by `CLIENT_LIST`
**Error response:** not applicable; failure uses `AUTH_FAILED`.

```json
{"type":"AUTH_SUCCESS","id":"alice#4821"}
```

### `AUTH_FAILED`

**Direction:** server → client
**Purpose:** Reject authentication without disclosing whether an account
exists or is locked.

| Required field | Type | Meaning |
|---|---|---|
| `type` | string | `"AUTH_FAILED"` |
| `code` | string | `"AUTH_FAILED"` |
| `detail` | string | Generic display message |

**Success response:** not applicable
**Error response:** this message is the authentication error response.

```json
{"type":"AUTH_FAILED","code":"AUTH_FAILED","detail":"authentication failed"}
```

### `CLIENT_LIST`

**Direction:** server → authenticated clients
**Purpose:** Publish the current authenticated participant roster after a
successful login, exit, or detected disconnect.

| Required field | Type | Meaning |
|---|---|---|
| `type` | string | `"CLIENT_LIST"` |
| `clients` | array of strings | Sorted live session IDs |

**Success response:** none
**Error response:** clients cannot send this type; doing so receives
`ERROR/PROTOCOL`.

```json
{"type":"CLIENT_LIST","clients":["alice#4821","bob#1024"]}
```

### `DM`

**Direction:** authenticated sender → server → authenticated recipient
**Purpose:** Deliver one directed message or reply.

| Required field | Type | Meaning |
|---|---|---|
| `type` | string | `"DM"` |
| `id` | string | Sender-generated unique message ID |
| `from` | string | Client value is ignored; server stamps session ID |
| `to` | string | Live recipient session ID |
| `body` | string | Message text |
| `reply_to` | string or null | Earlier message ID in the same conversation |

**Success response:** `ACK_DELIVERED` after the server successfully writes the
DM to the recipient session. A later `ACK_READ` may follow.
**Error responses:** `ERROR/DUPLICATE_MESSAGE_ID`,
`ERROR/UNKNOWN_RECIPIENT`, `ERROR/INVALID_REPLY`, `ERROR/AUTH_REQUIRED`, or
`ERROR/PROTOCOL`.

```json
{"type":"DM","id":"d6e4","from":"alice#4821","to":"bob#1024","body":"hello","reply_to":null}
```

### `ACK_DELIVERED`

**Direction:** server → original sender
**Purpose:** Confirm that the recipient session's transport write completed.
It does not prove that the human read the message.

| Required field | Type | Meaning |
|---|---|---|
| `type` | string | `"ACK_DELIVERED"` |
| `msg_id` | string | Correlated DM ID |

**Success response:** none
**Error response:** clients cannot send this type; doing so receives
`ERROR/PROTOCOL`.

```json
{"type":"ACK_DELIVERED","msg_id":"d6e4"}
```

### `ACK_READ`

**Direction:** actual recipient → server → original sender
**Purpose:** Confirm that the recipient client displayed the message.

| Required field | Type | Meaning |
|---|---|---|
| `type` | string | `"ACK_READ"` |
| `msg_id` | string | Correlated DM ID |

**Success response:** server forwards one `ACK_READ` to the original sender.
**Error response:** unknown, duplicate, or unauthorized read acknowledgements
are ignored so they cannot forge another recipient's read status.

```json
{"type":"ACK_READ","msg_id":"d6e4"}
```

### `EXIT`

**Direction:** authenticated client → server
**Purpose:** End the session cleanly and publish a new roster.

| Required field | Type | Meaning |
|---|---|---|
| `type` | string | `"EXIT"` |

**Success response:** connection closes; remaining clients receive
`CLIENT_LIST`.
**Error response:** `ERROR/AUTH_REQUIRED` if sent before authentication.

```json
{"type":"EXIT"}
```

### `ERROR`

**Direction:** server → client
**Purpose:** Report a protocol or routing error.

| Required field | Type | Meaning |
|---|---|---|
| `type` | string | `"ERROR"` |
| `code` | string | Stable machine-readable category |
| `detail` | string | Human-readable explanation |

**Success response:** not applicable
**Error response:** this is the general error response.

Current codes:

- `AUTH_REQUIRED`
- `PROTOCOL`
- `DUPLICATE_MESSAGE_ID`
- `UNKNOWN_RECIPIENT`
- `INVALID_REPLY`

```json
{"type":"ERROR","code":"UNKNOWN_RECIPIENT","detail":"no client 'bob#9999'"}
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
   |                               |--------------------------> DM  |
   |<--------------- ACK_DELIVERED |                               |
   |                               |<-------------------- ACK_READ  |
   |<-------------------- ACK_READ |                               |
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
