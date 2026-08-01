# Relay Architecture

Relay uses one routing core for terminal and browser clients. Transport
adapters decode each connection into the same validated message model before
authentication and routing.

## Multi-host deployment architecture

```mermaid
flowchart LR
    subgraph HA["Host A — Relay server"]
        TCP["TCP+TLS listener\n:12000"]
        WSS["WSS listener\n:12001"]
        AUTH["Authenticator\nscrypt hashes + lockout"]
        AUDIT["Security audit\nJSONL outcomes only"]
        ROUTER["Router"]
        REG["ClientRegistry"]
        STORE["Bounded MessageStore"]
        TCP --> ROUTER
        WSS --> ROUTER
        ROUTER --> AUTH
        AUTH --> AUDIT
        ROUTER --> REG
        ROUTER --> STORE
    end

    subgraph HB["Host B — remote participants"]
        TERM["Terminal client"]
        WEB["Browser client"]
    end

    subgraph HC["Host C or second client process"]
        OTHER["Additional participant"]
    end

    TERM -- "TLS + framed JSON" --> TCP
    WEB -- "WSS + JSON" --> WSS
    OTHER -- "TLS + framed JSON" --> TCP
```

TLS/WSS protects each client-to-server link. The server is a trusted endpoint
and can read routed messages after decryption.

## Authentication and message sequence

```mermaid
sequenceDiagram
    autonumber
    participant A as Client A
    participant R as Relay server
    participant Auth as Authenticator
    participant B as Client B

    A->>R: AUTH {username, password} over TLS
    R->>Auth: verify scrypt hash / lockout
    Auth-->>R: authenticated username
    R-->>A: AUTH_SUCCESS {id}
    R-->>A: CLIENT_LIST

    B->>R: AUTH {username, password} over TLS/WSS
    R->>Auth: verify
    R-->>B: AUTH_SUCCESS {id}
    R-->>A: CLIENT_LIST
    R-->>B: CLIENT_LIST

    A->>R: DM {id, to, body, reply_to}
    R->>R: stamp sender, validate, retain ACCEPTED
    R-->>A: DM_OUTCOME ACCEPTED
    R->>B: DM
    R-->>A: DM_OUTCOME DELIVERED
    B->>R: ACK_READ {request_id, msg_id}
    R-->>A: DM_OUTCOME READ
```

The bounded message store never evicts an `ACCEPTED` record. If all retained
records are still in flight, a new DM receives retryable
`DM_OUTCOME/FAILED: SERVER_FULL`; otherwise the oldest resolved record is
replaced. Each accepted record also captures the sender and recipient
`connection_id`. `ACK_READ` is authorized against that exact recipient
connection, and `READ` is forwarded only if the registry still contains the
original sender connection. Reply references are authorized against both exact
endpoint connections as well, so public-ID reuse does not resume outcomes or
conversations from an earlier physical connection. If a duplicate submission
reuses an ID whose message already advanced, clients show the correlated
rejection separately and retain the established delivered/read state.

## Authentication failure sequence

```mermaid
sequenceDiagram
    participant C as Client
    participant R as Relay server
    participant Auth as Authenticator

    C->>R: AUTH {username, wrong password}
    R->>Auth: verify + record failure
    Auth-->>R: denied
    R-->>C: AUTH_FAILED (generic)
    C->>R: DM before successful AUTH
    R-->>C: ERROR AUTH_REQUIRED
```

## Router class relationships

```mermaid
classDiagram
    class Router {
        +handle(session, message)
        +disconnect(session)
    }
    class Authenticator {
        +authenticate(username, password, peer) AuthDecision
    }
    class PasswordStore {
        +verify(username, password) bool
    }
    class JsonAuditLog
    class ClientRegistry
    class MessageStore
    class ClientSession
    class TCPSession
    class WSSession

    Router --> Authenticator
    Authenticator --> PasswordStore
    Authenticator --> JsonAuditLog
    Router --> ClientRegistry
    Router --> MessageStore
    Router ..> ClientSession
    ClientSession <|-- TCPSession
    ClientSession <|-- WSSession
```

## Client reconnection policy

Both the terminal client (`client.py`) and the browser client (`web/chat.js`)
implement the same bounded-backoff policy. It is duplicated rather than shared
because the two runtimes share no code; the constants are asserted to match by
`tests/test_web_static.py::test_reconnect_policy_matches_the_terminal_client`.

| Attempt | 1 | 2 | 3 | 4 | 5 | 6 | 7 | 8 |
|---|---|---|---|---|---|---|---|---|
| Delay (s) | 0.5 | 1 | 2 | 4 | 8 | 10 | 10 | 10 |

- Each delay carries symmetric ±20% jitter so many clients do not reconnect in
  lockstep.
- After eight consecutive attempts the client stops and offers a manual
  reconnect (`.reconnect` in the terminal, a button in the browser).
- The attempt budget refreshes **only** after 30 seconds continuously online.
  Authenticating successfully does not refresh it: that proves the server is
  reachable, not that the connection is stable, and a server that accepts and
  then immediately drops clients would otherwise be retried forever.

Retried: transport loss, abnormal close, heartbeat timeout, pre-auth
connection loss, `AUTH_TIMEOUT`, and `SERVER_FULL`.

Not retried: `AUTH_FAILED`, `UNSUPPORTED_VERSION`, an explicit exit, and
repeated server-protocol violations (bounded at two consecutive failures in
both clients).

### What a reconnect does and does not do

A reconnect authenticates a **fresh connection** and receives a new
`username#NNNN` identity. There is no session resumption, no stable connection
id, no offline delivery, and no server-side replay. Consequences that both
clients must handle:

- `server_seq` restarts at 1 for each connection generation, and the first
  message of a generation is only accepted as sequence 1.
- Every peer id in the roster is connection-scoped and may refer to a different
  person, or to nobody, after a reconnect. Neither client ever re-targets a
  message automatically.
- A DM that was still in flight becomes client-local `UNKNOWN`. It is never
  resent automatically. An explicit retry always allocates a **new** message
  id, so a retry can never be mistaken for the original.
- Local page/terminal history is preserved across generations, because it is
  the user's only evidence of what happened to an indeterminate message.

Credentials are held only in process or page memory, and only while a
reconnect could still need them. They are dropped on explicit exit, on an
unrecoverable authentication failure, and at shutdown. Neither runtime can
promise the underlying memory is scrubbed.
