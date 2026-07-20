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
    R->>R: stamp authenticated sender and validate
    R->>B: DM
    R-->>A: ACK_DELIVERED
    B->>R: ACK_READ {msg_id}
    R-->>A: ACK_READ
```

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
