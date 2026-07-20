"""Client identity and connected-session bookkeeping.

Each authenticated client receives a unique identifier composed of its
account name and a random numeric suffix. ClientRegistry owns that identity
and the ID-to-session lookup used for directed message delivery.
"""
import re
import secrets
import threading

_NAME_RE = re.compile(r"[^A-Za-z0-9_-]")   # allowed name characters
_MAX_NAME = 16
MAX_CLIENTS = 1000


class RegistryFullError(RuntimeError):
    """No additional session can fit in the protocol roster."""


class ClientSession:
    """One connected client, transport-agnostic.

    Transport layers for TCP and WebSocket subclass this and
    implement send()/close(). Everything above the transport — router,
    registry — only ever touches this interface.
    """

    def __init__(self) -> None:
        self.id: str | None = None   # assigned after successful AUTH
        self.peer: str | None = None

    def send(self, msg: dict) -> None:
        raise NotImplementedError

    def close(self) -> None:
        pass


class ClientRegistry:
    """Thread-safe map of client-id -> live session."""

    def __init__(self, max_clients: int = MAX_CLIENTS) -> None:
        if (
            not isinstance(max_clients, int)
            or isinstance(max_clients, bool)
            or max_clients < 1
            or max_clients > MAX_CLIENTS
        ):
            raise ValueError(f"max_clients must be between 1 and {MAX_CLIENTS}")
        self._sessions: dict[str, ClientSession] = {}
        self._max_clients = max_clients
        self._lock = threading.Lock()

    def assign_id(self, name: str) -> str:
        """Sanitize requested name, append #NNNN, retry until unique.

        Bounded: try random suffixes, then fall back to a linear scan
        so exhaustion of the 4-digit suffix space fails loudly instead
        of spinning forever while holding the lock.
        """
        clean = _NAME_RE.sub("", name)[:_MAX_NAME] or "anon"
        with self._lock:
            if len(self._sessions) >= self._max_clients:
                raise RegistryFullError(
                    f"client capacity {self._max_clients} reached"
                )
            for _ in range(64):
                cid = f"{clean}#{secrets.randbelow(10000):04d}"
                if cid not in self._sessions:
                    # Reserve immediately so concurrent joins can't collide.
                    self._sessions[cid] = None  # placeholder until add()
                    return cid
            for n in range(10000):
                cid = f"{clean}#{n:04d}"
                if cid not in self._sessions:
                    self._sessions[cid] = None
                    return cid
            raise RuntimeError(f"no free id suffix for name {clean!r}")

    def add(self, session: ClientSession) -> None:
        if not session.id:
            raise ValueError("session has no id — call assign_id first")
        with self._lock:
            self._sessions[session.id] = session

    def remove(self, client_id: str) -> None:
        with self._lock:
            self._sessions.pop(client_id, None)

    def get(self, client_id: str) -> ClientSession | None:
        with self._lock:
            return self._sessions.get(client_id)

    def ids(self) -> list[str]:
        with self._lock:
            return sorted(k for k, v in self._sessions.items() if v is not None)
