"""Client identity, outbound connection state, and live-session bookkeeping."""
from __future__ import annotations

import re
import secrets
import threading
import time
from collections.abc import Callable

from relay.protocol import (
    # One limit, one home: the registry capacity cap and the CLIENT_LIST
    # wire-validation cap must be the same number, or a full registry could
    # never broadcast its own roster.
    MAX_CLIENTS,
    stamp_server_message,
)

_NAME_RE = re.compile(r"[^A-Za-z0-9_-]")
_MAX_NAME = 16


class RegistryFullError(RuntimeError):
    """No additional session can fit in the protocol roster."""


class ClientSession:
    """Transport-independent state and ordered server outbound boundary."""

    def __init__(
        self,
        transport: str,
        *,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if transport not in ("tcp", "ws"):
            raise ValueError("transport must be 'tcp' or 'ws'")
        self.id: str | None = None
        self.peer: str | None = None
        self.connection_id = secrets.token_urlsafe(12)
        self.transport = transport

        self._clock = clock
        self.connected_at_monotonic = clock()
        self.authenticated_at_monotonic: float | None = None
        self.closed_at_monotonic: float | None = None
        self.last_inbound_monotonic = self.connected_at_monotonic
        self.connected_event = threading.Event()
        self.connected_event.set()
        self.authenticated_event = threading.Event()
        self.closed_event = threading.Event()

        # Phase 1 scaffolding; heartbeat workers are introduced in Phase 4.
        self.outstanding_ping_id: str | None = None
        self.ping_sent_monotonic: float | None = None
        self.heartbeat_rtt_ms: float | None = None

        self._next_outbound_sequence = 1
        self._wire_lock = threading.Lock()
        # Observability only. DELIBERATELY UNSYNCHRONIZED: read without the
        # wire lock, on purpose. Do not "fix" this by taking _wire_lock — the
        # lock is held for the duration of a physical write, so a locked read
        # would make a dashboard column wait behind a stalled socket, which is
        # exactly the class of bug the write deadline exists to prevent.
        #
        # Safe because the value is a plain int (CPython reads it atomically),
        # only ever increases, and is written inside the wire lock immediately
        # after a successful send. A concurrent reader therefore sees a value
        # that is correct or stale by at most one in-flight write, which is an
        # acceptable error for a status display and never for anything else.
        self.last_written_sequence = 0

    @property
    def next_outbound_sequence(self) -> int:
        with self._wire_lock:
            return self._next_outbound_sequence

    @property
    def last_outbound_sequence(self) -> int:
        with self._wire_lock:
            return self._next_outbound_sequence - 1

    def note_inbound(self) -> None:
        self.last_inbound_monotonic = self._clock()

    def mark_authenticated(self) -> None:
        if self.authenticated_at_monotonic is None:
            self.authenticated_at_monotonic = self._clock()
            self.authenticated_event.set()

    def send_server(self, message: dict) -> dict:
        """Stamp, validate, and write in successful physical-wire order."""
        with self._wire_lock:
            if self.closed_event.is_set():
                raise OSError("session is closed")
            sequence = self._next_outbound_sequence
            stamped = stamp_server_message(message, sequence)
            self._send_wire(stamped)
            self._next_outbound_sequence = sequence + 1
            self.last_written_sequence = sequence
            return stamped

    def send(self, message: dict) -> dict:
        """Compatibility alias; server code should call ``send_server``."""
        return self.send_server(message)

    def close(self) -> None:
        """Serialize close against writes and make it idempotent."""
        with self._wire_lock:
            if self.closed_event.is_set():
                return
            try:
                self._close_wire()
            finally:
                self.closed_at_monotonic = self._clock()
                self.closed_event.set()

    def _send_wire(self, message: dict) -> None:
        raise NotImplementedError

    def _close_wire(self) -> None:
        pass


class ClientRegistry:
    """Thread-safe map of client-id to live session."""

    def __init__(self, max_clients: int = MAX_CLIENTS) -> None:
        if (
            not isinstance(max_clients, int)
            or isinstance(max_clients, bool)
            or max_clients < 1
            or max_clients > MAX_CLIENTS
        ):
            raise ValueError(f"max_clients must be between 1 and {MAX_CLIENTS}")
        self._sessions: dict[str, ClientSession | None] = {}
        self._max_clients = max_clients
        self._lock = threading.Lock()

    def assign_id(self, name: str) -> str:
        """Sanitize the requested name and reserve a unique ``name#NNNN``."""
        clean = _NAME_RE.sub("", name)[:_MAX_NAME] or "anon"
        with self._lock:
            if len(self._sessions) >= self._max_clients:
                raise RegistryFullError(
                    f"client capacity {self._max_clients} reached"
                )
            for _ in range(64):
                client_id = f"{clean}#{secrets.randbelow(10000):04d}"
                if client_id not in self._sessions:
                    self._sessions[client_id] = None
                    return client_id
            for suffix in range(10000):
                client_id = f"{clean}#{suffix:04d}"
                if client_id not in self._sessions:
                    self._sessions[client_id] = None
                    return client_id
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
            return sorted(
                client_id
                for client_id, session in self._sessions.items()
                if session is not None
            )
