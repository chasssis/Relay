"""Per-session application heartbeat: PING liveness, PONG matching, RTT.

One daemon worker per authenticated session matches the thread-per-connection
model used by both transports: a client that stops answering is detected in
bounded time without letting one blocked write delay every other session.

The worker never touches router state directly. It writes through the ordinary
ordered outbound path and converges every failure on ``Router.disconnect()`` so
registry removal, close idempotence, and roster versioning stay consistent.
"""
from __future__ import annotations

import math
import socket
import struct
import sys
import threading
import time
from collections.abc import Callable

from relay.protocol import make_ping, new_ping_id

DEFAULT_INTERVAL = 15.0
DEFAULT_PONG_DEADLINE = 10.0
# Longest a worker may sleep before rechecking stop/closed state.
DEFAULT_RESOLUTION = 1.0
# Longest one blocking physical write may take before the peer is declared
# unreachable. A heartbeat cannot reap the session it is itself blocked on, so
# without this bound a stalled write outlives the liveness it exists to prove.
DEFAULT_WRITE_DEADLINE = 10.0


def _positive(name: str, value: object) -> float:
    if (
        not isinstance(value, (int, float))
        or isinstance(value, bool)
        or not math.isfinite(value)
        or value <= 0
    ):
        raise ValueError(f"{name} must be a positive finite number")
    return float(value)


def set_write_deadline(
    sock, seconds: float = DEFAULT_WRITE_DEADLINE
) -> None:
    """Bound one blocking socket write with ``SO_SNDTIMEO``.

    ``socket.settimeout()`` cannot be used for this. The TCP reader thread
    resets the socket timeout on every loop iteration (``settimeout(None)``
    once authenticated), so a write deadline set that way is clobbered almost
    immediately. ``SO_SNDTIMEO`` is a kernel-level option that those calls
    leave alone, and it applies only while the socket is in blocking mode —
    exactly the post-authentication state where a write can stall forever.

    An expired write leaves a partially written frame behind, so callers must
    treat the resulting error as fatal for that connection and evict the
    session. Retrying would resume a broken frame mid-stream.
    """
    _positive("write_deadline", seconds)
    if sys.platform == "win32":
        # Windows SO_SNDTIMEO is a DWORD of milliseconds; never round to zero,
        # which would mean "no timeout".
        value = max(1, int(seconds * 1000))
    else:
        # POSIX SO_SNDTIMEO is a struct timeval of native longs.
        whole = int(seconds)
        value = struct.pack("@ll", whole, int(round((seconds - whole) * 1e6)))
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDTIMEO, value)


class HeartbeatMonitor:
    """Probe one session and remove it when it stops answering."""

    def __init__(
        self,
        session,
        router,
        *,
        interval: float = DEFAULT_INTERVAL,
        pong_deadline: float = DEFAULT_PONG_DEADLINE,
        resolution: float = DEFAULT_RESOLUTION,
        clock: Callable[[], float] = time.monotonic,
        ping_id_factory: Callable[[], str] = new_ping_id,
    ) -> None:
        self._interval = _positive("interval", interval)
        self._pong_deadline = _positive("pong_deadline", pong_deadline)
        self._resolution = _positive("resolution", resolution)
        self._session = session
        self._router = router
        self._clock = clock
        self._new_ping_id = ping_id_factory

        self._lock = threading.Lock()
        self._pong = threading.Event()
        self._stopped = threading.Event()
        self._thread: threading.Thread | None = None
        self._outstanding_ping_id: str | None = None
        self._ping_sent_monotonic: float | None = None
        self._rtt_ms: float | None = None
        self._pings_sent = 0
        self._pongs_matched = 0

    # -- lifecycle ---------------------------------------------------------

    def start(self) -> None:
        """Start the worker once; a stopped monitor is not restartable."""
        with self._lock:
            if self._thread is not None or self._stopped.is_set():
                return
            self._thread = threading.Thread(
                target=self._run,
                name=f"relay-heartbeat-{self._session.connection_id}",
                daemon=True,
            )
            thread = self._thread
        thread.start()

    def stop(self) -> None:
        """Idempotent and non-joining, so the worker may stop itself."""
        self._stopped.set()
        # Release a worker parked on the PONG deadline.
        self._pong.set()

    def join(self, timeout: float | None = None) -> None:
        thread = self._thread
        if thread is not None and thread is not threading.current_thread():
            thread.join(timeout)

    @property
    def running(self) -> bool:
        return self._thread is not None and not self._stopped.is_set()

    @property
    def rtt_ms(self) -> float | None:
        with self._lock:
            return self._rtt_ms

    # -- inbound -----------------------------------------------------------

    def note_pong(self, ping_id: object) -> bool:
        """Accept only the currently outstanding ping; report whether it matched."""
        now = self._clock()
        with self._lock:
            outstanding = self._outstanding_ping_id
            if outstanding is None or ping_id != outstanding:
                return False
            sent_at = self._ping_sent_monotonic
            self._clear_outstanding_locked()
            if sent_at is not None:
                self._rtt_ms = max(0.0, (now - sent_at) * 1000.0)
                self._session.heartbeat_rtt_ms = self._rtt_ms
            self._pongs_matched += 1
            rtt_ms = self._rtt_ms
        self._pong.set()
        # Outside the monitor lock, and metadata only: never the ping id.
        note = getattr(self._router, "note_heartbeat_rtt", None)
        if note is not None and rtt_ms is not None:
            note(self._session, rtt_ms)
        return True

    def snapshot(self) -> dict:
        """Heartbeat metadata only — never credentials, bodies, or ping ids."""
        with self._lock:
            outstanding = self._outstanding_ping_id is not None
            sent_at = self._ping_sent_monotonic
            rtt_ms = self._rtt_ms
            pings_sent = self._pings_sent
            pongs_matched = self._pongs_matched
        age = None if sent_at is None else max(0.0, self._clock() - sent_at)
        return {
            "connection_id": self._session.connection_id,
            "transport": self._session.transport,
            "interval_seconds": self._interval,
            "pong_deadline_seconds": self._pong_deadline,
            "rtt_ms": rtt_ms,
            "outstanding": outstanding,
            "outstanding_age_seconds": age,
            "pings_sent": pings_sent,
            "pongs_matched": pongs_matched,
            "running": self.running,
        }

    # -- worker ------------------------------------------------------------

    def _run(self) -> None:
        try:
            while self._sleep(self._interval):
                if not self._send_ping():
                    return
                if not self._await_pong():
                    return
        finally:
            self._stopped.set()

    def _sleep(self, seconds: float) -> bool:
        """Wait in resolution-sized slices; False once stopping or closed."""
        deadline = self._clock() + seconds
        while True:
            if self._finished():
                return False
            remaining = deadline - self._clock()
            if remaining <= 0:
                return not self._finished()
            self._stopped.wait(min(remaining, self._resolution))

    def _finished(self) -> bool:
        return self._stopped.is_set() or self._session.closed_event.is_set()

    def _send_ping(self) -> bool:
        ping_id = self._new_ping_id()
        # Clear first: a PONG can only match once the id below is published,
        # and note_pong() sets the event after matching.
        self._pong.clear()
        sent_at = self._clock()
        with self._lock:
            self._outstanding_ping_id = ping_id
            self._ping_sent_monotonic = sent_at
            self._pings_sent += 1
            self._session.outstanding_ping_id = ping_id
            self._session.ping_sent_monotonic = sent_at
        if self._router.send_heartbeat(self._session, make_ping(ping_id)):
            return True
        # The transport is already gone, so there is no error worth writing.
        self._clear_outstanding()
        self.stop()
        self._router.disconnect(self._session)
        return False

    def _await_pong(self) -> bool:
        deadline = self._clock() + self._pong_deadline
        while not self._pong.is_set():
            if self._finished():
                self.stop()
                return False
            remaining = deadline - self._clock()
            if remaining <= 0:
                return self._timed_out()
            self._pong.wait(min(remaining, self._resolution))
        return not self._finished()

    def _timed_out(self) -> bool:
        # A session closing for an unrelated reason (EXIT, delivery failure)
        # must not also be blamed for a heartbeat it was never going to answer.
        if self._finished():
            self.stop()
            return False
        ping_id = self._clear_outstanding()
        self.stop()
        self._router.heartbeat_timeout(self._session, ping_id=ping_id)
        return False

    def _clear_outstanding(self) -> str | None:
        with self._lock:
            return self._clear_outstanding_locked()

    def _clear_outstanding_locked(self) -> str | None:
        ping_id = self._outstanding_ping_id
        self._outstanding_ping_id = None
        self._ping_sent_monotonic = None
        self._session.outstanding_ping_id = None
        self._session.ping_sent_monotonic = None
        return ping_id


def make_heartbeat_factory(
    *,
    interval: float = DEFAULT_INTERVAL,
    pong_deadline: float = DEFAULT_PONG_DEADLINE,
    resolution: float = DEFAULT_RESOLUTION,
    clock: Callable[[], float] = time.monotonic,
    ping_id_factory: Callable[[], str] = new_ping_id,
) -> Callable[[object, object], HeartbeatMonitor]:
    """Build the per-session monitor factory a Router starts after AUTH."""
    _positive("interval", interval)
    _positive("pong_deadline", pong_deadline)
    _positive("resolution", resolution)

    def factory(session, router) -> HeartbeatMonitor:
        return HeartbeatMonitor(
            session,
            router,
            interval=interval,
            pong_deadline=pong_deadline,
            resolution=resolution,
            clock=clock,
            ping_id_factory=ping_id_factory,
        )

    return factory
