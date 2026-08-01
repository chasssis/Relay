"""Application logic — one code path for every client, any transport.

The router owns the protocol conversation: joins, the live client list,
directed messages, outcomes, exits. Transports only decode frames and call
handle()/disconnect(). State is serialized globally; transport I/O is not.
"""
import math
import threading
import time
import weakref
from collections.abc import Callable

from relay.auth import Authenticator
from relay.faults import NoFaultInjector
from relay.protocol import (
    CODE_AUTH_FAILED,
    CODE_AUTH_REQUIRED,
    CODE_AUTH_TIMEOUT,
    CODE_DELIVERY_FAILED,
    CODE_DUPLICATE_MESSAGE_ID,
    CODE_HEARTBEAT_TIMEOUT,
    CODE_INVALID_REPLY,
    CODE_PROTOCOL,
    CODE_SERVER_FULL,
    CODE_UNKNOWN_RECIPIENT,
    make_auth_success,
    make_client_list,
    make_correlated_error,
    make_dm_outcome,
    make_error,
)
from relay.registry import ClientRegistry, ClientSession, RegistryFullError
from relay.store import MessageStore, MessageStoreFullError, StoredMessage

# _send_roster outcomes. A skip is ordinary roster-freshness behaviour; only a
# failure means the session could not be reached and must be cleaned up.
ROSTER_SENT = "sent"
ROSTER_SKIPPED = "skipped"
ROSTER_FAILED = "failed"


class Router:
    def __init__(
        self,
        registry: ClientRegistry,
        store: MessageStore,
        authenticator: Authenticator,
        *,
        auth_timeout: float = 10.0,
        clock: Callable[[], float] = time.monotonic,
        heartbeat_factory: Callable[[ClientSession, "Router"], object] | None = None,
        observability=None,
        faults=None,
    ) -> None:
        if not math.isfinite(auth_timeout) or auth_timeout <= 0:
            raise ValueError("auth_timeout must be a positive finite number")
        self.registry = registry
        self.store = store
        self.authenticator = authenticator
        self.auth_timeout = auth_timeout
        self._clock = clock
        # Heartbeats are opt-in so unit tests and tools do not start workers
        # they never observe; server.py supplies the production factory.
        self._heartbeat_factory = heartbeat_factory
        self._observability = observability
        # Default is a no-op; server.py arms a real injector only
        # after the post-bind loopback check succeeds.
        self.faults = faults or NoFaultInjector()
        self._lock = threading.Lock()
        # Serialize send-versus-close per session without letting a slow
        # transport hold the global state lock.
        self._io_locks: weakref.WeakKeyDictionary[ClientSession, threading.Lock] = (
            weakref.WeakKeyDictionary()
        )
        self._identity_ready: weakref.WeakKeyDictionary[ClientSession, bool] = (
            weakref.WeakKeyDictionary()
        )
        self._auth_attempted: weakref.WeakKeyDictionary[ClientSession, bool] = (
            weakref.WeakKeyDictionary()
        )
        self._last_roster_version: weakref.WeakKeyDictionary[ClientSession, int] = (
            weakref.WeakKeyDictionary()
        )
        self._heartbeats: weakref.WeakKeyDictionary[ClientSession, object] = (
            weakref.WeakKeyDictionary()
        )
        self._roster_version = 0

    # -- entry points called by transports --------------------------------

    def handle(self, session: ClientSession, msg: dict) -> None:
        """Dispatch one validated message from a client."""
        session.note_inbound()
        self._observe_activity(session)
        if msg["type"] == "AUTH":
            self._handle_auth(session, msg)
            return
        if msg["type"] == "PONG":
            self._handle_pong(session, msg)
            return

        send_action = None
        delivery = None
        close_session = False
        broadcast = False

        # Validate the session state and commit application state atomically.
        # Actions returned from this block are transport work only.
        with self._lock:
            mtype = msg["type"]
            if session.id is None:
                send_action = (session, make_correlated_error(
                    msg,
                    CODE_AUTH_REQUIRED,
                    "authenticate before using Relay",
                ))
            elif mtype == "EXIT":
                self.registry.remove(session.id)
                session.id = None
                self._roster_version += 1
                close_session = True
                broadcast = True
            elif mtype == "DM":
                send_action, delivery = self._prepare_dm(session, msg)
            elif mtype == "ACK_READ":
                send_action = self._prepare_ack_read(session, msg)
            else:
                send_action = (session, make_correlated_error(
                    msg,
                    CODE_PROTOCOL,
                    f"clients cannot send {mtype}",
                ))

        # Transport methods may block. Never invoke them while _lock is held.
        # Observability publication is bounded and lock-free, but it lives out
        # here with the transport work for the same reason.
        if close_session:
            self._close(session)
        if send_action is not None:
            self._send(*send_action)
            self._observe_send_action(session, send_action)
        if delivery is not None:
            recipient, routed, sender, msg_id, recipient_id = delivery
            # Counted here and nowhere else: this is the write that delivers a
            # DM to its recipient. The ACCEPTED outcome above and any forwarded
            # READ are writes to a *client* but not deliveries, and counting
            # them would fire the one-shot on an invisible message.
            self._maybe_inject_delivery_failure(recipient, msg_id)
            if self._send(recipient, routed):
                if self.store.mark_delivered(msg_id):
                    self._send(sender, make_dm_outcome(msg_id, "DELIVERED"))
                    self._observe(
                        "dm", "delivered",
                        msg_id=msg_id, outcome="DELIVERED",
                        identity=recipient_id,
                        connection_id=recipient.connection_id,
                        transport=recipient.transport,
                    )
            else:
                self._delivery_failed(
                    recipient,
                    recipient_id,
                    sender,
                    msg_id,
                )
        if broadcast:
            self._broadcast_client_list()

    def auth_time_remaining(self, session: ClientSession) -> float:
        """Return seconds left before this physical connection must authenticate."""
        deadline = session.connected_at_monotonic + self.auth_timeout
        return deadline - self._clock()

    def expire_auth(self, session: ClientSession, msg: dict | None = None) -> bool:
        """Best-effort an auth-timeout error, then close an unauthenticated peer."""
        with self._lock:
            if session.id is not None or session.authenticated_event.is_set():
                return False
        self._send(session, make_correlated_error(
            msg,
            CODE_AUTH_TIMEOUT,
            "authentication deadline exceeded",
            fatal=True,
        ))
        self._close(session)
        return True

    # -- observability -----------------------------------------------------

    def _observe(self, category: str, name: str, **fields) -> None:
        """Publish one event. Callers must not hold ``_lock``: the hub's
        contract is non-blocking, but keeping publication outside the global
        lock preserves that guarantee even if the hub is ever replaced."""
        if self._observability is not None:
            self._observability.publish(category, name, **fields)

    def _observe_session(self, method: str, *args, **fields):
        if self._observability is not None:
            return getattr(self._observability, method)(*args, **fields)
        return None

    def _observe_activity(self, session: ClientSession) -> None:
        """Refresh idle time and the last outbound sequence for the dashboard.

        Reads the plain ``last_written_sequence`` attribute rather than the
        lock-guarded property, so rendering a column can never wait behind a
        stalled write.
        """
        self._observe_session(
            "session_updated", session.connection_id,
            last_sequence=session.last_written_sequence,
        )

    def note_protocol_error(
        self, session: ClientSession, code: str, detail: str
    ) -> None:
        """Report a protocol failure a transport handled without the router."""
        self._observe(
            "protocol", "error",
            connection_id=session.connection_id,
            transport=session.transport,
            identity=session.id,
            code=code,
            detail=detail,
            severity="warning",
        )

    def note_connection_opened(self, session: ClientSession) -> None:
        """Called by a transport once a connection exists, before any auth."""
        self._observe_session(
            "session_opened", session.connection_id, session.transport
        )
        self._observe(
            "connection", "accepted",
            connection_id=session.connection_id,
            transport=session.transport,
        )

    def _maybe_inject_delivery_failure(
        self, recipient: ClientSession, msg_id: str
    ) -> None:
        """Close the recipient before its write, so the real path runs.

        No fake error is returned: the socket is closed and the ordinary
        send-failure handling produces the eviction and the correlated
        DM_OUTCOME/FAILED exactly as a genuine peer failure would.
        """
        if not self.faults.enabled:
            return
        if not self.faults.should_fail(recipient.connection_id):
            return
        self._observe(
            "fault", "injected",
            connection_id=recipient.connection_id,
            transport=recipient.transport,
            identity=recipient.id,
            msg_id=msg_id,
            code=CODE_DELIVERY_FAILED,
            detail="one-shot delivery failure injected before the write",
            severity="warning",
        )
        self._close(recipient)

    def _observe_send_action(self, session: ClientSession, send_action) -> None:
        """Report the outcome or error a dispatched message produced."""
        if self._observability is None:
            return
        _, response = send_action
        common = {
            "connection_id": session.connection_id,
            "transport": session.transport,
            "identity": session.id,
        }
        if response["type"] == "DM_OUTCOME":
            self._observe(
                "dm", response["outcome"].lower(),
                msg_id=response["msg_id"],
                outcome=response["outcome"],
                code=response["code"],
                detail=response["detail"],
                severity="error" if response["outcome"] == "FAILED" else "info",
                **({} if response["outcome"] == "READ" else common),
            )
        elif response["type"] == "ERROR":
            self._observe(
                "protocol", "error",
                code=response["code"],
                detail=response["detail"],
                severity="warning",
                **common,
            )

    # -- heartbeat ---------------------------------------------------------

    def send_heartbeat(self, session: ClientSession, msg: dict) -> bool:
        """Write one heartbeat message on the ordinary ordered outbound path."""
        return self._send(session, msg)

    def heartbeat_timeout(
        self,
        session: ClientSession,
        *,
        ping_id: str | None = None,
        detail: str = "no PONG before the heartbeat deadline",
    ) -> None:
        """Best-effort notify, then converge on the ordinary disconnect path."""
        self._send(session, make_error(
            CODE_HEARTBEAT_TIMEOUT,
            detail,
            request_type="PING",
            request_id=ping_id,
            fatal=True,
        ))
        self._observe(
            "heartbeat", "timeout",
            connection_id=session.connection_id,
            transport=session.transport,
            identity=session.id,
            code=CODE_HEARTBEAT_TIMEOUT,
            detail=detail,
            severity="warning",
        )
        self.disconnect(session)
        self._close(session)

    def note_heartbeat_rtt(self, session: ClientSession, rtt_ms: float) -> None:
        """Publish heartbeat metadata only — never a ping id or payload."""
        self._observe_session(
            "session_updated", session.connection_id, rtt_ms=rtt_ms
        )
        self._observe(
            "heartbeat", "rtt",
            connection_id=session.connection_id,
            transport=session.transport,
            identity=session.id,
            rtt_ms=rtt_ms,
        )

    def heartbeat_snapshot(self, session: ClientSession) -> dict | None:
        """Return metadata for observability, or None when no worker exists."""
        with self._lock:
            monitor = self._heartbeats.get(session)
        return None if monitor is None else monitor.snapshot()

    def _handle_pong(self, session: ClientSession, msg: dict) -> None:
        with self._lock:
            unauthenticated = session.id is None
            monitor = self._heartbeats.get(session)
        if unauthenticated:
            self._send(session, make_correlated_error(
                msg,
                CODE_AUTH_REQUIRED,
                "authenticate before using Relay",
            ))
            return
        # An unmatched or duplicate PONG is ignored: only the outstanding ping
        # keeps a session alive, and a late answer is not a protocol failure.
        if monitor is not None:
            monitor.note_pong(msg["ping_id"])

    def _start_heartbeat(self, session: ClientSession) -> None:
        """Start probing only after AUTH_SUCCESS reached the wire."""
        if self._heartbeat_factory is None:
            return
        monitor = self._heartbeat_factory(session, self)
        with self._lock:
            if (
                session.closed_event.is_set()
                or session.id is None
                or self._heartbeats.get(session) is not None
            ):
                return
            self._heartbeats[session] = monitor
        monitor.start()

    def _stop_heartbeat(self, session: ClientSession) -> None:
        with self._lock:
            monitor = self._heartbeats.pop(session, None)
        if monitor is not None:
            monitor.stop()

    def _handle_auth(self, session: ClientSession, msg: dict) -> None:
        """Authenticate once without holding the router lock during hashing."""
        with self._lock:
            repeated = self._auth_attempted.get(session, False)
            if not repeated:
                self._auth_attempted[session] = True
        if repeated:
            self._send(session, make_correlated_error(
                msg,
                CODE_PROTOCOL,
                "only one authentication attempt is allowed",
                fatal=True,
            ))
            self.disconnect(session)
            self._close(session)
            return
        if self.auth_time_remaining(session) <= 0:
            self.expire_auth(session, msg)
            return

        decision = self.authenticator.authenticate(
            msg["username"], msg["password"], session.peer
        )
        if not decision.ok or decision.username is None:
            self._send(session, make_correlated_error(
                msg,
                CODE_AUTH_FAILED,
                "authentication failed",
                fatal=True,
            ))
            # Deliberately no username: a rejected credential is not a public
            # identity, and the audit log already records the canonical name.
            self._observe(
                "auth", "failed",
                connection_id=session.connection_id,
                transport=session.transport,
                code=CODE_AUTH_FAILED,
                severity="warning",
            )
            self._close(session)
            return

        with self._lock:
            expired = self.auth_time_remaining(session) <= 0
            closed = session.closed_event.is_set()
            registry_full = False
            assigned_id = None
            if not expired and not closed:
                try:
                    session.id = self.registry.assign_id(decision.username)
                except RegistryFullError:
                    registry_full = True
                else:
                    if (
                        self.auth_time_remaining(session) <= 0
                        or session.closed_event.is_set()
                    ):
                        expired = self.auth_time_remaining(session) <= 0
                        closed = session.closed_event.is_set()
                        self.registry.remove(session.id)
                        session.id = None
                    else:
                        self.registry.add(session)
                        self._identity_ready[session] = False
                        self._roster_version += 1
                        assigned_id = session.id
        if expired:
            self.expire_auth(session, msg)
            return
        if closed:
            return
        if registry_full:
            self._send(session, make_correlated_error(
                msg,
                CODE_SERVER_FULL,
                "server client capacity reached",
                fatal=True,
            ))
            self._close(session)
            return
        if assigned_id is None:
            return

        sent = self._send(session, make_auth_success(assigned_id))
        with self._lock:
            if sent:
                self._identity_ready[session] = True
            else:
                self.registry.remove(session.id)
                session.id = None
                self._identity_ready[session] = False
                self._roster_version += 1
        if sent:
            session.mark_authenticated()
            self._start_heartbeat(session)
            self._observe_session(
                "session_updated", session.connection_id,
                identity=assigned_id, state="authenticated",
            )
            self._observe(
                "auth", "authenticated",
                connection_id=session.connection_id,
                transport=session.transport,
                identity=assigned_id,
            )
        else:
            self._close(session)
        self._broadcast_client_list()

    def disconnect(self, session: ClientSession) -> None:
        """Transport-level connection loss (crash, ctrl-C, network)."""
        self._stop_heartbeat(session)
        should_close = False
        broadcast = False
        with self._lock:
            client_id = session.id
            if client_id is not None:
                if self.registry.get(client_id) is session:
                    self.registry.remove(client_id)
                    self._roster_version += 1
                    broadcast = True
                if session.id == client_id:
                    session.id = None
                should_close = True
        if should_close:
            self._close(session)
        # session_closed() reports whether it actually removed a summary, which
        # makes this exactly-once even though disconnect() is idempotent — and
        # covers connections that end before authenticating, so accepted and
        # disconnected counts stay symmetric.
        if self._observe_session("session_closed", session.connection_id):
            self._observe(
                "connection", "disconnected",
                connection_id=session.connection_id,
                transport=session.transport,
                identity=client_id,
            )
        if broadcast:
            self._broadcast_client_list()

    # -- state preparation (called with lock held) -------------------------

    def _prepare_dm(self, session: ClientSession, msg: dict):
        # Never trust a sender field — stamp the authenticated session.
        routed = {**msg, "from": session.id}
        msg_id = msg["id"]
        if self.store.get(msg_id) is not None:
            return (session, make_dm_outcome(
                msg_id,
                "FAILED",
                code=CODE_DUPLICATE_MESSAGE_ID,
                detail="message id already exists",
                retryable=False,
            )), None
        recipient = self.registry.get(msg["to"])
        if msg["reply_to"] is not None:
            original = self.store.get(msg["reply_to"])
            same_pair = original is not None and recipient is not None and (
                (
                    original.sender == session.id
                    and original.sender_connection_id == session.connection_id
                    and original.recipient == msg["to"]
                    and original.recipient_connection_id == recipient.connection_id
                )
                or
                (
                    original.sender == msg["to"]
                    and original.sender_connection_id == recipient.connection_id
                    and original.recipient == session.id
                    and original.recipient_connection_id == session.connection_id
                )
            )
            if not same_pair:
                return (session, make_dm_outcome(
                    msg_id,
                    "FAILED",
                    code=CODE_INVALID_REPLY,
                    detail="reply target is not in this conversation",
                    retryable=False,
                )), None
        if recipient is None:
            return (session, make_dm_outcome(
                msg_id,
                "FAILED",
                code=CODE_UNKNOWN_RECIPIENT,
                detail="recipient is not connected",
                retryable=False,
            )), None
        try:
            added = self.store.add(StoredMessage(
                id=msg_id,
                sender=session.id,
                sender_connection_id=session.connection_id,
                recipient=msg["to"],
                recipient_connection_id=recipient.connection_id,
                body=msg["body"],
                reply_to=msg["reply_to"],
            ))
        except MessageStoreFullError:
            return (session, make_dm_outcome(
                msg_id,
                "FAILED",
                code=CODE_SERVER_FULL,
                detail="message history is full of in-flight DMs",
                retryable=True,
            )), None
        if not added:
            return (session, make_dm_outcome(
                msg_id,
                "FAILED",
                code=CODE_DUPLICATE_MESSAGE_ID,
                detail="message id already exists",
                retryable=False,
            )), None
        accepted = (session, make_dm_outcome(msg_id, "ACCEPTED"))
        delivery = (recipient, routed, session, msg_id, msg["to"])
        return accepted, delivery

    def _prepare_ack_read(self, session: ClientSession, msg: dict):
        stored = self.store.get(msg["msg_id"])
        if (
            stored is None
            or stored.recipient != session.id
            or stored.recipient_connection_id != session.connection_id
        ):
            return None
        if not self.store.mark_read(msg["msg_id"]):
            return None
        sender = self.registry.get(stored.sender)
        if (
            sender is None
            or sender.connection_id != stored.sender_connection_id
        ):
            return None
        return sender, make_dm_outcome(msg["msg_id"], "READ")

    def _delivery_failed(
        self,
        recipient: ClientSession,
        recipient_id: str,
        sender: ClientSession,
        msg_id: str,
    ) -> None:
        detail = "recipient transport write failed"
        removed = False
        with self._lock:
            emit_failure = self.store.mark_failed(
                msg_id,
                CODE_DELIVERY_FAILED,
                detail,
            )
            if self.registry.get(recipient_id) is recipient:
                self.registry.remove(recipient_id)
                self._roster_version += 1
                removed = True
            if recipient.id == recipient_id:
                recipient.id = None

        self._close(recipient)
        if emit_failure:
            self._send(sender, make_dm_outcome(
                msg_id,
                "FAILED",
                code=CODE_DELIVERY_FAILED,
                detail=detail,
                retryable=True,
            ))
            # The rejection paths (duplicate id, unknown recipient) publish
            # through ordinary dispatch, but this path sends the outcome
            # directly — without this, a genuine or injected delivery failure
            # is invisible on the dashboard, which is exactly the event the
            # failure-evidence run exists to capture.
            self._observe(
                "dm", "failed",
                msg_id=msg_id, outcome="FAILED",
                code=CODE_DELIVERY_FAILED,
                detail=detail,
                identity=recipient_id,
                connection_id=recipient.connection_id,
                transport=recipient.transport,
                severity="error",
            )
        if removed:
            self._broadcast_client_list()

    # -- transport helpers (never called with the global lock held) --------

    def _broadcast_client_list(self) -> None:
        with self._lock:
            ids = self.registry.ids()
            recipients = [self.registry.get(client_id) for client_id in ids]
            version = self._roster_version
        listing = make_client_list(ids, version)
        unreachable = []
        for recipient in recipients:
            if recipient is not None:
                if self._send_roster(recipient, listing, version) is ROSTER_FAILED:
                    unreachable.append(recipient)
        # A roster write that actually failed leaves a ghost in the registry
        # exactly like a failed DM delivery does. Converge on the same cleanup
        # path instead of dropping the error, which is what a bounded write
        # deadline turns a permanent stall into.
        for recipient in unreachable:
            self.disconnect(recipient)

    def _send_roster(
        self,
        session: ClientSession,
        listing: dict,
        version: int,
    ) -> str:
        """Send only an identity-safe roster that cannot regress this client.

        Returns ROSTER_SENT, ROSTER_SKIPPED (deliberately not sent: no identity
        yet, stale version, already delivered), or ROSTER_FAILED (the write
        raised, so this session is unreachable). Callers must not treat a skip
        as a failure — skipping is the normal ordering mechanism.
        """
        with self._io_lock_for(session):
            with self._lock:
                if not self._identity_ready.get(session, False):
                    return ROSTER_SKIPPED
                if version < self._roster_version:
                    ids = self.registry.ids()
                    if (
                        session.id is None
                        or self.registry.get(session.id) is not session
                    ):
                        return ROSTER_SKIPPED
                    version = self._roster_version
                    listing = make_client_list(ids, version)
                if version <= self._last_roster_version.get(session, -1):
                    return ROSTER_SKIPPED
            try:
                session.send_server(listing)
            except Exception:
                return ROSTER_FAILED
            with self._lock:
                previous = self._last_roster_version.get(session, -1)
                self._last_roster_version[session] = max(previous, version)
            return ROSTER_SENT

    def _io_lock_for(self, session: ClientSession) -> threading.Lock:
        with self._lock:
            lock = self._io_locks.get(session)
            if lock is None:
                lock = threading.Lock()
                self._io_locks[session] = lock
            return lock

    def _send(self, session: ClientSession, msg: dict) -> bool:
        with self._io_lock_for(session):
            try:
                session.send_server(msg)
                return True
            except Exception:
                return False

    def _close(self, session: ClientSession) -> None:
        # Stop probing promptly; the worker would otherwise notice the closed
        # session only on its next resolution tick.
        self._stop_heartbeat(session)
        with self._io_lock_for(session):
            try:
                session.close()
            except Exception:
                pass
