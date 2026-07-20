"""Application logic — one code path for every client, any transport.

The router owns the protocol conversation: joins, the live client list,
directed messages, receipts, exits. Transports only decode frames and call
handle()/disconnect(). State is serialized globally; transport I/O is not.
"""
import threading
import weakref

from relay.auth import Authenticator
from relay.registry import ClientRegistry, ClientSession, RegistryFullError
from relay.store import MessageStore, StoredMessage


class Router:
    def __init__(
        self,
        registry: ClientRegistry,
        store: MessageStore,
        authenticator: Authenticator,
    ) -> None:
        self.registry = registry
        self.store = store
        self.authenticator = authenticator
        self._lock = threading.Lock()
        # Serialize send-versus-close per session without letting a slow
        # transport hold the global state lock.
        self._io_locks: weakref.WeakKeyDictionary[ClientSession, threading.Lock] = (
            weakref.WeakKeyDictionary()
        )
        self._identity_ready: weakref.WeakKeyDictionary[ClientSession, bool] = (
            weakref.WeakKeyDictionary()
        )
        self._last_roster_version: weakref.WeakKeyDictionary[ClientSession, int] = (
            weakref.WeakKeyDictionary()
        )
        self._roster_version = 0

    # -- entry points called by transports --------------------------------

    def handle(self, session: ClientSession, msg: dict) -> None:
        """Dispatch one validated message from a client."""
        if msg["type"] == "AUTH":
            self._handle_auth(session, msg)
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
                send_action = (session, {
                    "type": "ERROR", "code": "AUTH_REQUIRED",
                    "detail": "authenticate before using Relay",
                })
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
                send_action = (session, {
                    "type": "ERROR", "code": "PROTOCOL",
                    "detail": f"clients cannot send {mtype}",
                })

        # Transport methods may block. Never invoke them while _lock is held.
        if close_session:
            self._close(session)
        if send_action is not None:
            self._send(*send_action)
        if delivery is not None:
            recipient, routed, sender, msg_id = delivery
            if self._send(recipient, routed):
                with self._lock:
                    self.store.mark_delivered(msg_id)
                self._send(sender, {"type": "ACK_DELIVERED", "msg_id": msg_id})
        if broadcast:
            self._broadcast_client_list()

    def _handle_auth(self, session: ClientSession, msg: dict) -> None:
        """Authenticate without holding the router lock during password hashing."""
        with self._lock:
            already_authenticated = session.id is not None
        if already_authenticated:
            self._send(session, {
                "type": "ERROR", "code": "PROTOCOL",
                "detail": "session is already authenticated",
            })
            return

        decision = self.authenticator.authenticate(
            msg["username"], msg["password"], session.peer
        )
        if not decision.ok or decision.username is None:
            self._send(session, {
                "type": "AUTH_FAILED",
                "code": "AUTH_FAILED",
                "detail": "authentication failed",
            })
            return

        with self._lock:
            # Connection handlers are sequential, but retain a defensive
            # recheck so direct concurrent callers cannot create two IDs.
            if session.id is not None:
                duplicate = True
                registry_full = False
                assigned_id = None
            else:
                duplicate = False
                try:
                    session.id = self.registry.assign_id(decision.username)
                except RegistryFullError:
                    registry_full = True
                    assigned_id = None
                else:
                    registry_full = False
                    self.registry.add(session)
                    self._identity_ready[session] = False
                    self._roster_version += 1
                    assigned_id = session.id
        if registry_full:
            self._send(session, {
                "type": "ERROR", "code": "SERVER_FULL",
                "detail": "server client capacity reached",
            })
            return
        if duplicate or assigned_id is None:
            self._send(session, {
                "type": "ERROR", "code": "PROTOCOL",
                "detail": "session is already authenticated",
            })
            return

        sent = self._send(
            session, {"type": "AUTH_SUCCESS", "id": assigned_id}
        )
        with self._lock:
            if sent:
                self._identity_ready[session] = True
            else:
                self.registry.remove(session.id)
                session.id = None
                self._identity_ready[session] = False
                self._roster_version += 1
        if not sent:
            self._close(session)
        self._broadcast_client_list()

    def disconnect(self, session: ClientSession) -> None:
        """Transport-level connection loss (crash, ctrl-C, network)."""
        should_close = False
        with self._lock:
            if session.id is not None:
                self.registry.remove(session.id)
                session.id = None
                self._roster_version += 1
                should_close = True
        if should_close:
            self._close(session)
            self._broadcast_client_list()

    # -- state preparation (called with lock held) -------------------------

    def _prepare_dm(self, session: ClientSession, msg: dict):
        # Never trust the client's "from" — stamp the authenticated session.
        msg = {**msg, "from": session.id}
        if self.store.get(msg["id"]) is not None:
            return (session, {
                "type": "ERROR", "code": "DUPLICATE_MESSAGE_ID",
                "detail": f"message {msg['id']!r} already exists",
            }), None
        if msg["reply_to"] is not None:
            original = self.store.get(msg["reply_to"])
            same_pair = original is not None and (
                (original.sender == session.id and original.recipient == msg["to"])
                or
                (original.sender == msg["to"] and original.recipient == session.id)
            )
            if not same_pair:
                return (session, {
                    "type": "ERROR", "code": "INVALID_REPLY",
                    "detail": "reply target is not in this conversation",
                }), None
        recipient = self.registry.get(msg["to"])
        if recipient is None:
            return (session, {
                "type": "ERROR", "code": "UNKNOWN_RECIPIENT",
                "detail": f"no client {msg['to']!r}",
            }), None
        self.store.add(StoredMessage(
            id=msg["id"], sender=session.id, recipient=msg["to"],
            body=msg["body"], reply_to=msg["reply_to"],
        ))
        return None, (recipient, msg, session, msg["id"])

    def _prepare_ack_read(self, session: ClientSession, msg: dict):
        stored = self.store.get(msg["msg_id"])
        if stored is None or stored.recipient != session.id or stored.read:
            return None
        self.store.mark_read(msg["msg_id"])
        sender = self.registry.get(stored.sender)
        if sender is None:
            return None
        return sender, {"type": "ACK_READ", "msg_id": msg["msg_id"]}

    # -- transport helpers (never called with the global lock held) --------

    def _broadcast_client_list(self) -> None:
        with self._lock:
            ids = self.registry.ids()
            recipients = [self.registry.get(client_id) for client_id in ids]
            version = self._roster_version
        listing = {"type": "CLIENT_LIST", "clients": ids}
        for recipient in recipients:
            if recipient is not None:
                self._send_roster(recipient, listing, version)

    def _send_roster(self, session: ClientSession, listing: dict,
                     version: int) -> bool:
        """Send only an identity-safe roster that cannot regress this client."""
        with self._io_lock_for(session):
            with self._lock:
                if not self._identity_ready.get(session, False):
                    return False
                if version < self._roster_version:
                    ids = self.registry.ids()
                    if (session.id is None
                            or self.registry.get(session.id) is not session):
                        return False
                    listing = {"type": "CLIENT_LIST", "clients": ids}
                    version = self._roster_version
                if version <= self._last_roster_version.get(session, -1):
                    return False
            try:
                session.send(listing)
            except Exception:
                return False
            with self._lock:
                previous = self._last_roster_version.get(session, -1)
                self._last_roster_version[session] = max(previous, version)
            return True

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
                session.send(msg)
                return True
            except Exception:
                return False

    def _close(self, session: ClientSession) -> None:
        with self._io_lock_for(session):
            try:
                session.close()
            except Exception:
                pass
