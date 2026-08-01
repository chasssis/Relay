"""Relay terminal messaging client.

Usage:
    python client.py [--host 127.0.0.1] [--port 12000]
                     [--username alice] [--insecure] [--no-reconnect]

Commands:
    .list                 show connected clients
    .msg <id> <text>      send a directed message
    .reply <n> <text>     reply to received message number n
    .retry <n>            resend outgoing message n under a NEW id
    .reconnect            reconnect now after the attempt budget is spent
    .exit                 leave the chat

``ClientController`` is the process: it owns the credentials, the single
terminal input thread, the reconnect policy, and the outgoing message history
that must survive a reconnect. ``ClientSession`` is one connection generation:
it owns a socket, its receiver, the authenticated identity, the roster, and the
expected server sequence, all of which are discarded when that connection ends.

A reconnect authenticates a fresh connection and receives a new
``username#NNNN`` identity. Messages are never resent automatically: anything
still in flight when a connection drops becomes locally UNKNOWN, and an
explicit ``.retry`` always creates a new message id.
"""
import argparse
import getpass
import queue
import random
import socket
import sys
import threading
import time

from relay.commands import parse_command
from relay.netaddr import (
    describe_binding,
    is_loopback_address,
    is_loopback_host,
)
from relay.protocol import (
    FrameDecoder,
    ProtocolError,
    encode_frame,
    make_ack_read_request,
    make_auth_request,
    make_dm_request,
    make_exit_request,
    make_pong_response,
    validate_client_message,
    validate_server_message,
)

CONNECT_TIMEOUT = 5.0
# Shared with the browser client; see docs/architecture.md.
RECONNECT_DELAYS = (0.5, 1.0, 2.0, 4.0, 8.0, 10.0, 10.0, 10.0)
RECONNECT_JITTER = 0.2
MAX_RECONNECT_ATTEMPTS = len(RECONNECT_DELAYS)
STABLE_ONLINE_SECONDS = 30.0

# Server outcomes that mean "a new connection would fail the same way".
FATAL_ERROR_CODES = frozenset({"AUTH_FAILED", "UNSUPPORTED_VERSION"})
# Everything else is worth a fresh connection: transport loss, abnormal close,
# pre-auth connection loss, AUTH_TIMEOUT, SERVER_FULL, and HEARTBEAT_TIMEOUT.
# A server that violates the protocol gets a bounded number of chances, since
# a repeatedly broken peer is not going to be fixed by reconnecting to it.
MAX_PROTOCOL_FAILURES = 2
# Outgoing history is evidence, so it is bounded like everything else
# in this project rather than growing for the process lifetime.
MAX_OUTGOING_HISTORY = 500

_OUTCOME_TRANSITIONS = {
    "PENDING": frozenset({"ACCEPTED", "DELIVERED", "READ", "FAILED", "UNKNOWN"}),
    "ACCEPTED": frozenset({"DELIVERED", "READ", "FAILED", "UNKNOWN"}),
    "DELIVERED": frozenset({"READ"}),
    "READ": frozenset(),
    "FAILED": frozenset(),
    # Client-local and terminal: an explicit retry creates a new message id.
    "UNKNOWN": frozenset(),
}
NONTERMINAL_OUTCOMES = ("PENDING", "ACCEPTED")
RETRYABLE_OUTCOMES = ("FAILED", "UNKNOWN")


# Bidirectional formatting characters. These are legal Unicode but they let a
# message reorder how *surrounding* text is displayed, so a body can appear to
# say something other than what it contains.
_BIDI_CONTROLS = frozenset(
    "‪‫‬‭‮"   # LRE RLE PDF LRO RLO
    "⁦⁧⁨⁩"         # LRI RLI FSI PDI
    "‎‏"                     # LRM RLM
    "؜"                           # ALM
)
# Whitespace worth showing as its own escape rather than a generic \xNN.
_NAMED_ESCAPES = {"\n": "\\n", "\r": "\\r", "\t": "\\t"}


def _sanitize_terminal_text(value: object) -> str:
    """Render remotely controlled text without letting it drive the terminal.

    Everything a peer or the server can influence passes through here before it
    is interpolated into terminal output. Control sequences are shown as
    visible escapes instead of being executed, so a message cannot clear the
    screen, rewrite the window title, ring the bell, erase what was already
    printed, forge additional output lines, or visually reorder text. Ordinary
    Unicode — accents, CJK, emoji — is left intact.
    """
    text = value if isinstance(value, str) else str(value)
    rendered = []
    for character in text:
        code = ord(character)
        if character in _NAMED_ESCAPES:
            rendered.append(_NAMED_ESCAPES[character])
        elif character in _BIDI_CONTROLS:
            rendered.append(f"\\u{code:04x}")
        elif code < 0x20 or code == 0x7F or 0x80 <= code <= 0x9F:
            # C0, DEL, and C1 — this is where ESC (and so every ANSI/OSC
            # sequence) is neutralised.
            rendered.append(f"\\x{code:02x}")
        else:
            rendered.append(character)
    return "".join(rendered)


def _receipt_marker(count: int) -> str:
    """Use ticks only when the active terminal can encode them."""
    ticks = "✓" * count
    encoding = getattr(sys.stdout, "encoding", None) or "utf-8"
    try:
        ticks.encode(encoding)
    except (LookupError, UnicodeEncodeError):
        return "+" * count
    return ticks


def _print_safe(text: str) -> None:
    """Print without failing on a narrow console encoding.

    Python writes to an interactive Windows console through WriteConsoleW and
    copes with any Unicode, but the moment stdout is redirected it falls back to
    the locale encoding (cp1252 here) and raises. Redirection is exactly how the
    terminal transcript is captured, and a UnicodeEncodeError raised on the
    receiver thread is caught by neither the OSError nor the ProtocolError
    handler, so one emoji in a message body would take the whole connection
    generation down mid-capture. Every line carrying remote text goes through
    here, not only receipts.
    """
    encoding = getattr(sys.stdout, "encoding", None) or "utf-8"
    try:
        safe_text = text.encode(encoding).decode(encoding)
    except (LookupError, UnicodeEncodeError):
        try:
            safe_text = text.encode(encoding, errors="replace").decode(encoding)
        except LookupError:
            safe_text = text.encode("ascii", errors="replace").decode("ascii")
    print(safe_text)


class ReconnectPolicy:
    """Bounded backoff with jitter, shared in shape with the browser client."""

    def __init__(
        self,
        delays=RECONNECT_DELAYS,
        jitter: float = RECONNECT_JITTER,
        stable_seconds: float = STABLE_ONLINE_SECONDS,
        *,
        clock=time.monotonic,
        random_source=random.random,
    ) -> None:
        if not delays:
            raise ValueError("delays must not be empty")
        if not 0 <= jitter < 1:
            raise ValueError("jitter must be within [0, 1)")
        self._delays = tuple(delays)
        self._jitter = jitter
        self._stable_seconds = stable_seconds
        self._clock = clock
        self._random = random_source
        self.attempts = 0
        self._online_since: float | None = None

    @property
    def exhausted(self) -> bool:
        return self.attempts >= len(self._delays)

    def next_delay(self) -> float | None:
        """Consume one attempt and return its jittered delay, or None if spent."""
        if self.exhausted:
            return None
        base = self._delays[self.attempts]
        self.attempts += 1
        # Symmetric +/- jitter so a fleet does not reconnect in lockstep.
        return base * (1 + (self._random() * 2 - 1) * self._jitter)

    def note_online(self) -> None:
        self._online_since = self._clock()

    def note_offline(self) -> None:
        """Refresh the budget only after a long enough stable period online."""
        if (
            self._online_since is not None
            and self._clock() - self._online_since >= self._stable_seconds
        ):
            self.attempts = 0
        self._online_since = None

    def reset(self) -> None:
        self.attempts = 0
        self._online_since = None


class OutgoingHistory:
    """Outgoing DMs and their monotonic outcomes, preserved across reconnects."""

    def __init__(self, max_records: int = MAX_OUTGOING_HISTORY) -> None:
        if max_records < 1:
            raise ValueError("max_records must be at least 1")
        self._lock = threading.Lock()
        self._records: dict[str, dict] = {}
        self._numbers: dict[int, str] = {}
        self._counter = 0
        self._max_records = max_records

    def add(self, msg: dict) -> dict | None:
        """Record a DM before it is written; a very fast receipt may race it."""
        with self._lock:
            if msg["id"] in self._records:
                return None
            self._counter += 1
            record = {**msg, "outcome": "PENDING", "number": self._counter}
            self._records[msg["id"]] = record
            self._numbers[self._counter] = msg["id"]
            self._evict_locked()
            return record

    def _evict_locked(self) -> None:
        """Bound the history without discarding what the user might retry.

        A plain capped deque would be wrong twice over. ``.retry <n>`` resolves
        a *number* to a record, so evicting by insertion order silently
        renumbers nothing but does delete the target of a number the user is
        still being shown; and the records most worth keeping are exactly the
        ones a naive cap drops first — a FAILED or UNKNOWN message the user is
        about to retry is older than the successful traffic that displaced it.

        So eviction is by *outcome* first: settled records (DELIVERED, READ)
        carry no outstanding action and go first, oldest first. Retryable and
        in-flight records are only evicted once nothing settled remains, which
        keeps the cap honest without quietly removing the retry the user was
        told they could perform. Numbers are never reused.
        """
        excess = len(self._records) - self._max_records
        if excess <= 0:
            return
        settled = [
            record for record in self._records.values()
            if record["outcome"] not in RETRYABLE_OUTCOMES
            and record["outcome"] not in NONTERMINAL_OUTCOMES
        ]
        others = [
            record for record in self._records.values()
            if record not in settled
        ]
        for record in (sorted(settled, key=lambda r: r["number"])
                       + sorted(others, key=lambda r: r["number"]))[:excess]:
            self._records.pop(record["id"], None)
            self._numbers.pop(record["number"], None)

    def discard(self, msg_id: str) -> None:
        with self._lock:
            record = self._records.pop(msg_id, None)
            if record is not None:
                self._numbers.pop(record["number"], None)

    def get(self, msg_id: str) -> dict | None:
        with self._lock:
            record = self._records.get(msg_id)
            return dict(record) if record else None

    def by_number(self, number: int) -> dict | None:
        with self._lock:
            msg_id = self._numbers.get(number)
            record = self._records.get(msg_id) if msg_id else None
            return dict(record) if record else None

    def apply(self, msg_id: str, outcome: str) -> tuple[dict | None, str | None]:
        """Apply a monotonic transition; return the record and its prior state."""
        with self._lock:
            record = self._records.get(msg_id)
            if record is None:
                return None, None
            previous = record["outcome"]
            if outcome not in _OUTCOME_TRANSITIONS[previous]:
                return dict(record), None
            record["outcome"] = outcome
            return dict(record), previous

    def mark_unknown(self) -> list[dict]:
        """A lost connection makes every in-flight DM indeterminate."""
        with self._lock:
            changed = []
            for record in self._records.values():
                if record["outcome"] in NONTERMINAL_OUTCOMES:
                    record["outcome"] = "UNKNOWN"
                    changed.append(dict(record))
            return changed


class ClientSession:
    """One connection generation: socket, receiver, identity, roster, sequence."""

    def __init__(
        self, sock: socket.socket, history: OutgoingHistory | None = None
    ) -> None:
        self.sock = sock
        self.history = history if history is not None else OutgoingHistory()
        self.stop_event = threading.Event()
        self.auth_complete = threading.Event()
        self.authenticated = threading.Event()
        self.auth_error: str | None = None
        self.auth_code: str | None = None
        self.identity: str | None = None
        self.exited = False
        # A reconnect is a new physical connection, so sequencing restarts.
        self._expected_server_seq = 1

        # TCP frames must not interleave when the receiver sends ACK_READ or
        # PONG at the same instant that the controller sends a command.
        self._send_lock = threading.Lock()

        # Every access to display/roster state uses the same lock.  Keeping
        # this separate from the send lock avoids holding state while I/O may
        # block.
        self._state_lock = threading.Lock()
        self._clients: list[str] = []
        self._counter = 0
        self._last_seen: dict[int, dict] = {}
        self._messages: dict[str, dict] = {}

    def send(self, msg: dict) -> None:
        """Encode and serialize every socket write for this connection."""
        outgoing_id = msg.get("id") if msg.get("type") == "DM" else None
        added = None
        if outgoing_id is not None:
            # Record before sendall: a very fast receipt may arrive on the
            # receiver immediately after the bytes reach the server.
            added = self.history.add(msg)
        try:
            frame = encode_frame(validate_client_message(msg))
            with self._send_lock:
                self.sock.sendall(frame)
        except (OSError, ProtocolError):
            if added is not None:
                self.history.discard(outgoing_id)
            self.stop_event.set()
            raise

    def command_context(self) -> dict[int, dict]:
        """Return a stable reply-number snapshot for the pure parser."""
        with self._state_lock:
            return {number: dict(ref) for number, ref in self._last_seen.items()}

    def roster(self) -> list[str]:
        with self._state_lock:
            return list(self._clients)

    def show_roster(self) -> None:
        _print_safe("* online: " + ", ".join(
            _sanitize_terminal_text(client_id) for client_id in self.roster()
        ))

    def receive_loop(self) -> None:
        """Decode server frames until shutdown, reporting failures cleanly."""
        decoder = FrameDecoder()
        try:
            while not self.stop_event.is_set():
                data = self.sock.recv(4096)
                if not data:
                    print("\n[connection closed by server]")
                    break
                for raw in decoder.feed(data):
                    message = validate_server_message(raw)
                    if message["server_seq"] != self._expected_server_seq:
                        raise ProtocolError(
                            "server sequence gap: expected "
                            f"{self._expected_server_seq}, got {message['server_seq']}"
                        )
                    self._expected_server_seq += 1
                    self.display(message)
        except ProtocolError as exc:
            # Malformed server data is a connection-level failure, not a
            # reason to dump a background-thread traceback on the terminal.
            _print_safe(f"\n[protocol error: {_sanitize_terminal_text(exc)}]")
            self.auth_code = "PROTOCOL"
        except OSError as exc:
            if not self.stop_event.is_set():
                _print_safe(f"\n[connection lost: {_sanitize_terminal_text(exc)}]")
        finally:
            # Wakes the command controller even when no one types another
            # console line after the receive side dies.
            self.stop_event.set()
            # Also release the controller immediately if the peer disappears or
            # sends malformed data during authentication.
            self.auth_complete.set()

    def display(self, msg: dict) -> None:
        """Render a validated server message and maintain message context."""
        message_type = msg["type"]
        if message_type == "AUTH_SUCCESS":
            self.identity = msg["id"]
            _print_safe(f"* you are {_sanitize_terminal_text(msg['id'])}")
            self.authenticated.set()
            self.auth_complete.set()
        elif message_type == "AUTH_FAILED":
            self.auth_error = msg["detail"]
            self.auth_code = msg["code"]
            _print_safe(f"! {_sanitize_terminal_text(msg['code'])}: "
                  f"{_sanitize_terminal_text(msg['detail'])}")
            self.auth_complete.set()
            self.stop_event.set()
        elif message_type == "CLIENT_LIST":
            with self._state_lock:
                self._clients[:] = msg["clients"]
            _print_safe("* online: " + ", ".join(
                _sanitize_terminal_text(client_id)
                for client_id in msg["clients"]
            ))
        elif message_type == "DM":
            with self._state_lock:
                self._counter += 1
                number = self._counter
                original = self._messages.get(msg["reply_to"])
                self._last_seen[number] = {
                    "msg_id": msg["id"],
                    "from": msg["from"],
                }
                self._messages[msg["id"]] = dict(msg)
            if original is None and msg["reply_to"]:
                original = self.history.get(msg["reply_to"])

            if msg["reply_to"]:
                if original is None:
                    _print_safe("    > [original missing: "
                          f"{_sanitize_terminal_text(msg['reply_to'])}]")
                else:
                    original_sender = original.get("from")
                    author = (
                        "you"
                        if original_sender in (None, self.identity)
                        else original_sender
                    )
                    _print_safe(f"    > {_sanitize_terminal_text(author)}: "
                          f"{_sanitize_terminal_text(original['body'])}")
            _print_safe(f"[{number}] {_sanitize_terminal_text(msg['from'])}: "
                  f"{_sanitize_terminal_text(msg['body'])}")

            # Displaying the DM is the definition of "read" in this terminal
            # client.  The same locked helper used by commands sends its ACK.
            self.send(make_ack_read_request(msg["id"]))
        elif message_type == "DM_OUTCOME":
            self._display_outcome(msg)
        elif message_type == "PING":
            # Answered on the receiver thread so liveness never depends on the
            # user typing a command.
            self.send(make_pong_response(msg["ping_id"]))
        elif message_type == "ERROR":
            _print_safe(f"! {_sanitize_terminal_text(msg['code'])}: "
                  f"{_sanitize_terminal_text(msg['detail'])}")
            self.auth_code = msg["code"]
            if not self.authenticated.is_set():
                self.auth_error = msg["detail"]
                self.auth_complete.set()
                self.stop_event.set()
            elif msg["fatal"]:
                self.stop_event.set()

    def _display_outcome(self, msg: dict) -> None:
        outcome = msg["outcome"]
        record, previous = self.history.apply(msg["msg_id"], outcome)
        if record is not None and previous is None:
            # Rejected transition: either a downgrade or a duplicate rejection
            # of a message that already reached a later state.
            if (
                outcome == "FAILED"
                and msg["code"] == "DUPLICATE_MESSAGE_ID"
                and record["outcome"] != "PENDING"
            ):
                _print_safe(
                    "    [!] duplicate attempt rejected "
                    f"({_sanitize_terminal_text(msg['code'])}: "
                    f"{_sanitize_terminal_text(msg['detail'])}; message "
                    f"{_sanitize_terminal_text(msg['msg_id'])} remains "
                    f"{record['outcome'].lower()})"
                )
            return
        if outcome == "ACCEPTED":
            receipt = "[...] accepted"
        elif outcome == "DELIVERED":
            receipt = f"[{_receipt_marker(1)}] delivered"
        elif outcome == "READ":
            receipt = f"[{_receipt_marker(2)}] read"
        else:
            receipt = (f"[!] failed ({_sanitize_terminal_text(msg['code'])}: "
                       f"{_sanitize_terminal_text(msg['detail'])})")
        msg_id = _sanitize_terminal_text(msg["msg_id"])
        if record is None:
            _print_safe(f"    {receipt} (message {msg_id})")
        else:
            suffix = (
                f" — .retry {record['number']}"
                if outcome in RETRYABLE_OUTCOMES
                else ""
            )
            _print_safe(f"    {receipt} (message {msg_id} -> "
                           f"{_sanitize_terminal_text(record['to'])}: "
                           f"{_sanitize_terminal_text(record['body'])}){suffix}")


def _read_input(lines: queue.Queue[str], stop_event: threading.Event) -> None:
    """Read blocking console input on a daemon so shutdown stays portable."""
    while not stop_event.is_set():
        try:
            line = input()
        except EOFError:
            lines.put(".exit")
            return
        lines.put(line)
        if line.strip() == ".exit":
            return


class InsecurePeerError(OSError):
    """A plaintext connection resolved to a peer that is not loopback."""


def _connect(
    host: str,
    port: int,
    use_tls: bool,
    cafile: str,
    *,
    require_loopback_peer: bool = False,
) -> socket.socket:
    """Connect with a finite setup timeout, then restore chat blocking mode."""
    ctx = None
    if use_tls:
        import ssl
        ctx = ssl.create_default_context(cafile=cafile)

    sock = socket.create_connection((host, port), timeout=CONNECT_TIMEOUT)
    try:
        # Mirror of the server's post-bind check, and the more dangerous half:
        # the server's TOCTOU exposes a service, this one would send a password
        # in clear to a host the user believed was loopback. DNS can move
        # between the argument check in main() and this connect, so re-check
        # the peer we actually reached — and do it here, so the abort happens
        # before any caller can write the AUTH frame.
        if require_loopback_peer:
            peer = sock.getpeername()[0]
            if not is_loopback_address(peer):
                raise InsecurePeerError(
                    f"refusing plaintext: {host} resolved to non-loopback peer "
                    f"{peer}"
                )
        if ctx is not None:
            sock = ctx.wrap_socket(sock, server_hostname=host)
        sock.settimeout(None)
        return sock
    except BaseException:
        sock.close()
        raise


class ClientController:
    """The process: credentials, one input thread, backoff, outgoing history."""

    def __init__(
        self,
        host: str,
        port: int,
        username: str,
        password: str,
        *,
        use_tls: bool = True,
        cafile: str = "certs/dev.crt",
        reconnect: bool = True,
        require_loopback_peer: bool = False,
        policy: ReconnectPolicy | None = None,
        history: OutgoingHistory | None = None,
        connect=_connect,
    ) -> None:
        self.host = host
        self.port = port
        self.username = username
        # Credentials live only in process memory, and only while reconnect can
        # still need them. Python cannot promise secure erasure of the original
        # string object; dropping the reference is the best available step.
        self._password: str | None = password
        self.use_tls = use_tls
        self.cafile = cafile
        self.reconnect = reconnect
        # Re-checked on every generation: a reconnect is a fresh resolution.
        self.require_loopback_peer = require_loopback_peer
        self.policy = policy or ReconnectPolicy()
        self.history = history or OutgoingHistory()
        self._connect = connect
        self.lines: queue.Queue[str] = queue.Queue()
        self.shutdown = threading.Event()
        self.session: ClientSession | None = None
        self._input_thread: threading.Thread | None = None
        self.generations = 0
        self.protocol_failures = 0

    # -- credentials -------------------------------------------------------

    def forget_credentials(self) -> None:
        self._password = None

    # -- input -------------------------------------------------------------

    def start_input(self) -> None:
        """Start the one blocking reader; reconnects must not add another."""
        if self._input_thread is not None:
            return
        self._input_thread = threading.Thread(
            target=_read_input,
            args=(self.lines, self.shutdown),
            daemon=True,
        )
        self._input_thread.start()

    # -- process loop ------------------------------------------------------

    def run(self) -> None:
        self.start_input()
        while not self.shutdown.is_set():
            if not self._run_generation():
                break
            if not self.reconnect or self.shutdown.is_set():
                break
            if not self._wait_to_reconnect():
                break
        self.forget_credentials()

    def _run_generation(self) -> bool:
        """Run one connection; return whether a reconnect should be attempted."""
        if self._password is None:
            return False
        self.generations += 1
        try:
            sock = self._connect(
                self.host, self.port, self.use_tls, self.cafile,
                require_loopback_peer=self.require_loopback_peer,
            )
        except InsecurePeerError as exc:
            _print_safe(f"! {_sanitize_terminal_text(exc)}")
            return False          # retrying cannot make the peer loopback
        except (OSError, ProtocolError) as exc:
            _print_safe(f"! connection error: {_sanitize_terminal_text(exc)}")
            return self.reconnect

        session = ClientSession(sock, self.history)
        self.session = session
        receiver = threading.Thread(target=session.receive_loop, daemon=True)
        try:
            # AUTH is written BEFORE the receiver starts, so no thread can be
            # inside a read on this SSL object while the write is in flight —
            # the post-handshake window is exactly when TLS 1.3 session
            # tickets arrive, and a concurrent read/write overlap there is
            # what silently lost AUTH frames in the E2E harness. The server's
            # AUTH_SUCCESS simply waits in the kernel buffer until the
            # receiver starts a moment later; nothing is lost by ordering it
            # this way, and the client's pre-auth I/O becomes single-threaded,
            # matching the server's.
            session.send(make_auth_request(self.username, self._password))
            receiver.start()
            if not session.auth_complete.wait(CONNECT_TIMEOUT):
                raise ProtocolError("authentication timed out")
            if not session.authenticated.is_set():
                return self._auth_failure_is_retryable(session)
            # Only consecutive violations are held against a server. Note that
            # this does not refresh the reconnect budget: see note_offline().
            self.protocol_failures = 0
            self.policy.note_online()
            self._run_commands(session)
        except (OSError, ProtocolError) as exc:
            _print_safe(f"! connection error: {_sanitize_terminal_text(exc)}")
        finally:
            session.stop_event.set()
            self._shutdown_socket(sock)
            # The receiver never starts if the AUTH write itself fails, and
            # joining an unstarted thread raises.
            if receiver.ident is not None:
                receiver.join(1)
            self.policy.note_offline()
            self._mark_in_flight_unknown()
            self.session = None
        if session.exited or self.shutdown.is_set():
            return False
        if session.auth_code in FATAL_ERROR_CODES:
            return False
        if session.auth_code == "PROTOCOL":
            return self._protocol_violation_is_retryable()
        return self.reconnect

    def _auth_failure_is_retryable(self, session: ClientSession) -> bool:
        if session.auth_code in FATAL_ERROR_CODES:
            print("! not retrying: these credentials will not be accepted")
            return False
        if session.auth_code == "PROTOCOL":
            return self._protocol_violation_is_retryable()
        # Pre-auth connection loss, AUTH_TIMEOUT and SERVER_FULL are all worth
        # a fresh connection.
        return self.reconnect

    def _protocol_violation_is_retryable(self) -> bool:
        """Give a misbehaving server bounded chances, before and after auth."""
        self.protocol_failures += 1
        if self.protocol_failures >= MAX_PROTOCOL_FAILURES:
            print("! not retrying: the server repeatedly violated the protocol")
            return False
        return self.reconnect

    def _mark_in_flight_unknown(self) -> None:
        for record in self.history.mark_unknown():
            _print_safe(
                f"    [?] unknown (message {_sanitize_terminal_text(record['id'])}"
                f" -> {_sanitize_terminal_text(record['to'])}: "
                f"{_sanitize_terminal_text(record['body'])}) — outcome lost "
                f"with the connection; .retry {record['number']} sends a new "
                "message"
            )

    @staticmethod
    def _shutdown_socket(sock: socket.socket) -> None:
        # shutdown releases a receiver blocked in recv; close releases the
        # descriptor deterministically on every exit path.
        try:
            sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        sock.close()

    def _wait_to_reconnect(self) -> bool:
        """Back off, or wait for a manual .reconnect once the budget is spent."""
        delay = self.policy.next_delay()
        if delay is None:
            print(f"! gave up after {MAX_RECONNECT_ATTEMPTS} attempts — "
                  "type .reconnect to try again, or .exit to quit")
            return self._await_manual_reconnect()
        print(f"* reconnecting in {delay:.1f}s "
              f"(attempt {self.policy.attempts}/{MAX_RECONNECT_ATTEMPTS})")
        return not self.shutdown.wait(delay)

    def _await_manual_reconnect(self) -> bool:
        while not self.shutdown.is_set():
            try:
                line = self.lines.get(timeout=0.1)
            except queue.Empty:
                continue
            stripped = line.strip()
            if stripped == ".exit":
                return False
            if stripped == ".reconnect":
                self.policy.reset()
                return True
            print("! offline — type .reconnect to try again, or .exit to quit")
        return False

    # -- per-connection command loop ---------------------------------------

    def _run_commands(self, session: ClientSession) -> None:
        # A short timed queue wait lets receiver EOF/errors stop this loop;
        # unlike input(), Queue.get(timeout=...) is portable across platforms.
        while not session.stop_event.is_set() and not self.shutdown.is_set():
            try:
                line = self.lines.get(timeout=0.1)
            except queue.Empty:
                continue
            if session.identity is None:
                raise ProtocolError("cannot send commands before authentication")
            command = parse_command(
                line, session.command_context(), session.identity
            )
            if command["type"] == "_local":
                self._run_local(command, session)
                if self.shutdown.is_set():
                    return
                continue
            if command["type"] == "DM" and not self._recipient_is_current(
                command["to"], session
            ):
                continue
            session.send(command)
            if command["type"] == "EXIT":
                session.exited = True
                self.shutdown.set()
                return

    def _recipient_is_current(self, to: str, session: ClientSession) -> bool:
        """Refuse to address a peer id that is not in *this* roster.

        Peer ids are connection-scoped. A command typed during backoff is
        queued and executes against the *next* generation, where the old
        ``username#NNNN`` may belong to nobody — or to somebody else. Sending
        anyway is a confidentiality failure, not a usability wrinkle, so `.msg`
        and `.reply` get the same guard `.retry` already had. The browser is
        unaffected because it disables composing while disconnected; this is
        the terminal's equivalent.
        """
        if to in session.roster():
            return True
        _print_safe(
            f"! {_sanitize_terminal_text(to)} is not connected now — that id "
            "was from an earlier connection and may belong to someone else. "
            "Use .list and address a current client."
        )
        return False

    def _run_local(self, command: dict, session: ClientSession) -> None:
        action = command["action"]
        if action == "list":
            session.show_roster()
        elif action == "reconnect":
            print("* already connected")
        elif action == "retry":
            self._retry(command["number"], session)
        else:
            print(f"! {command['detail']}")

    def _retry(self, number: int, session: ClientSession) -> None:
        """Resend one failed/unknown message under a brand new id."""
        record = self.history.by_number(number)
        if record is None:
            print(f"! no outgoing message [{number}]")
            return
        if record["outcome"] not in RETRYABLE_OUTCOMES:
            print(f"! message [{number}] is {record['outcome'].lower()}; "
                  "only failed or unknown messages can be retried")
            return
        if record["to"] not in session.roster():
            # Recipient ids are connection-scoped: after a reconnect the old id
            # may belong to nobody, or worse, to somebody else.
            _print_safe(f"! {_sanitize_terminal_text(record['to'])} is not connected "
                  f"now — resend with: .msg <id> "
                  f"{_sanitize_terminal_text(record['body'])}")
            return
        # A retry is a new message, never a duplicate of the original id.
        session.send(make_dm_request(record["to"], record["body"]))


def main() -> None:
    parser = argparse.ArgumentParser(description="Relay chat client")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=12000)
    parser.add_argument("--username", default=None)
    parser.add_argument(
        "--insecure",
        action="store_true",
        help="disable TLS for isolated development only",
    )
    parser.add_argument("--cafile", default="certs/dev.crt")
    parser.add_argument(
        "--dangerously-allow-insecure-remote",
        action="store_true",
        help="permit plaintext to a remote host. Requires --insecure. Your "
             "password and every message will cross the network in the clear.",
    )
    parser.add_argument(
        "--no-reconnect",
        action="store_true",
        help="exit on connection loss instead of backing off and retrying",
    )
    args = parser.parse_args()

    if args.dangerously_allow_insecure_remote and not args.insecure:
        parser.error(
            "--dangerously-allow-insecure-remote requires --insecure; it has "
            "no meaning for a TLS connection"
        )
    if args.insecure and not args.dangerously_allow_insecure_remote:
        if not is_loopback_host(args.host, args.port):
            parser.error(
                "refusing to send your password in plaintext to a non-loopback "
                f"host ({describe_binding(args.host, args.port)}). Drop "
                "--insecure to use TLS, or pass "
                "--dangerously-allow-insecure-remote if you truly intend it."
            )
    if args.insecure and args.dangerously_allow_insecure_remote:
        print("! INSECURE: no TLS, remote host — your password and every "
              "message will cross the network in plaintext")

    controller = None
    try:
        username = args.username or input("username: ").strip()
        password = getpass.getpass("password: ")
        controller = ClientController(
            args.host,
            args.port,
            username,
            password,
            use_tls=not args.insecure,
            cafile=args.cafile,
            reconnect=not args.no_reconnect,
            require_loopback_peer=(
                args.insecure and not args.dangerously_allow_insecure_remote
            ),
        )
        password = ""
        controller.run()
    except KeyboardInterrupt:
        # Ctrl-C is an ordinary terminal shutdown, even while the input daemon
        # owns the blocking read.
        if controller is not None:
            controller.shutdown.set()
            session = controller.session
            if session is not None and not session.stop_event.is_set():
                try:
                    session.send(make_exit_request())
                except (OSError, ProtocolError):
                    pass
    finally:
        if controller is not None:
            controller.shutdown.set()
            controller.forget_credentials()


if __name__ == "__main__":
    main()
