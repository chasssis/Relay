"""Relay terminal messaging client.

Usage:
    python client.py [--host 127.0.0.1] [--port 12000]
                     [--username alice] [--insecure]

Commands:
    .list                 show connected clients
    .msg <id> <text>      send a directed message
    .reply <n> <text>     reply to received message number n
    .exit                 leave the chat

The receiver and command controller run concurrently.  ``ClientSession`` owns
all per-connection state so a second call to main() cannot inherit old message
numbers, reply references, or roster data.
"""
import argparse
import getpass
import queue
import socket
import sys
import threading

from relay.commands import parse_command
from relay.protocol import FrameDecoder, ProtocolError, encode_frame, validate

CONNECT_TIMEOUT = 5.0


def _receipt_marker(count: int) -> str:
    """Use ticks only when the active terminal can encode them."""
    ticks = "✓" * count
    encoding = getattr(sys.stdout, "encoding", None) or "utf-8"
    try:
        ticks.encode(encoding)
    except (LookupError, UnicodeEncodeError):
        return "+" * count
    return ticks


def _print_receipt(text: str) -> None:
    """Print receipt context without failing on a narrow console encoding."""
    encoding = getattr(sys.stdout, "encoding", None) or "utf-8"
    try:
        safe_text = text.encode(encoding).decode(encoding)
    except (LookupError, UnicodeEncodeError):
        try:
            safe_text = text.encode(encoding, errors="replace").decode(encoding)
        except LookupError:
            safe_text = text.encode("ascii", errors="replace").decode("ascii")
    print(safe_text)


class ClientSession:
    """Coordinate one socket, its receiver, and its terminal controller."""

    def __init__(self, sock: socket.socket) -> None:
        self.sock = sock
        self.stop_event = threading.Event()
        self.auth_complete = threading.Event()
        self.authenticated = threading.Event()
        self.auth_error: str | None = None
        self.identity: str | None = None

        # TCP frames must not interleave when the receiver sends ACK_READ at
        # the same instant that the controller sends a command.
        self._send_lock = threading.Lock()

        # Every access to display/history state uses the same lock.  Keeping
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
        if outgoing_id is not None:
            # Record before sendall: a very fast receipt may arrive on the
            # receiver immediately after the bytes reach the server.
            with self._state_lock:
                self._messages[outgoing_id] = dict(msg)
        try:
            frame = encode_frame(msg)
            with self._send_lock:
                self.sock.sendall(frame)
        except (OSError, ProtocolError):
            if outgoing_id is not None:
                with self._state_lock:
                    self._messages.pop(outgoing_id, None)
            self.stop_event.set()
            raise

    def command_context(self) -> dict[int, dict]:
        """Return a stable reply-number snapshot for the pure parser."""
        with self._state_lock:
            return {number: dict(ref) for number, ref in self._last_seen.items()}

    def show_roster(self) -> None:
        with self._state_lock:
            clients = list(self._clients)
        print(f"* online: {', '.join(clients)}")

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
                    self.display(validate(raw))
        except ProtocolError as exc:
            # Malformed server data is a connection-level failure, not a
            # reason to dump a background-thread traceback on the terminal.
            print(f"\n[protocol error: {exc}]")
        except OSError as exc:
            if not self.stop_event.is_set():
                print(f"\n[connection lost: {exc}]")
        finally:
            # Wakes the command controller even when no one types another
            # console line after the receive side dies.
            self.stop_event.set()
            # Also release main() immediately if the peer disappears or sends
            # malformed data during authentication.
            self.auth_complete.set()

    def display(self, msg: dict) -> None:
        """Render a validated server message and maintain message context."""
        message_type = msg["type"]
        if message_type == "AUTH_SUCCESS":
            self.identity = msg["id"]
            print(f"* you are {msg['id']}")
            self.authenticated.set()
            self.auth_complete.set()
        elif message_type == "AUTH_FAILED":
            self.auth_error = msg["detail"]
            print(f"! {msg['code']}: {msg['detail']}")
            self.auth_complete.set()
            self.stop_event.set()
        elif message_type == "CLIENT_LIST":
            with self._state_lock:
                self._clients[:] = msg["clients"]
            print(f"* online: {', '.join(msg['clients'])}")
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

            if msg["reply_to"]:
                if original is None:
                    print(f"    > [original missing: {msg['reply_to']}]")
                else:
                    author = (
                        "you"
                        if original["from"] == self.identity
                        else original["from"] or "you"
                    )
                    print(f"    > {author}: {original['body']}")
            print(f"[{number}] {msg['from']}: {msg['body']}")

            # Displaying the DM is the definition of "read" in this terminal
            # client.  The same locked helper used by commands sends its ACK.
            self.send({"type": "ACK_READ", "msg_id": msg["id"]})
        elif message_type in ("ACK_DELIVERED", "ACK_READ"):
            with self._state_lock:
                original = self._messages.get(msg["msg_id"])
            if message_type == "ACK_DELIVERED":
                receipt = f"[{_receipt_marker(1)}] delivered"
            else:
                receipt = f"[{_receipt_marker(2)}] read"
            if original is None:
                _print_receipt(f"    {receipt} (message {msg['msg_id']})")
            else:
                _print_receipt(f"    {receipt} (message {msg['msg_id']} -> "
                               f"{original['to']}: {original['body']})")
        elif message_type == "ERROR":
            print(f"! {msg['code']}: {msg['detail']}")
            if not self.authenticated.is_set():
                self.auth_error = msg["detail"]
                self.auth_complete.set()
                self.stop_event.set()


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


def _run_commands(session: ClientSession) -> None:
    lines: queue.Queue[str] = queue.Queue()
    threading.Thread(
        target=_read_input,
        args=(lines, session.stop_event),
        daemon=True,
    ).start()

    # A short timed queue wait lets receiver EOF/errors stop this controller;
    # unlike input(), Queue.get(timeout=...) is portable across platforms.
    while not session.stop_event.is_set():
        try:
            line = lines.get(timeout=0.1)
        except queue.Empty:
            continue

        if session.identity is None:
            raise ProtocolError("cannot send commands before authentication")
        command = parse_command(
            line, session.command_context(), session.identity
        )
        if command["type"] == "_local":
            if command["action"] == "list":
                session.show_roster()
            else:
                print(f"! {command['detail']}")
            continue
        session.send(command)
        if command["type"] == "EXIT":
            return


def _connect(host: str, port: int, use_tls: bool, cafile: str) -> socket.socket:
    """Connect with a finite setup timeout, then restore chat blocking mode."""
    ctx = None
    if use_tls:
        import ssl
        ctx = ssl.create_default_context(cafile=cafile)

    sock = socket.create_connection((host, port), timeout=CONNECT_TIMEOUT)
    try:
        if ctx is not None:
            sock = ctx.wrap_socket(sock, server_hostname=host)
        sock.settimeout(None)
        return sock
    except BaseException:
        sock.close()
        raise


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
    args = parser.parse_args()

    sock: socket.socket | None = None
    session: ClientSession | None = None
    try:
        username = args.username or input("username: ").strip()
        password = getpass.getpass("password: ")
        sock = _connect(args.host, args.port, not args.insecure, args.cafile)
        session = ClientSession(sock)
        receiver = threading.Thread(target=session.receive_loop, daemon=True)
        receiver.start()
        session.send({
            "type": "AUTH",
            "username": username,
            "password": password,
        })
        password = ""
        if not session.auth_complete.wait(CONNECT_TIMEOUT):
            raise ProtocolError("authentication timed out")
        if not session.authenticated.is_set():
            return
        _run_commands(session)
    except KeyboardInterrupt:
        # Ctrl-C is an ordinary terminal shutdown, even while the input daemon
        # owns the blocking read.
        if session is not None and not session.stop_event.is_set():
            try:
                session.send({"type": "EXIT"})
            except (OSError, ProtocolError):
                pass
    except (OSError, ProtocolError) as exc:
        print(f"! connection error: {exc}")
    finally:
        if session is not None:
            session.stop_event.set()
        if sock is not None:
            # shutdown releases a receiver blocked in recv; close releases the
            # descriptor deterministically on every exit path.
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            sock.close()


if __name__ == "__main__":
    main()
