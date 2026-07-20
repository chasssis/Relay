"""TCP transport: accept loop + per-client receive thread."""
import errno
import socket
import threading

from relay.protocol import FrameDecoder, ProtocolError, encode_frame, validate
from relay.registry import ClientSession
from relay.router import Router


TLS_HANDSHAKE_TIMEOUT = 5


class TCPSession(ClientSession):
    def __init__(self, sock: socket.socket) -> None:
        super().__init__()
        self._sock = sock
        self._send_lock = threading.Lock()
        try:
            host, port = sock.getpeername()[:2]
            self.peer = f"{host}:{port}"
        except OSError:
            self.peer = None

    def send(self, msg: dict) -> None:
        with self._send_lock:
            self._sock.sendall(encode_frame(msg))

    def close(self) -> None:
        try:
            self._sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        self._sock.close()


def _client_loop(sock: socket.socket, router: Router) -> None:
    session = TCPSession(sock)
    decoder = FrameDecoder()
    try:
        while True:
            data = sock.recv(4096)
            if not data:
                break
            for msg in decoder.feed(data):
                router.handle(session, validate(msg))
    except ProtocolError as exc:
        try:
            session.send({"type": "ERROR", "code": "PROTOCOL",
                          "detail": str(exc)})
        except OSError:
            pass
    except OSError:
        pass
    finally:
        router.disconnect(session)
        # Unjoined/protocol-failing sessions aren't owned by the registry, so
        # the transport remains responsible for closing the accepted socket.
        try:
            session.close()
        except OSError:
            pass


def _client_worker(sock: socket.socket, router: Router, ssl_context) -> None:
    if ssl_context is not None:
        try:
            sock.settimeout(TLS_HANDSHAKE_TIMEOUT)
            sock = ssl_context.wrap_socket(sock, server_side=True)
            sock.settimeout(None)
        except OSError:
            sock.close()
            return
    _client_loop(sock, router)


def serve_tcp(host: str, port: int, router: Router,
              ssl_context=None, ready: threading.Event | None = None,
              stop: threading.Event | None = None) -> None:
    """Run a blocking thread-per-client listener.

    ``stop`` is optional for API compatibility. When provided, setting it
    stops acceptance promptly, closes the listener, and lets its owner join
    this function's thread deterministically.
    """
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind((host, port))
        listener.listen()
        if stop is not None:
            listener.settimeout(0.1)
        if ready is not None:
            ready.port = listener.getsockname()[1]
            ready.set()
        print(f"[tcp] listening on {host}:{listener.getsockname()[1]}"
              f"{' (TLS)' if ssl_context else ''}")

        while stop is None or not stop.is_set():
            try:
                conn, addr = listener.accept()
            except socket.timeout:
                continue
            except OSError as exc:
                if stop is not None and stop.is_set():
                    break
                if exc.errno in (errno.EINTR, errno.EAGAIN, errno.EWOULDBLOCK):
                    continue
                print(f"[tcp] accept error: {exc}")
                break
            print(f"[tcp] connection from {addr[0]}:{addr[1]}")
            threading.Thread(
                target=_client_worker,
                args=(conn, router, ssl_context),
                daemon=True,
            ).start()
    finally:
        listener.close()
