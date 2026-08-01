"""TCP transport: accept loop and one receive thread per client."""
import errno
import socket
import threading
import time

from relay.heartbeat import DEFAULT_WRITE_DEADLINE, set_write_deadline
from relay.netaddr import address_family, bound_address, is_loopback_address
from relay.protocol import (
    CODE_PROTOCOL,
    CODE_UNSUPPORTED_VERSION,
    FrameDecoder,
    ProtocolError,
    UnsupportedVersionError,
    encode_frame,
    make_correlated_error,
    validate_client_message,
)
from relay.registry import ClientSession
from relay.router import Router


TLS_HANDSHAKE_TIMEOUT = 5


class TCPSession(ClientSession):
    def __init__(
        self,
        sock: socket.socket,
        *,
        connected_at_monotonic: float | None = None,
    ) -> None:
        super().__init__("tcp")
        if connected_at_monotonic is not None:
            self.connected_at_monotonic = connected_at_monotonic
            self.last_inbound_monotonic = connected_at_monotonic
        self._sock = sock
        try:
            host, port = sock.getpeername()[:2]
            self.peer = f"{host}:{port}"
        except OSError:
            self.peer = None

    def _send_wire(self, message: dict) -> None:
        self._sock.sendall(encode_frame(message))

    def _close_wire(self) -> None:
        try:
            self._sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        self._sock.close()


def _client_loop(
    sock: socket.socket,
    router: Router,
    connected_at_monotonic: float | None = None,
) -> None:
    session = TCPSession(
        sock,
        connected_at_monotonic=connected_at_monotonic,
    )
    router.note_connection_opened(session)
    decoder = FrameDecoder()
    failed_message = None
    try:
        while not session.closed_event.is_set():
            if session.authenticated_event.is_set():
                sock.settimeout(None)
            else:
                remaining = router.auth_time_remaining(session)
                if remaining <= 0:
                    router.expire_auth(session)
                    break
                sock.settimeout(remaining)
            try:
                data = sock.recv(4096)
            except socket.timeout:
                if not session.authenticated_event.is_set():
                    router.expire_auth(session)
                    break
                continue
            if not data:
                break
            session.note_inbound()
            for message in decoder.feed(data):
                failed_message = message
                router.handle(session, validate_client_message(message))
                failed_message = None
                if session.closed_event.is_set():
                    break
    except (UnsupportedVersionError, ProtocolError) as exc:
        code = (
            CODE_UNSUPPORTED_VERSION
            if isinstance(exc, UnsupportedVersionError)
            else CODE_PROTOCOL
        )
        # Handled entirely in the transport, so the router never sees it —
        # report it explicitly or the most common protocol failure would be
        # invisible on the dashboard.
        router.note_protocol_error(session, code, str(exc))
        try:
            session.send_server(make_correlated_error(
                failed_message,
                code,
                str(exc),
                fatal=True,
            ))
        except (OSError, ProtocolError):
            pass
    except OSError:
        pass
    finally:
        router.disconnect(session)
        # Unauthenticated/protocol-failing sessions aren't registry-owned.
        try:
            session.close()
        except OSError:
            pass


def _client_worker(
    sock: socket.socket,
    router: Router,
    ssl_context,
    connected_at_monotonic: float,
    write_deadline: float = DEFAULT_WRITE_DEADLINE,
) -> None:
    # Bound every blocking write for this connection before any thread can
    # write to it. Set on the raw socket so the option is already in force
    # during the TLS handshake, and it survives ssl wrapping (same fd).
    try:
        set_write_deadline(sock, write_deadline)
    except OSError:
        # A platform without SO_SNDTIMEO cannot promise a write bound; refuse
        # the connection rather than silently accepting an unreapable session.
        sock.close()
        raise
    if ssl_context is not None:
        try:
            auth_remaining = (
                connected_at_monotonic
                + router.auth_timeout
                - time.monotonic()
            )
            if auth_remaining <= 0:
                sock.close()
                return
            sock.settimeout(min(TLS_HANDSHAKE_TIMEOUT, auth_remaining))
            sock = ssl_context.wrap_socket(sock, server_side=True)
            sock.settimeout(None)
        except OSError:
            sock.close()
            return
    _client_loop(sock, router, connected_at_monotonic)


def serve_tcp(host: str, port: int, router: Router,
              ssl_context=None, ready: threading.Event | None = None,
              stop: threading.Event | None = None,
              write_deadline: float = DEFAULT_WRITE_DEADLINE,
              require_loopback: bool = False,
              on_bound=None) -> None:
    """Run a blocking thread-per-client listener."""
    listener = socket.socket(
        address_family(host, port), socket.SOCK_STREAM
    )
    try:
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind((host, port))
        # Check the address actually bound, not only the string the caller
        # passed: DNS can move between the argument check and the bind, and the
        # post-bind address is the honest thing to gate plaintext on.
        if require_loopback and not is_loopback_address(bound_address(listener)):
            raise RuntimeError(
                "refusing to serve plaintext on non-loopback address "
                f"{bound_address(listener)}"
            )
        if on_bound is not None:
            # Called with the address actually bound, after the loopback
            # re-check above, so a caller can gate dangerous features on the
            # real binding rather than on the string it asked for.
            on_bound(bound_address(listener))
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
            accepted_at = time.monotonic()
            print(f"[tcp] connection from {addr[0]}:{addr[1]}")
            threading.Thread(
                target=_client_worker,
                args=(conn, router, ssl_context, accepted_at, write_deadline),
                daemon=True,
            ).start()
    finally:
        listener.close()
