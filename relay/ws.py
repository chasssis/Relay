"""Threaded WebSocket transport for browser clients."""
import json
import logging
import threading

from websockets.exceptions import ConnectionClosed
from websockets.sync.server import serve

from relay.heartbeat import DEFAULT_WRITE_DEADLINE, set_write_deadline
from relay.netaddr import address_family, bound_address, is_loopback_address
from relay.protocol import (
    CODE_PROTOCOL,
    CODE_UNSUPPORTED_VERSION,
    MAX_FRAME,
    ProtocolError,
    UnsupportedVersionError,
    make_correlated_error,
    validate_client_message,
)
from relay.registry import ClientSession
from relay.router import Router


logger = logging.getLogger(__name__)


class WSSession(ClientSession):
    def __init__(self, conn) -> None:
        super().__init__("ws")
        self._conn = conn
        remote = getattr(conn, "remote_address", None)
        if isinstance(remote, tuple) and len(remote) >= 2:
            self.peer = f"{remote[0]}:{remote[1]}"

    def _send_wire(self, message: dict) -> None:
        self._conn.send(json.dumps(message, separators=(",", ":")))

    def _close_wire(self) -> None:
        try:
            self._conn.close()
        except Exception:
            pass


def serve_ws(host: str, port: int, router: Router,
             ssl_context=None, ready: threading.Event | None = None,
             stop: threading.Event | None = None,
             origins: list[str | None] | None = None,
             write_deadline: float = DEFAULT_WRITE_DEADLINE,
             require_loopback: bool = False) -> None:
    """Blocking WebSocket accept loop (thread per connection internally)."""

    def handler(conn) -> None:
        # websockets' sync send() has no timeout parameter (>=12,<15), so the
        # bound goes on the underlying socket. A write that expires mid-frame
        # leaves the library's framing state broken: the peer has received half
        # a frame and no subsequent send on this connection can be coherent.
        # It must therefore be fatal and evict the session. Do NOT "improve"
        # this into a retry or a skip-and-continue — either one resumes a
        # broken frame and corrupts the stream for that client.
        set_write_deadline(conn.socket, write_deadline)
        session = WSSession(conn)
        router.note_connection_opened(session)

        def handle_raw(raw) -> bool:
            message = None
            session.note_inbound()
            try:
                if not isinstance(raw, str):
                    raise ProtocolError("WebSocket messages must be text")
                message = json.loads(raw)
                router.handle(session, validate_client_message(message))
            except (json.JSONDecodeError, RecursionError, ProtocolError) as exc:
                incompatible = isinstance(exc, UnsupportedVersionError)
                code = CODE_UNSUPPORTED_VERSION if incompatible else CODE_PROTOCOL
                # Handled in the transport, so report it explicitly; the router
                # never sees this path.
                router.note_protocol_error(session, code, str(exc))
                try:
                    session.send_server(make_correlated_error(
                        message,
                        code,
                        str(exc),
                        fatal=incompatible,
                    ))
                except (OSError, ProtocolError):
                    return False
                if incompatible:
                    return False
            return not session.closed_event.is_set()

        try:
            while (
                not session.authenticated_event.is_set()
                and not session.closed_event.is_set()
            ):
                remaining = router.auth_time_remaining(session)
                if remaining <= 0:
                    router.expire_auth(session)
                    return
                try:
                    raw = conn.recv(timeout=remaining)
                except TimeoutError:
                    router.expire_auth(session)
                    return
                if not handle_raw(raw):
                    return

            for raw in conn:
                if not handle_raw(raw):
                    return
        except ConnectionClosed:
            pass
        except Exception:
            logger.exception("unexpected WebSocket handler failure")
            raise
        finally:
            router.disconnect(session)
            session.close()

    with serve(handler, host, port, ssl=ssl_context, origins=origins,
               max_size=MAX_FRAME,
               family=address_family(host, port)) as server:
        if require_loopback and not is_loopback_address(bound_address(server.socket)):
            raise RuntimeError(
                "refusing to serve plaintext WebSocket on non-loopback address "
                f"{bound_address(server.socket)}"
            )
        bound_port = server.socket.getsockname()[1]
        if stop is not None:
            def stop_server() -> None:
                stop.wait()
                server.shutdown()

            threading.Thread(target=stop_server, daemon=True).start()
        # Signalled only once every thread this listener owns exists. Setting
        # it earlier let a caller resume while the stop-watcher was still being
        # created, so "ready" did not mean ready — which is how a thread-leak
        # check saw the watcher appear out of nowhere and blamed the wrong test.
        if ready is not None:
            ready.port = bound_port
            ready.set()
        print(f"[ws] listening on {host}:{bound_port}"
              f"{' (WSS)' if ssl_context else ''}")
        server.serve_forever()
