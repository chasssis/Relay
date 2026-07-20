"""WebSocket transport for browser clients.

Uses the websockets library's *sync* (threaded) server so the whole
app keeps one concurrency model — threads — instead of mixing in
asyncio. Each WS text message carries one JSON protocol message; the
WS layer already does frame delimiting, so no length prefix here.
"""
import json
import logging
import threading

from websockets.exceptions import ConnectionClosed
from websockets.sync.server import serve

from relay.protocol import MAX_FRAME, ProtocolError, validate
from relay.registry import ClientSession
from relay.router import Router


logger = logging.getLogger(__name__)


class WSSession(ClientSession):
    def __init__(self, conn) -> None:
        super().__init__()
        self._conn = conn
        self._send_lock = threading.Lock()
        remote = getattr(conn, "remote_address", None)
        if isinstance(remote, tuple) and len(remote) >= 2:
            self.peer = f"{remote[0]}:{remote[1]}"

    def send(self, msg: dict) -> None:
        with self._send_lock:
            self._conn.send(json.dumps(msg))

    def close(self) -> None:
        try:
            self._conn.close()
        except Exception:
            pass


def serve_ws(host: str, port: int, router: Router,
             ssl_context=None, ready: threading.Event | None = None,
             stop: threading.Event | None = None,
             origins: list[str | None] | None = None) -> None:
    """Blocking WebSocket accept loop (thread per connection internally)."""

    def handler(conn) -> None:
        session = WSSession(conn)
        try:
            for raw in conn:                      # iterates incoming messages
                try:
                    if not isinstance(raw, str):
                        raise ProtocolError("WebSocket messages must be text")
                    msg = validate(json.loads(raw))
                except (json.JSONDecodeError, ProtocolError, RecursionError) as e:
                    session.send({"type": "ERROR", "code": "PROTOCOL",
                                  "detail": str(e)})
                    continue
                router.handle(session, msg)
        except ConnectionClosed:
            pass
        except Exception:
            logger.exception("unexpected WebSocket handler failure")
            raise
        finally:
            router.disconnect(session)

    with serve(handler, host, port, ssl=ssl_context, origins=origins,
               max_size=MAX_FRAME) as server:
        bound_port = server.socket.getsockname()[1]
        if ready is not None:
            ready.port = bound_port
            ready.set()
        if stop is not None:
            def stop_server() -> None:
                stop.wait()
                server.shutdown()

            threading.Thread(target=stop_server, daemon=True).start()
        print(f"[ws] listening on {host}:{bound_port}"
              f"{' (WSS)' if ssl_context else ''}")
        server.serve_forever()
