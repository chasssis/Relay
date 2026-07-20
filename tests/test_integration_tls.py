"""TLS handshake + one message over the encrypted socket.

Skipped automatically if certs/dev.crt hasn't been generated —
selftest must stay runnable on a fresh clone with no openssl.
"""
import pathlib
import socket
import ssl
import threading
import time
import unittest
from unittest.mock import Mock

from relay.protocol import FrameDecoder, encode_frame
from relay.registry import ClientRegistry
from relay.router import Router
from relay.store import MessageStore
from relay.tcp import serve_tcp
from tests.helpers import AllowAllAuthenticator, auth_message

CERT = pathlib.Path("certs/dev.crt")
KEY = pathlib.Path("certs/dev.key")


def receive_auth_success(sock: socket.socket, timeout: float = 5.0) -> list[dict]:
    """Receive through AUTH_SUCCESS with an absolute deadline and explicit EOF."""
    deadline = time.monotonic() + timeout
    decoder = FrameDecoder()
    messages: list[dict] = []
    while not any(message["type"] == "AUTH_SUCCESS" for message in messages):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("timed out waiting for AUTH_SUCCESS")
        sock.settimeout(remaining)
        try:
            data = sock.recv(4096)
        except socket.timeout as exc:
            raise TimeoutError("timed out waiting for AUTH_SUCCESS") from exc
        if not data:
            raise EOFError("connection closed before AUTH_SUCCESS")
        messages.extend(decoder.feed(data))
    return messages


class TestTLSReceive(unittest.TestCase):
    def test_eof_before_assignment_fails_immediately(self):
        sock = Mock()
        sock.recv.return_value = b""

        with self.assertRaisesRegex(EOFError, "before AUTH_SUCCESS"):
            receive_auth_success(sock)

    def test_socket_timeout_has_clear_failure(self):
        sock = Mock()
        sock.recv.side_effect = socket.timeout

        with self.assertRaisesRegex(TimeoutError, "waiting for AUTH_SUCCESS"):
            receive_auth_success(sock)


@unittest.skipUnless(CERT.exists() and KEY.exists(),
                     "run python certs/make_certs.py first")
class TestTLS(unittest.TestCase):
    def test_auth_over_tls(self):
        server_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        server_ctx.load_cert_chain(str(CERT), str(KEY))
        router = Router(
            ClientRegistry(), MessageStore(), AllowAllAuthenticator()
        )
        ready = threading.Event()
        stop = threading.Event()
        server_thread = threading.Thread(
            target=serve_tcp,
            args=("127.0.0.1", 0, router),
            kwargs={"ssl_context": server_ctx, "ready": ready, "stop": stop},
            daemon=True,
        )
        server_thread.start()

        client_ctx = ssl.create_default_context(cafile=str(CERT))
        raw = None
        tls = None
        try:
            self.assertTrue(ready.wait(5), "TLS server did not start")
            raw = socket.create_connection(("127.0.0.1", ready.port), timeout=5)
            tls = client_ctx.wrap_socket(raw, server_hostname="127.0.0.1")
            self.assertIsNotNone(tls.cipher())        # handshake happened

            tls.sendall(encode_frame(auth_message("TlsAlice")))
            msgs = receive_auth_success(tls)
            self.assertTrue(any(m["type"] == "AUTH_SUCCESS" for m in msgs))
        finally:
            if tls is not None:
                tls.close()
            elif raw is not None:
                raw.close()
            stop.set()
            server_thread.join(5)
            self.assertFalse(server_thread.is_alive(),
                             "TLS test server did not stop")

if __name__ == "__main__":
    unittest.main()
