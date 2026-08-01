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


@unittest.skipUnless(CERT.exists() and KEY.exists(), "run certs/make_certs.py")
class TestTLSNegatives(unittest.TestCase):
    """Certificate verification must actually reject, not merely succeed.

    The happy path above proves TLS works. It cannot show that a wrong,
    untrusted, or mismatched certificate is refused, which is the property that
    makes the transport worth anything.
    """

    def start(self):
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(str(CERT), str(KEY))
        router = Router(ClientRegistry(), MessageStore(), AllowAllAuthenticator())
        ready, stop = threading.Event(), threading.Event()
        thread = threading.Thread(
            target=serve_tcp, args=("127.0.0.1", 0, router),
            kwargs={"ssl_context": context, "ready": ready, "stop": stop},
            daemon=True,
        )
        thread.start()
        self.assertTrue(ready.wait(5))
        self.addCleanup(thread.join, 5)
        self.addCleanup(stop.set)
        return ready.port

    def connect(self, port, client_context, server_hostname="localhost"):
        raw = socket.create_connection(("127.0.0.1", port), timeout=5)
        self.addCleanup(raw.close)
        return client_context.wrap_socket(raw, server_hostname=server_hostname)

    def test_an_untrusted_certificate_is_rejected(self):
        # Default trust store: our self-signed dev cert is not in it.
        port = self.start()
        context = ssl.create_default_context()

        with self.assertRaises(ssl.SSLCertVerificationError):
            self.connect(port, context)

    def test_a_hostname_mismatch_is_rejected(self):
        # The cert has SANs for localhost and 127.0.0.1 only.
        port = self.start()
        context = ssl.create_default_context(cafile=str(CERT))

        with self.assertRaises(ssl.SSLCertVerificationError) as raised:
            self.connect(port, context, server_hostname="wrong.example.com")

        self.assertIn("hostname mismatch", str(raised.exception).lower())

    def test_the_correct_certificate_and_hostname_are_accepted(self):
        # The positive control: without it the two tests above could pass
        # because nothing works at all.
        port = self.start()
        context = ssl.create_default_context(cafile=str(CERT))

        sock = self.connect(port, context)

        self.assertIsNotNone(sock.getpeercert())
        sock.close()
