import contextlib
import io
import queue
import struct
import threading
import time
import unittest
from unittest.mock import patch

from client import CONNECT_TIMEOUT, ClientSession, _connect, _read_input
from relay.protocol import encode_frame


class RecordingSocket:
    """Small socket double that can expose overlapping sendall calls."""

    def __init__(self, incoming=()):
        self.incoming = iter(incoming)
        self.sent = []
        self.active_sends = 0
        self.max_active_sends = 0
        self.guard = threading.Lock()

    def sendall(self, data):
        with self.guard:
            self.active_sends += 1
            self.max_active_sends = max(self.max_active_sends, self.active_sends)
        time.sleep(0.02)
        self.sent.append(data)
        with self.guard:
            self.active_sends -= 1

    def recv(self, _size):
        return next(self.incoming, b"")


class TestClientSession(unittest.TestCase):
    def test_send_serializes_socket_writes(self):
        sock = RecordingSocket()
        session = ClientSession(sock)
        messages = [
            {"type": "AUTH", "username": "alice", "password": "password"},
            {"type": "EXIT"},
        ]
        threads = [threading.Thread(target=session.send, args=(message,))
                   for message in messages]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()

        self.assertEqual(sock.max_active_sends, 1)
        self.assertEqual(len(sock.sent), 2)

    def test_auth_success_and_failure_update_client_state(self):
        successful = ClientSession(RecordingSocket())
        with contextlib.redirect_stdout(io.StringIO()):
            successful.display({"type": "AUTH_SUCCESS", "id": "alice#1234"})
        self.assertTrue(successful.auth_complete.is_set())
        self.assertTrue(successful.authenticated.is_set())
        self.assertEqual(successful.identity, "alice#1234")

        failed = ClientSession(RecordingSocket())
        with contextlib.redirect_stdout(io.StringIO()):
            failed.display({
                "type": "AUTH_FAILED",
                "code": "AUTH_FAILED",
                "detail": "authentication failed",
            })
        self.assertTrue(failed.auth_complete.is_set())
        self.assertFalse(failed.authenticated.is_set())
        self.assertTrue(failed.stop_event.is_set())
        self.assertEqual(failed.auth_error, "authentication failed")

        server_full = ClientSession(RecordingSocket())
        with contextlib.redirect_stdout(io.StringIO()):
            server_full.display({
                "type": "ERROR",
                "code": "SERVER_FULL",
                "detail": "server client capacity reached",
            })
        self.assertTrue(server_full.auth_complete.is_set())
        self.assertFalse(server_full.authenticated.is_set())
        self.assertTrue(server_full.stop_event.is_set())
        self.assertEqual(
            server_full.auth_error,
            "server client capacity reached",
        )

    def test_receipt_includes_id_target_and_body(self):
        session = ClientSession(RecordingSocket())
        outgoing = {"type": "DM", "id": "m-1", "from": "",
                    "to": "Bob#1234", "body": "hello", "reply_to": None}
        session.send(outgoing)

        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            session.display({"type": "ACK_DELIVERED", "msg_id": "m-1"})

        rendered = output.getvalue()
        self.assertIn("[✓] delivered", rendered)
        self.assertIn("m-1", rendered)
        self.assertIn("Bob#1234", rendered)
        self.assertIn("hello", rendered)

    def test_receipt_rendering_is_safe_on_cp1252_stdout(self):
        session = ClientSession(RecordingSocket())
        outgoing = {"type": "DM", "id": "m-1", "from": "",
                    "to": "Bob#1234", "body": "hello", "reply_to": None}
        session.send(outgoing)
        raw = io.BytesIO()
        stdout = io.TextIOWrapper(raw, encoding="cp1252", errors="strict")

        with patch("sys.stdout", stdout):
            session.display({"type": "ACK_DELIVERED", "msg_id": "m-1"})
            session.display({"type": "ACK_READ", "msg_id": "m-1"})
            stdout.flush()

        rendered = raw.getvalue().decode("cp1252")
        self.assertIn("[+] delivered", rendered)
        self.assertIn("[++] read", rendered)
        self.assertIn("m-1", rendered)
        self.assertIn("Bob#1234", rendered)
        self.assertIn("hello", rendered)

    def test_input_reader_stops_after_exit_without_another_read(self):
        lines: queue.Queue[str] = queue.Queue()
        stop_event = threading.Event()

        with patch("builtins.input", side_effect=[".exit", AssertionError("read again")]) as reader:
            _read_input(lines, stop_event)

        self.assertEqual(lines.get_nowait(), ".exit")
        reader.assert_called_once_with()

    def test_reply_quotes_known_body_and_marks_missing_reference(self):
        session = ClientSession(RecordingSocket())
        with contextlib.redirect_stdout(io.StringIO()):
            session.display({"type": "DM", "id": "m-1", "from": "Bob#1234",
                             "to": "Alice#5678", "body": "original", "reply_to": None})

        known = io.StringIO()
        with contextlib.redirect_stdout(known):
            session.display({"type": "DM", "id": "m-2", "from": "Bob#1234",
                             "to": "Alice#5678", "body": "answer", "reply_to": "m-1"})
        self.assertIn("original", known.getvalue())

        missing = io.StringIO()
        with contextlib.redirect_stdout(missing):
            session.display({"type": "DM", "id": "m-3", "from": "Bob#1234",
                             "to": "Alice#5678", "body": "answer", "reply_to": "absent"})
        self.assertIn("missing: absent", missing.getvalue())

    def test_reply_to_own_outgoing_message_labels_author_as_you(self):
        session = ClientSession(RecordingSocket())
        session.identity = "Alice#5678"
        session.send({
            "type": "DM",
            "id": "mine-1",
            "from": session.identity,
            "to": "Bob#1234",
            "body": "outgoing",
            "reply_to": None,
        })

        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            session.display({
                "type": "DM",
                "id": "reply-1",
                "from": "Bob#1234",
                "to": session.identity,
                "body": "answer",
                "reply_to": "mine-1",
            })

        self.assertIn("> you: outgoing", output.getvalue())

    def test_protocol_error_reports_and_stops_receive_loop(self):
        # A complete JSON scalar frame decodes, then fails message validation.
        malformed = struct.pack(">I", 2) + b"[]"
        session = ClientSession(RecordingSocket([malformed]))
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            session.receive_loop()

        self.assertTrue(session.stop_event.is_set())
        self.assertTrue(session.auth_complete.is_set())
        self.assertIn("protocol error", output.getvalue().lower())

    def test_eof_during_authentication_releases_waiter_immediately(self):
        session = ClientSession(RecordingSocket([b""]))
        with contextlib.redirect_stdout(io.StringIO()):
            session.receive_loop()

        self.assertTrue(session.auth_complete.is_set())
        self.assertFalse(session.authenticated.is_set())


class TestConnect(unittest.TestCase):
    @patch("socket.create_connection")
    def test_plain_connect_uses_setup_timeout_then_restores_blocking(self, create):
        sock = create.return_value

        self.assertIs(_connect("example.test", 12000, False, "unused"), sock)

        create.assert_called_once_with(("example.test", 12000),
                                       timeout=CONNECT_TIMEOUT)
        sock.settimeout.assert_called_once_with(None)

    @patch("ssl.create_default_context")
    @patch("socket.create_connection")
    def test_tls_prepares_context_before_opening_tcp_connection(self, create,
                                                                context):
        calls = []
        raw = create.return_value
        tls_context = context.return_value

        context.side_effect = lambda **_kwargs: (
            calls.append("context") or tls_context
        )
        create.side_effect = lambda *_args, **_kwargs: (
            calls.append("connect") or raw
        )

        _connect("127.0.0.1", 12000, True, "ca.pem")

        self.assertEqual(calls, ["context", "connect"])

    @patch("ssl.create_default_context")
    @patch("socket.create_connection")
    def test_tls_verifies_requested_host_and_restores_blocking(self, create, context):
        raw = create.return_value
        tls = context.return_value.wrap_socket.return_value

        self.assertIs(_connect("127.0.0.1", 12000, True, "ca.pem"), tls)

        context.assert_called_once_with(cafile="ca.pem")
        context.return_value.wrap_socket.assert_called_once_with(
            raw, server_hostname="127.0.0.1")
        tls.settimeout.assert_called_once_with(None)


if __name__ == "__main__":
    unittest.main()
