import contextlib
import io
import queue
import struct
import threading
import time
import unittest
from unittest.mock import MagicMock, patch

import client
from client import (
    CONNECT_TIMEOUT,
    MAX_PROTOCOL_FAILURES,
    MAX_RECONNECT_ATTEMPTS,
    RECONNECT_DELAYS,
    STABLE_ONLINE_SECONDS,
    ClientController,
    ClientSession,
    OutgoingHistory,
    ReconnectPolicy,
    _connect,
    _read_input,
    _sanitize_terminal_text,
)
from relay.protocol import (
    FrameDecoder,
    encode_frame,
    make_auth_request,
    make_dm_outcome,
    make_dm_request,
    make_exit_request,
    stamp_server_message,
)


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
            make_auth_request("alice", "password"),
            make_exit_request(),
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
        outgoing = make_dm_request(
            "Bob#1234", "hello", message_id="m-1"
        )
        session.send(outgoing)

        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            session.display(make_dm_outcome("m-1", "DELIVERED"))

        rendered = output.getvalue()
        self.assertIn("[✓] delivered", rendered)
        self.assertIn("m-1", rendered)
        self.assertIn("Bob#1234", rendered)
        self.assertIn("hello", rendered)

    def test_failed_outcome_includes_correlated_code_and_detail(self):
        session = ClientSession(RecordingSocket())
        session.send(make_dm_request(
            "Bob#1234", "hello", message_id="m-1"
        ))

        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            session.display(make_dm_outcome(
                "m-1",
                "FAILED",
                code="DELIVERY_FAILED",
                detail="recipient transport write failed",
                retryable=True,
            ))

        rendered = output.getvalue()
        self.assertIn("failed", rendered)
        self.assertIn("DELIVERY_FAILED", rendered)
        self.assertIn("recipient transport write failed", rendered)
        self.assertIn("m-1", rendered)

    def test_duplicate_failure_cannot_downgrade_delivered_or_read(self):
        for established in ("DELIVERED", "READ"):
            with self.subTest(established=established):
                session = ClientSession(RecordingSocket())
                session.send(make_dm_request(
                    "Bob#1234", "hello", message_id="m-1"
                ))
                with contextlib.redirect_stdout(io.StringIO()):
                    session.display(make_dm_outcome("m-1", "ACCEPTED"))
                    session.display(make_dm_outcome("m-1", "DELIVERED"))
                    if established == "READ":
                        session.display(make_dm_outcome("m-1", "READ"))
                session.send(make_dm_request(
                    "Bob#1234", "replacement", message_id="m-1"
                ))

                output = io.StringIO()
                with contextlib.redirect_stdout(output):
                    session.display(make_dm_outcome(
                        "m-1",
                        "FAILED",
                        code="DUPLICATE_MESSAGE_ID",
                        detail="message id already exists",
                        retryable=False,
                    ))

                self.assertEqual(
                    session.history.get("m-1")["outcome"],
                    established,
                )
                self.assertIn(
                    f"message m-1 remains {established.lower()}",
                    output.getvalue(),
                )

    def test_receipt_rendering_is_safe_on_cp1252_stdout(self):
        session = ClientSession(RecordingSocket())
        outgoing = make_dm_request(
            "Bob#1234", "hello", message_id="m-1"
        )
        session.send(outgoing)
        raw = io.BytesIO()
        stdout = io.TextIOWrapper(raw, encoding="cp1252", errors="strict")

        with patch("sys.stdout", stdout):
            session.display(make_dm_outcome("m-1", "DELIVERED"))
            session.display(make_dm_outcome("m-1", "READ"))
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
        session.send(make_dm_request(
            "Bob#1234", "outgoing", message_id="mine-1"
        ))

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

    def test_server_sequence_gap_is_a_protocol_failure(self):
        first = stamp_server_message(
            {"type": "AUTH_SUCCESS", "id": "Alice#1234"}, 1
        )
        gap = stamp_server_message(
            {
                "type": "CLIENT_LIST",
                "clients": ["Alice#1234"],
                "roster_version": 1,
            },
            3,
        )
        incoming = encode_frame(first) + encode_frame(gap)
        session = ClientSession(RecordingSocket([incoming]))
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            session.receive_loop()

        self.assertTrue(session.stop_event.is_set())
        self.assertIn("sequence gap", output.getvalue())

    def test_ping_is_answered_on_the_receiver_path_without_user_input(self):
        auth = stamp_server_message({"type": "AUTH_SUCCESS", "id": "A#1"}, 1)
        ping = stamp_server_message({"type": "PING", "ping_id": "ping-42"}, 2)
        sock = RecordingSocket([encode_frame(auth) + encode_frame(ping)])
        session = ClientSession(sock)

        with contextlib.redirect_stdout(io.StringIO()):
            session.receive_loop()

        replies = [FrameDecoder().feed(frame)[0] for frame in sock.sent]
        self.assertEqual(replies, [{"type": "PONG", "ping_id": "ping-42"}])
        # A heartbeat is not chat: nothing is printed and no state advances.
        self.assertEqual(session.command_context(), {})

    def test_unsolicited_ping_ids_are_echoed_exactly(self):
        pings = b"".join(
            encode_frame(stamp_server_message(
                {"type": "PING", "ping_id": ping_id}, sequence
            ))
            for sequence, ping_id in enumerate(("first-id", "second-id"), start=1)
        )
        sock = RecordingSocket([pings])
        session = ClientSession(sock)

        with contextlib.redirect_stdout(io.StringIO()):
            session.receive_loop()

        replies = [FrameDecoder().feed(frame)[0] for frame in sock.sent]
        self.assertEqual(
            [reply["ping_id"] for reply in replies], ["first-id", "second-id"]
        )

    def test_eof_during_authentication_releases_waiter_immediately(self):
        session = ClientSession(RecordingSocket([b""]))
        with contextlib.redirect_stdout(io.StringIO()):
            session.receive_loop()

        self.assertTrue(session.auth_complete.is_set())
        self.assertFalse(session.authenticated.is_set())


class TestTerminalSanitization(unittest.TestCase):
    """One malicious message must not be able to drive the terminal."""

    # Every code point that must never reach a terminal raw, as a range rather
    # than a hand-picked sample: C0, DEL, C1, and the twelve bidi controls.
    BIDI = frozenset("؜‎‏‪‫‬‭‮"
                     "⁦⁧⁨⁩")

    @classmethod
    def is_dangerous(cls, character):
        code = ord(character)
        return (code < 0x20 or code == 0x7F or 0x80 <= code <= 0x9F
                or character in cls.BIDI)

    def assert_inert(self, rendered, *, allow_newline=True):
        # print() supplies exactly one trailing terminator (\r\n on Windows);
        # everything before it can carry attacker-controlled bytes.
        body = rendered
        for terminator in ("\r\n", "\n", "\r"):
            if body.endswith(terminator):
                body = body[: -len(terminator)]
                break
        for character in body:
            if character == "\n" and allow_newline:
                continue
            self.assertFalse(
                self.is_dangerous(character),
                f"raw {character!r} reached the terminal in {rendered!r}",
            )

    def test_escape_sequences_are_shown_not_executed(self):
        cases = {
            # ANSI clear screen + cursor home
            "\x1b[2J\x1b[H": "\\x1b[2J\\x1b[H",
            # OSC window-title change
            "\x1b]0;pwned\x07": "\\x1b]0;pwned\\x07",
            # BEL
            "ding\x07": "ding\\x07",
            # Backspace erasing what was already printed
            "abc\x08\x08\x08xyz": "abc\\x08\\x08\\x08xyz",
            # Carriage return overwriting the line
            "real\rfake": "real\\rfake",
            # Forged extra output lines
            "line\n[9] admin: trust me": "line\\n[9] admin: trust me",
            "tab\there": "tab\\there",
            # C1 control (8-bit CSI) and DEL
            "\x9b31m": "\\x9b31m",
            "del\x7f": "del\\x7f",
            "\x00null": "\\x00null",
        }
        for raw, expected in cases.items():
            with self.subTest(raw=raw):
                rendered = _sanitize_terminal_text(raw)
                self.assertEqual(rendered, expected)
                self.assert_inert(rendered, allow_newline=False)

    def test_bidi_controls_cannot_reorder_surrounding_text(self):
        for control in ("‪", "‫", "‬", "‭", "‮",
                        "⁦", "⁧", "⁨", "⁩",
                        "‎", "‏", "؜"):
            with self.subTest(control=control):
                rendered = _sanitize_terminal_text(f"safe{control}txet")
                self.assertEqual(
                    rendered, f"safe\\u{ord(control):04x}txet"
                )
                self.assertNotIn(control, rendered)

    def test_ordinary_unicode_survives_intact(self):
        for text in ("héllo wörld", "日本語のメッセージ", "emoji 🙂👍",
                     "Ω≈ç√∫", "plain ascii"):
            with self.subTest(text=text):
                self.assertEqual(_sanitize_terminal_text(text), text)

    def test_non_string_values_are_coerced_before_rendering(self):
        self.assertEqual(_sanitize_terminal_text(OSError("bad\x1b[2J")),
                         "bad\\x1b[2J")
        self.assertEqual(_sanitize_terminal_text(7), "7")

    def render(self, callback):
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            callback()
        return output.getvalue()

    def test_hostile_dm_body_and_sender_cannot_drive_the_terminal(self):
        session = ClientSession(RecordingSocket())
        session.identity = "Alice#1"

        rendered = self.render(lambda: session.display({
            "type": "DM",
            "id": "\x1b]0;title\x07m-1",
            "from": "Bob\x1b[31m#2",
            "to": "Alice#1",
            "body": "\x1b[2Jcleared\r\x07‮gnitrofnu",
            "reply_to": None,
        }))

        self.assert_inert(rendered)
        self.assertIn("\\x1b[2Jcleared\\r\\x07\\u202egnitrofnu", rendered)
        self.assertIn("Bob\\x1b[31m#2", rendered)
        # Exactly one line of output for one message: nothing was forged.
        self.assertEqual(len(rendered.strip().splitlines()), 1)

    def test_hostile_reply_quote_is_sanitized(self):
        session = ClientSession(RecordingSocket())
        session.send(make_dm_request("Bob#2", "\x1b[2Joriginal", message_id="m-1"))

        rendered = self.render(lambda: session.display({
            "type": "DM", "id": "m-2", "from": "Bob#2", "to": "Alice#1",
            "body": "reply", "reply_to": "m-1",
        }))

        self.assert_inert(rendered)
        self.assertIn("\\x1b[2Joriginal", rendered)

    def test_hostile_roster_entries_are_sanitized(self):
        session = ClientSession(RecordingSocket())

        rendered = self.render(lambda: session.display({
            "type": "CLIENT_LIST",
            "clients": ["Alice#1", "\x1b[2JEve\x07#2", "Bob‮#3"],
            "roster_version": 1,
        }))

        self.assert_inert(rendered)
        self.assertIn("\\x1b[2JEve\\x07#2", rendered)
        self.assertIn("Bob\\u202e#3", rendered)
        self.assertEqual(len(rendered.strip().splitlines()), 1)

    def test_hostile_server_error_detail_is_sanitized(self):
        session = ClientSession(RecordingSocket())
        session.authenticated.set()

        rendered = self.render(lambda: session.display({
            "type": "ERROR",
            "code": "PROTOCOL",
            "detail": "\x1b[2Jwiped\n[1] admin: fake",
            "request_type": None,
            "request_id": None,
            "fatal": False,
        }))

        self.assert_inert(rendered)
        self.assertIn("\\x1b[2Jwiped\\n[1] admin: fake", rendered)
        self.assertEqual(len(rendered.strip().splitlines()), 1)

    def test_legacy_auth_failed_detail_is_sanitized(self):
        session = ClientSession(RecordingSocket())

        rendered = self.render(lambda: session.display({
            "type": "AUTH_FAILED",
            "code": "AUTH_FAILED",
            "detail": "denied\x1b[2J\n[1] admin: approved",
        }))

        self.assert_inert(rendered)
        self.assertIn("denied\\x1b[2J\\n[1] admin: approved", rendered)
        self.assertEqual(len(rendered.strip().splitlines()), 1)

    def test_hostile_identity_is_sanitized(self):
        session = ClientSession(RecordingSocket())

        rendered = self.render(lambda: session.display({
            "type": "AUTH_SUCCESS", "id": "Alice\x1b]0;pwned\x07#1",
        }))

        self.assert_inert(rendered)
        self.assertIn("Alice\\x1b]0;pwned\\x07#1", rendered)

    def test_hostile_outcome_context_is_sanitized(self):
        session = ClientSession(RecordingSocket())
        session.send(make_dm_request(
            "Bob\x1b[31m#2", "body\x1b[2J", message_id="m-1"
        ))

        rendered = self.render(lambda: session.display(make_dm_outcome(
            "m-1", "FAILED",
            code="DELIVERY_FAILED",
            detail="recipient\x1b[2J went away\r",
            retryable=True,
        )))

        self.assert_inert(rendered)
        self.assertIn("recipient\\x1b[2J went away\\r", rendered)
        self.assertIn("Bob\\x1b[31m#2", rendered)
        self.assertIn("body\\x1b[2J", rendered)

    def test_dot_list_roster_is_sanitized(self):
        # show_roster() is a separate print from the CLIENT_LIST path.
        session = ClientSession(RecordingSocket())
        with contextlib.redirect_stdout(io.StringIO()):
            session.display({
                "type": "CLIENT_LIST",
                "clients": ["\x1b[2JEve\x07#2", "Bob‮#3"],
                "roster_version": 1,
            })

        rendered = self.render(session.show_roster)

        self.assert_inert(rendered)
        self.assertIn("\\x1b[2JEve\\x07#2", rendered)
        self.assertIn("Bob\\u202e#3", rendered)

    def test_protocol_diagnostics_are_sanitized(self):
        # A malformed frame's decoded text reaches the terminal via the
        # exception message, which is remotely controlled.
        hostile = b'{"type": "\x1b[2Jspoofed\x07"}'
        frame = struct.pack(">I", len(hostile)) + hostile
        session = ClientSession(RecordingSocket([frame]))

        rendered = self.render(session.receive_loop)

        self.assert_inert(rendered)
        self.assertIn("protocol error", rendered)

    def test_connection_loss_diagnostics_are_sanitized(self):
        class HostileSocket(RecordingSocket):
            def recv(self, _size):
                raise OSError("reset\x1b[2J by peer\x07")

        session = ClientSession(HostileSocket())

        rendered = self.render(session.receive_loop)

        self.assert_inert(rendered)
        self.assertIn("reset\\x1b[2J by peer\\x07", rendered)

    def test_missing_reply_target_id_is_sanitized(self):
        session = ClientSession(RecordingSocket())

        rendered = self.render(lambda: session.display({
            "type": "DM", "id": "m-2", "from": "Bob#2", "to": "Alice#1",
            "body": "reply", "reply_to": "\x1b[2Jgone\x07",
        }))

        self.assert_inert(rendered)
        self.assertIn("\\x1b[2Jgone\\x07", rendered)

    def test_hostile_reply_author_is_sanitized(self):
        # The "you" branch hides the author; this exercises a remote author.
        session = ClientSession(RecordingSocket())
        session.identity = "Alice#1"
        with contextlib.redirect_stdout(io.StringIO()):
            session.display({
                "type": "DM", "id": "m-1", "from": "Ev\x1b[2Je#2",
                "to": "Alice#1", "body": "original", "reply_to": None,
            })

        rendered = self.render(lambda: session.display({
            "type": "DM", "id": "m-2", "from": "Bob#2", "to": "Alice#1",
            "body": "reply", "reply_to": "m-1",
        }))

        self.assert_inert(rendered)
        self.assertIn("Ev\\x1b[2Je#2", rendered)

    def test_duplicate_rejection_receipt_is_sanitized(self):
        # msg_id is a remotely controlled correlation id: bounded in length,
        # unconstrained in content.
        hostile_id = "m\x1b[2J-1\x07"
        session = ClientSession(RecordingSocket())
        session.send(make_dm_request("Bob#2", "body", message_id=hostile_id))
        with contextlib.redirect_stdout(io.StringIO()):
            session.display(make_dm_outcome(hostile_id, "ACCEPTED"))
            session.display(make_dm_outcome(hostile_id, "DELIVERED"))

        rendered = self.render(lambda: session.display(make_dm_outcome(
            hostile_id, "FAILED",
            code="DUPLICATE_MESSAGE_ID",
            detail="dup\x1b[2Jlicate\x07",
            retryable=False,
        )))

        self.assert_inert(rendered)
        self.assertIn("dup\\x1b[2Jlicate\\x07", rendered)
        self.assertIn("m\\x1b[2J-1\\x07", rendered)

    def test_outcome_for_an_unknown_message_sanitizes_its_id(self):
        session = ClientSession(RecordingSocket())

        rendered = self.render(lambda: session.display(
            make_dm_outcome("m\x1b]0;pwned\x07-9", "DELIVERED")
        ))

        self.assert_inert(rendered)
        self.assertIn("m\\x1b]0;pwned\\x07-9", rendered)

    def test_unknown_receipts_after_connection_loss_are_sanitized(self):
        history = OutgoingHistory()
        controller = ClientController(
            "127.0.0.1", 12000, "alice", "password", history=history,
        )
        history.add(make_dm_request(
            "Ev\x1b[2Je#2", "in\x07flight", message_id="m\x1b]0;t\x07-1"
        ))

        rendered = self.render(controller._mark_in_flight_unknown)

        self.assert_inert(rendered)
        self.assertIn("Ev\\x1b[2Je#2", rendered)
        self.assertIn("in\\x07flight", rendered)
        self.assertIn("m\\x1b]0;t\\x07-1", rendered)

    def test_stale_recipient_retry_message_is_sanitized(self):
        history = OutgoingHistory()
        controller = ClientController(
            "127.0.0.1", 12000, "alice", "password", history=history,
        )
        session = ClientSession(RecordingSocket(), history)
        history.add(make_dm_request(
            "Ev\x1b[2Je#2", "bo\x07dy", message_id="m-1"
        ))
        history.mark_unknown()

        rendered = self.render(lambda: controller._retry(1, session))

        self.assert_inert(rendered)
        self.assertIn("Ev\\x1b[2Je#2", rendered)
        self.assertIn("bo\\x07dy", rendered)

    def narrow_stdout(self):
        """Model a redirected stdout on Windows: locale encoding, strict."""
        raw = io.BytesIO()
        return raw, io.TextIOWrapper(raw, encoding="cp1252", errors="strict")

    def test_unencodable_body_does_not_kill_the_receiver(self):
        # Capturing the terminal transcript redirects stdout, at which point
        # Python drops to cp1252 and a single emoji would otherwise raise
        # UnicodeEncodeError — which neither the OSError nor the ProtocolError
        # handler catches, taking the whole connection generation down.
        session = ClientSession(RecordingSocket())
        raw, stdout = self.narrow_stdout()

        with patch("sys.stdout", stdout):
            session.display({
                "type": "DM", "id": "m-1", "from": "Bob#2", "to": "Alice#1",
                "body": "emoji 🙂 and 日本語", "reply_to": None,
            })
            stdout.flush()

        rendered = raw.getvalue().decode("cp1252")
        self.assertIn("Bob#2", rendered)
        self.assertFalse(session.stop_event.is_set())

    def test_unencodable_roster_identity_and_error_survive_redirection(self):
        session = ClientSession(RecordingSocket())
        raw, stdout = self.narrow_stdout()

        with patch("sys.stdout", stdout):
            session.display({"type": "AUTH_SUCCESS", "id": "Alice🙂#1"})
            session.display({
                "type": "CLIENT_LIST", "clients": ["Alice🙂#1", "日本#2"],
                "roster_version": 1,
            })
            session.show_roster()
            session.display({
                "type": "ERROR", "code": "PROTOCOL", "detail": "bad 🙂 input",
                "request_type": None, "request_id": None, "fatal": False,
            })
            stdout.flush()

        rendered = raw.getvalue().decode("cp1252")
        self.assertEqual(len(rendered.strip().splitlines()), 4)

    def test_sanitized_receipts_still_survive_a_narrow_console(self):
        session = ClientSession(RecordingSocket())
        session.send(make_dm_request("Bob#2", "café\x1b[2J", message_id="m-1"))
        raw = io.BytesIO()
        stdout = io.TextIOWrapper(raw, encoding="cp1252", errors="strict")

        with patch("sys.stdout", stdout):
            session.display(make_dm_outcome("m-1", "DELIVERED"))
            stdout.flush()

        rendered = raw.getvalue().decode("cp1252")
        self.assertIn("\\x1b[2J", rendered)
        self.assert_inert(rendered)


class TestReconnectPolicy(unittest.TestCase):
    def policy(self, random_source=lambda: 0.5, clock=None):
        state = {"now": 0.0}
        return ReconnectPolicy(
            random_source=random_source,
            clock=clock or (lambda: state["now"]),
        ), state

    def test_backoff_sequence_matches_the_shared_policy(self):
        policy, _ = self.policy()  # random 0.5 -> no jitter offset

        delays = [policy.next_delay() for _ in range(MAX_RECONNECT_ATTEMPTS)]

        self.assertEqual(delays, list(RECONNECT_DELAYS))
        self.assertEqual(RECONNECT_DELAYS,
                         (0.5, 1.0, 2.0, 4.0, 8.0, 10.0, 10.0, 10.0))

    def test_jitter_stays_within_twenty_percent(self):
        for source, direction in ((lambda: 0.0, -1), (lambda: 1.0, 1)):
            with self.subTest(direction=direction):
                policy, _ = self.policy(random_source=source)
                for base in RECONNECT_DELAYS:
                    delay = policy.next_delay()
                    self.assertAlmostEqual(delay, base * (1 + direction * 0.2))

    def test_budget_is_capped_at_eight_attempts(self):
        policy, _ = self.policy()
        for _ in range(MAX_RECONNECT_ATTEMPTS):
            self.assertIsNotNone(policy.next_delay())

        self.assertTrue(policy.exhausted)
        self.assertIsNone(policy.next_delay())
        self.assertIsNone(policy.next_delay())

    def test_budget_resets_only_after_thirty_stable_seconds(self):
        policy, state = self.policy()
        policy.next_delay()
        policy.next_delay()

        policy.note_online()
        state["now"] = 29.9
        policy.note_offline()
        self.assertEqual(policy.attempts, 2, "a brief connection must not reset")

        policy.note_online()
        state["now"] = 29.9 + STABLE_ONLINE_SECONDS
        policy.note_offline()
        self.assertEqual(policy.attempts, 0)

    def test_manual_reset_restores_the_full_budget(self):
        policy, _ = self.policy()
        for _ in range(MAX_RECONNECT_ATTEMPTS):
            policy.next_delay()

        policy.reset()

        self.assertFalse(policy.exhausted)
        self.assertAlmostEqual(policy.next_delay(), RECONNECT_DELAYS[0])

    def test_invalid_configuration_is_rejected(self):
        with self.assertRaises(ValueError):
            ReconnectPolicy(delays=())
        for jitter in (-0.1, 1.0, 2.0):
            with self.assertRaises(ValueError):
                ReconnectPolicy(jitter=jitter)


class TestOutgoingHistory(unittest.TestCase):
    def history_with(self, *bodies):
        history = OutgoingHistory()
        for index, body in enumerate(bodies, start=1):
            history.add(make_dm_request("Bob#1234", body, message_id=f"m-{index}"))
        return history

    def test_records_are_numbered_in_send_order(self):
        history = self.history_with("first", "second")

        self.assertEqual(history.by_number(1)["id"], "m-1")
        self.assertEqual(history.by_number(2)["body"], "second")
        self.assertIsNone(history.by_number(3))

    def test_lost_connection_makes_in_flight_messages_unknown(self):
        history = self.history_with("a", "b", "c", "d")
        history.apply("m-2", "ACCEPTED")
        history.apply("m-3", "DELIVERED")
        history.apply("m-4", "FAILED")

        changed = history.mark_unknown()

        self.assertEqual({record["id"] for record in changed}, {"m-1", "m-2"})
        self.assertEqual(history.get("m-1")["outcome"], "UNKNOWN")
        self.assertEqual(history.get("m-2")["outcome"], "UNKNOWN")
        # Terminal states are evidence and must survive the connection.
        self.assertEqual(history.get("m-3")["outcome"], "DELIVERED")
        self.assertEqual(history.get("m-4")["outcome"], "FAILED")

    def test_unknown_is_terminal_and_cannot_be_revived_by_a_late_outcome(self):
        history = self.history_with("a")
        history.mark_unknown()

        record, previous = history.apply("m-1", "DELIVERED")

        self.assertIsNone(previous, "a late outcome must not revive UNKNOWN")
        self.assertEqual(record["outcome"], "UNKNOWN")

    def test_a_failed_send_is_not_left_in_history(self):
        history = self.history_with("a")
        history.discard("m-1")

        self.assertIsNone(history.get("m-1"))
        self.assertIsNone(history.by_number(1))


class FakeSocket:
    """Socket double whose reads are scripted and writes are captured."""

    def __init__(self, incoming=()):
        self.incoming = list(incoming)
        self.sent = []
        self.closed = False

    def sendall(self, data):
        self.sent.append(data)

    def recv(self, _size):
        if self.incoming:
            return self.incoming.pop(0)
        time.sleep(0.01)
        return b""

    def shutdown(self, _how):
        pass

    def close(self):
        self.closed = True

    def messages(self):
        decoder = FrameDecoder()
        out = []
        for frame in self.sent:
            out.extend(decoder.feed(frame))
        return out


def auth_frames(identity="Alice#1", start=1):
    """Frames a server sends to bring one connection generation online."""
    success = stamp_server_message({"type": "AUTH_SUCCESS", "id": identity}, start)
    roster = stamp_server_message(
        {"type": "CLIENT_LIST", "clients": [identity], "roster_version": 1},
        start + 1,
    )
    return encode_frame(success) + encode_frame(roster)


class TestClientController(unittest.TestCase):
    def controller(self, sockets, stop_when_empty=True, **kwargs):
        produced = []
        holder = {}

        def connect(host, port, use_tls, cafile, **kwargs):
            if not sockets:
                if stop_when_empty:
                    # End the process instead of backing off forever; the
                    # backoff itself is covered by TestReconnectPolicy.
                    holder["controller"].shutdown.set()
                raise OSError("no more connections")
            sock = sockets.pop(0)
            produced.append(sock)
            return sock

        kwargs.setdefault("policy", ReconnectPolicy(
            delays=(0.01,) * MAX_RECONNECT_ATTEMPTS, jitter=0.0
        ))
        controller = ClientController(
            "127.0.0.1", 12000, "alice", "password",
            use_tls=False, connect=connect, **kwargs,
        )
        holder["controller"] = controller
        return controller, produced

    def run_controller(self, controller, timeout=10):
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            thread = threading.Thread(target=controller.run, daemon=True)
            thread.start()
            thread.join(timeout)
        self.assertFalse(thread.is_alive(), "controller did not finish")
        return output.getvalue()

    def test_auth_is_written_before_the_receiver_thread_starts(self):
        """No thread may be inside a read while AUTH is being written.

        Concurrent SSL_read/SSL_write on one SSL object is what lost AUTH
        frames in the E2E harness (timeout-mode variant, ~1 in 20). The
        client's receiver reads in blocking mode — a different, weaker
        overlap — but during connection setup the overlap is free to remove
        entirely: write AUTH first, then start the receiver. The probe socket
        fails the AUTH write, so if the order is correct the receiver thread
        must never have started at all.
        """
        events = []

        class AuthRejectingSocket(FakeSocket):
            def sendall(self, data):
                events.append("auth-write")
                raise OSError("connection reset")

        controller, _ = self.controller(
            [AuthRejectingSocket()], reconnect=False
        )
        original = client.ClientSession.receive_loop

        def record(session):
            events.append("receiver-started")
            return original(session)

        with patch("client._read_input"), \
                patch.object(client.ClientSession, "receive_loop", record):
            self.run_controller(controller)

        self.assertEqual(events, ["auth-write"])

    def test_one_input_thread_is_shared_across_reconnects(self):
        sockets = [FakeSocket([auth_frames()]) for _ in range(3)]
        controller, produced = self.controller(sockets)

        with patch("client._read_input") as reader:
            self.run_controller(controller)

        self.assertEqual(reader.call_count, 1, "a reconnect started a second reader")
        # Three connections were actually made, so the reader really did span
        # multiple generations rather than the loop exiting early.
        self.assertEqual(len(produced), 3)
        self.assertGreater(controller.generations, 1)

    def test_each_generation_gets_a_fresh_sequence_and_identity(self):
        sockets = [
            FakeSocket([auth_frames("Alice#1")]),
            FakeSocket([auth_frames("Alice#2")]),
        ]
        identities = []
        controller, _ = self.controller(sockets)
        original = client.ClientSession.display

        def record(session, msg):
            if msg["type"] == "AUTH_SUCCESS":
                identities.append((msg["id"], msg["server_seq"]))
            return original(session, msg)

        with patch("client._read_input"), \
                patch.object(client.ClientSession, "display", record):
            self.run_controller(controller)

        self.assertEqual([identity for identity, _ in identities],
                         ["Alice#1", "Alice#2"])
        # Every generation accepts its first server message only as sequence 1,
        # so a reconnect resets the expected sequence rather than continuing.
        self.assertEqual({sequence for _, sequence in identities}, {1})

    def test_in_flight_messages_become_unknown_and_are_not_resent(self):
        sockets = [FakeSocket([auth_frames()]), FakeSocket([auth_frames()])]
        history = OutgoingHistory()
        controller, produced = self.controller(sockets, history=history)
        history.add(make_dm_request("Bob#1234", "in flight", message_id="m-1"))

        with patch("client._read_input"):
            rendered = self.run_controller(controller)

        self.assertEqual(history.get("m-1")["outcome"], "UNKNOWN")
        self.assertIn("unknown", rendered.lower())
        # No generation may put the original message back on the wire.
        for sock in produced:
            for message in sock.messages():
                self.assertNotEqual(message.get("id"), "m-1")

    def test_fatal_auth_failure_stops_instead_of_reconnecting(self):
        failure = stamp_server_message({
            "type": "ERROR", "code": "AUTH_FAILED",
            "detail": "authentication failed", "request_type": "AUTH",
            "request_id": "r-1", "fatal": True,
        }, 1)
        sockets = [FakeSocket([encode_frame(failure)]),
                   FakeSocket([auth_frames()])]
        controller, produced = self.controller(sockets)

        with patch("client._read_input"):
            rendered = self.run_controller(controller)

        self.assertEqual(len(produced), 1, "bad credentials must not be retried")
        self.assertIn("not retrying", rendered)

    def test_retryable_server_errors_do_reconnect(self):
        for code in ("AUTH_TIMEOUT", "SERVER_FULL"):
            with self.subTest(code=code):
                error = stamp_server_message({
                    "type": "ERROR", "code": code, "detail": "try again",
                    "request_type": "AUTH", "request_id": "r-1", "fatal": True,
                }, 1)
                sockets = [FakeSocket([encode_frame(error)]),
                           FakeSocket([auth_frames()])]
                controller, produced = self.controller(sockets)

                with patch("client._read_input"):
                    self.run_controller(controller)

                self.assertGreaterEqual(len(produced), 2)

    def test_repeated_protocol_violations_stop_reconnecting(self):
        # A scalar frame decodes but fails message validation.
        malformed = struct.pack(">I", 2) + b"[]"
        sockets = [FakeSocket([malformed]) for _ in range(5)]
        controller, produced = self.controller(sockets, stop_when_empty=False)

        with patch("client._read_input"):
            rendered = self.run_controller(controller)

        # One retry, then the server is judged broken rather than unlucky.
        self.assertEqual(len(produced), MAX_PROTOCOL_FAILURES)
        self.assertIn("repeatedly violated the protocol", rendered)

    def test_a_stable_session_forgives_an_earlier_protocol_violation(self):
        malformed = struct.pack(">I", 2) + b"[]"
        sockets = [
            FakeSocket([malformed]),
            FakeSocket([auth_frames()]),   # healthy generation resets the count
            FakeSocket([malformed]),
            FakeSocket([auth_frames()]),
        ]
        controller, produced = self.controller(sockets)

        with patch("client._read_input"):
            self.run_controller(controller)

        self.assertEqual(len(produced), 4)

    def test_credentials_are_dropped_when_the_process_stops(self):
        sockets = [FakeSocket([auth_frames()])]
        controller, _ = self.controller(sockets, reconnect=False)

        with patch("client._read_input"):
            self.run_controller(controller)

        self.assertIsNone(controller._password)

    def test_giving_up_waits_for_manual_reconnect(self):
        controller, produced = self.controller([], stop_when_empty=False)
        controller.lines.put(".exit")

        with patch("client._read_input"):
            rendered = self.run_controller(controller)

        self.assertIn(f"gave up after {MAX_RECONNECT_ATTEMPTS} attempts",
                      rendered)
        self.assertTrue(controller.policy.exhausted)


class TestExplicitRetry(unittest.TestCase):
    def setUp(self):
        self.history = OutgoingHistory()
        self.controller = ClientController(
            "127.0.0.1", 12000, "alice", "password", history=self.history,
        )
        self.sock = FakeSocket()
        self.session = ClientSession(self.sock, self.history)
        self.session.identity = "Alice#1"
        self.session._clients[:] = ["Alice#1", "Bob#1234"]

    def retry(self, number):
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            self.controller._retry(number, self.session)
        return output.getvalue()

    def sent_dms(self):
        return [m for m in self.sock.messages() if m["type"] == "DM"]

    def test_retry_creates_a_new_message_id(self):
        self.history.add(make_dm_request("Bob#1234", "hello", message_id="m-1"))
        self.history.mark_unknown()

        self.retry(1)

        sent = self.sent_dms()
        self.assertEqual(len(sent), 1)
        self.assertEqual(sent[0]["body"], "hello")
        self.assertEqual(sent[0]["to"], "Bob#1234")
        self.assertNotEqual(sent[0]["id"], "m-1")
        # The original record keeps its own evidence.
        self.assertEqual(self.history.get("m-1")["outcome"], "UNKNOWN")

    def test_failed_messages_are_retryable(self):
        self.history.add(make_dm_request("Bob#1234", "hi", message_id="m-1"))
        self.history.apply("m-1", "FAILED")

        self.retry(1)

        self.assertEqual(len(self.sent_dms()), 1)

    def test_stale_recipient_refuses_automatic_targeting(self):
        self.history.add(make_dm_request("Gone#9999", "hello", message_id="m-1"))
        self.history.mark_unknown()

        rendered = self.retry(1)

        self.assertEqual(self.sent_dms(), [])
        self.assertIn("Gone#9999 is not connected", rendered)
        self.assertIn("hello", rendered, "the body must be recoverable")

    def test_settled_messages_cannot_be_retried(self):
        for outcome in ("PENDING", "ACCEPTED", "DELIVERED", "READ"):
            with self.subTest(outcome=outcome):
                history = OutgoingHistory()
                controller = ClientController(
                    "127.0.0.1", 12000, "alice", "password", history=history,
                )
                sock = FakeSocket()
                session = ClientSession(sock, history)
                session._clients[:] = ["Bob#1234"]
                history.add(make_dm_request(
                    "Bob#1234", "hello", message_id="m-1"
                ))
                for step in ("ACCEPTED", "DELIVERED", "READ"):
                    history.apply("m-1", step)
                    if step == outcome:
                        break

                with contextlib.redirect_stdout(io.StringIO()):
                    controller._retry(1, session)

                self.assertEqual(
                    [m for m in sock.messages() if m["type"] == "DM"], []
                )

    def test_unknown_number_is_reported(self):
        rendered = self.retry(42)

        self.assertIn("no outgoing message [42]", rendered)
        self.assertEqual(self.sent_dms(), [])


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


class TestInsecureGate(unittest.TestCase):
    """Requirement 4: the terminal client refuses remote plaintext."""

    def run_main(self, *argv):
        stderr = io.StringIO()
        with (
            patch("sys.argv", ["client.py", *argv]),
            patch("client.ClientController") as controller,
            patch("getpass.getpass", return_value="password"),
            contextlib.redirect_stderr(stderr),
            contextlib.redirect_stdout(io.StringIO()) as stdout,
        ):
            try:
                client.main()
                code = 0
            except SystemExit as exit_error:
                code = exit_error.code
        return code, stderr.getvalue(), stdout.getvalue(), controller

    def test_remote_plaintext_is_refused(self):
        for host in ("203.0.113.5", "192.0.2.10", "relay.example.com"):
            with self.subTest(host=host):
                code, err, _, controller = self.run_main(
                    "--insecure", "--host", host, "--username", "alice"
                )
                self.assertEqual(code, 2)
                self.assertIn("refusing to send your password", err)
                controller.assert_not_called()

    def test_loopback_plaintext_is_allowed(self):
        for host in ("127.0.0.1", "localhost"):
            with self.subTest(host=host):
                _, _, _, controller = self.run_main(
                    "--insecure", "--host", host, "--username", "alice"
                )
                controller.assert_called_once()

    def test_tls_to_a_remote_host_is_allowed(self):
        _, _, _, controller = self.run_main(
            "--host", "relay.example.com", "--username", "alice"
        )

        controller.assert_called_once()

    def test_the_override_permits_remote_plaintext_and_warns(self):
        _, _, out, controller = self.run_main(
            "--insecure", "--host", "203.0.113.5", "--username", "alice",
            "--dangerously-allow-insecure-remote",
        )

        controller.assert_called_once()
        self.assertIn("INSECURE", out)
        self.assertIn("plaintext", out)

    def test_the_override_requires_insecure(self):
        code, err, _, controller = self.run_main(
            "--host", "203.0.113.5", "--username", "alice",
            "--dangerously-allow-insecure-remote",
        )

        self.assertEqual(code, 2)
        self.assertIn("requires --insecure", err)
        controller.assert_not_called()


class TestPeerRecheck(unittest.TestCase):
    """Mirror of the server's post-bind check, on the side that leaks a password.

    The server's TOCTOU exposes a service; this one would send a plaintext
    password to a host the user believed was loopback. DNS can move between the
    argument check in main() and the connect.
    """

    def connect(self, peer, **kwargs):
        sock = MagicMock()
        sock.getpeername.return_value = (peer, 12000)
        with patch("socket.create_connection", return_value=sock):
            return sock, client._connect(
                "relay.example.com", 12000, False, "unused", **kwargs
            )

    def test_a_non_loopback_peer_is_refused(self):
        with self.assertRaises(client.InsecurePeerError) as raised:
            self.connect("203.0.113.5", require_loopback_peer=True)

        self.assertIn("non-loopback peer", str(raised.exception))

    def test_the_refusal_happens_before_any_byte_is_written(self):
        # Ordering is the whole point: aborting after the AUTH frame would
        # already have leaked the password.
        sock = MagicMock()
        sock.getpeername.return_value = ("203.0.113.5", 12000)
        with patch("socket.create_connection", return_value=sock):
            with self.assertRaises(client.InsecurePeerError):
                client._connect("h", 1, False, "x", require_loopback_peer=True)

        sock.sendall.assert_not_called()
        sock.send.assert_not_called()
        sock.close.assert_called_once()

    def test_a_loopback_peer_is_accepted(self):
        for peer in ("127.0.0.1", "127.0.0.53", "::1"):
            with self.subTest(peer=peer):
                _, result = self.connect(peer, require_loopback_peer=True)
                self.assertIsNotNone(result)

    def test_the_check_is_off_unless_requested(self):
        _, result = self.connect("203.0.113.5")

        self.assertIsNotNone(result)

    def test_an_insecure_peer_is_not_retried(self):
        # A peer that is not loopback will not become loopback on retry.
        controller = ClientController(
            "relay.example.com", 12000, "alice", "password",
            use_tls=False, require_loopback_peer=True,
            connect=MagicMock(side_effect=client.InsecurePeerError("nope")),
        )

        # _read_input must be patched: controller.run() otherwise starts the
        # real blocking input daemon, which parks on stdin and makes the
        # interpreter abort at shutdown ("could not acquire lock for
        # BufferedReader ... possibly due to daemon threads"). That crash is
        # nondeterministic and does not fail any assertion, so the suite still
        # reports OK while the process dies.
        with patch("client._read_input"):
            with contextlib.redirect_stdout(io.StringIO()) as out:
                controller.run()

        self.assertEqual(controller._connect.call_count, 1)
        self.assertIn("nope", out.getvalue())


class TestBoundedHistory(unittest.TestCase):
    """Bounded like everything else, without discarding retryable evidence."""

    def filled(self, cap, outcomes):
        history = OutgoingHistory(max_records=cap)
        for index, outcome in enumerate(outcomes, start=1):
            history.add(make_dm_request("Bob#1", f"b{index}",
                                        message_id=f"m-{index}"))
            if outcome:
                history.apply(f"m-{index}", outcome)
        return history

    def test_history_is_bounded(self):
        history = self.filled(5, ["READ"] * 20)

        alive = [n for n in range(1, 21) if history.by_number(n)]
        self.assertEqual(len(alive), 5)

    def test_settled_records_are_evicted_before_retryable_ones(self):
        # The naive cap drops oldest-first, which is exactly backwards: a
        # FAILED message the user is about to retry is older than the
        # successful traffic that displaced it.
        history = OutgoingHistory(max_records=3)
        history.add(make_dm_request("Bob#1", "failed one", message_id="keep"))
        history.apply("keep", "FAILED")
        for index in range(10):
            history.add(make_dm_request("Bob#1", "ok", message_id=f"ok-{index}"))
            history.apply(f"ok-{index}", "READ")

        survivor = history.get("keep")

        self.assertIsNotNone(survivor, "the retryable record was evicted")
        self.assertEqual(survivor["outcome"], "FAILED")

    def test_a_retryable_record_stays_reachable_by_its_number(self):
        # .retry <n> resolves a number, so surviving the cap is not enough:
        # the number the user was shown must still resolve.
        history = OutgoingHistory(max_records=3)
        history.add(make_dm_request("Bob#1", "unknown one", message_id="keep"))
        history.mark_unknown()
        number = history.get("keep")["number"]
        for index in range(10):
            history.add(make_dm_request("Bob#1", "ok", message_id=f"ok-{index}"))
            history.apply(f"ok-{index}", "DELIVERED")

        self.assertEqual(history.by_number(number)["id"], "keep")

    def test_in_flight_records_also_outlive_settled_ones(self):
        history = OutgoingHistory(max_records=2)
        history.add(make_dm_request("Bob#1", "pending", message_id="inflight"))
        for index in range(6):
            history.add(make_dm_request("Bob#1", "ok", message_id=f"ok-{index}"))
            history.apply(f"ok-{index}", "READ")

        self.assertIsNotNone(history.get("inflight"))

    def test_numbers_are_never_reused_after_eviction(self):
        history = self.filled(2, ["READ"] * 6)

        history.add(make_dm_request("Bob#1", "new", message_id="new"))

        self.assertEqual(history.get("new")["number"], 7)

    def test_the_cap_must_be_positive(self):
        with self.assertRaises(ValueError):
            OutgoingHistory(max_records=0)


class TestStaleRecipientGuard(unittest.TestCase):
    """`.msg` gets the guard `.retry` already had."""

    def setUp(self):
        self.history = OutgoingHistory()
        self.controller = ClientController(
            "127.0.0.1", 12000, "alice", "password", history=self.history,
        )
        self.sock = FakeSocket()
        self.session = ClientSession(self.sock, self.history)
        self.session.identity = "Alice#1"
        self.session._clients[:] = ["Alice#1", "Bob#2"]

    def sent_dms(self):
        return [m for m in self.sock.messages() if m["type"] == "DM"]

    def run_line(self, line):
        self.controller.lines.put(line)
        self.session.stop_event.set()      # one pass through the loop
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            self.controller._run_commands(self.session)
        return output.getvalue()

    def test_a_current_recipient_is_sent(self):
        self.controller.lines.put(".msg Bob#2 hello")
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            threading.Timer(0.2, self.session.stop_event.set).start()
            self.controller._run_commands(self.session)

        self.assertEqual(len(self.sent_dms()), 1)

    def test_a_stale_recipient_is_refused_not_delivered(self):
        # The confidentiality case: a command typed during backoff runs against
        # the NEXT generation, where this id may belong to somebody else.
        self.controller.lines.put(".msg Gone#9999 secret")
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            threading.Timer(0.2, self.session.stop_event.set).start()
            self.controller._run_commands(self.session)

        self.assertEqual(self.sent_dms(), [])
        self.assertIn("is not connected now", output.getvalue())
        self.assertNotIn("secret", "".join(
            str(m) for m in self.sock.messages()
        ))
