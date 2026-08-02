import re
import struct
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

from relay.protocol import (
    CODE_DELIVERY_FAILED,
    CODE_PROTOCOL,
    CODE_SERVER_FULL,
    CODE_UNKNOWN_RECIPIENT,
    DM_FAILURE_CODES,
    MAX_CORRELATION_ID,
    MAX_FRAME,
    PROTOCOL_VERSION,
    TYPES,
    WIRE_ERROR_CODES,
    FrameDecoder,
    ProtocolError,
    UnsupportedVersionError,
    encode_frame,
    extract_safe_correlation,
    make_auth_request,
    make_correlated_error,
    make_dm_outcome,
    make_ping,
    make_pong_response,
    new_ping_id,
    stamp_server_message,
    validate,
    validate_client_message,
    validate_server_message,
)


class TestFraming(unittest.TestCase):
    def test_roundtrip_single_message(self):
        message = make_auth_request("alice", "password", "request-1")
        self.assertEqual(FrameDecoder().feed(encode_frame(message)), [message])

    def test_split_delivery(self):
        message = make_auth_request("bob", "password", "request-2")
        raw = encode_frame(message)
        decoder = FrameDecoder()
        decoded = []
        for byte in raw:
            decoded += decoder.feed(bytes([byte]))
        self.assertEqual(decoded, [message])

    def test_coalesced_delivery(self):
        first = {"type": "EXIT", "request_id": "exit-1"}
        second = make_auth_request("c", "password", "request-3")
        self.assertEqual(
            FrameDecoder().feed(encode_frame(first) + encode_frame(second)),
            [first, second],
        )

    def test_oversize_frame_rejected(self):
        with self.assertRaises(ProtocolError):
            encode_frame({"type": "DM", "body": "x" * MAX_FRAME})

    def test_oversize_header_rejected_on_decode(self):
        with self.assertRaises(ProtocolError):
            FrameDecoder().feed(struct.pack(">I", MAX_FRAME + 1))

    def test_malformed_json_rejected(self):
        bad = b"not json"
        with self.assertRaises(ProtocolError):
            FrameDecoder().feed(struct.pack(">I", len(bad)) + bad)

    def test_excessively_nested_json_is_a_protocol_error(self):
        with patch(
            "relay.protocol.json.loads",
            side_effect=RecursionError("maximum recursion depth exceeded"),
        ):
            with self.assertRaises(ProtocolError):
                FrameDecoder().feed(struct.pack(">I", 2) + b"[]")


class TestClientValidation(unittest.TestCase):
    def test_valid_client_catalog(self):
        messages = [
            make_auth_request("alice", "password", "auth-1"),
            {"type": "DM", "id": "m1", "to": "B#2", "body": "hi",
             "reply_to": None},
            {"type": "ACK_READ", "request_id": "read-1", "msg_id": "m1"},
            {"type": "PONG", "ping_id": "ping-1"},
            {"type": "EXIT", "request_id": "exit-1"},
        ]
        for message in messages:
            with self.subTest(message=message["type"]):
                self.assertEqual(validate_client_message(message), message)

    def test_protocol_version_is_required_and_exact(self):
        missing = make_auth_request("alice", "password", "auth-1")
        del missing["protocol_version"]
        with self.assertRaisesRegex(ProtocolError, "protocol_version"):
            validate_client_message(missing)

        unsupported = make_auth_request("alice", "password", "auth-1")
        unsupported["protocol_version"] = PROTOCOL_VERSION - 1
        with self.assertRaises(UnsupportedVersionError):
            validate_client_message(unsupported)

        boolean = make_auth_request("alice", "password", "auth-1")
        boolean["protocol_version"] = True
        with self.assertRaisesRegex(ProtocolError, "wrong type"):
            validate_client_message(boolean)

    def test_client_cannot_send_server_fields_or_types(self):
        with self.assertRaisesRegex(ProtocolError, "unexpected fields"):
            validate_client_message({
                "type": "DM", "id": "m1", "from": "A#1", "to": "B#2",
                "body": "hi", "reply_to": None,
            })
        with self.assertRaisesRegex(ProtocolError, "client message type"):
            validate_client_message({"type": "CLIENT_LIST", "clients": []})

    def test_non_string_client_message_types_are_protocol_errors(self):
        for message_type in ([], {}, None, True):
            with self.subTest(message_type=message_type):
                with self.assertRaisesRegex(ProtocolError, "must be a string"):
                    validate_client_message({"type": message_type})

    def test_required_types_lengths_and_unknown_fields_are_strict(self):
        with self.assertRaises(ProtocolError):
            validate_client_message(["DM"])
        with self.assertRaisesRegex(ProtocolError, "AUTH.username"):
            validate_client_message({
                **make_auth_request("alice", "password", "auth-1"),
                "username": "x" * 33,
            })
        with self.assertRaisesRegex(ProtocolError, "AUTH.password"):
            validate_client_message(make_auth_request("alice", "", "auth-1"))
        with self.assertRaisesRegex(ProtocolError, "DM.body"):
            validate_client_message({
                "type": "DM", "id": "m1", "to": "B#2",
                "body": "x" * 4097, "reply_to": None,
            })
        with self.assertRaisesRegex(ProtocolError, "unexpected fields"):
            validate_client_message({
                **make_auth_request("alice", "password", "auth-1"),
                "injected": "x",
            })


class TestServerValidation(unittest.TestCase):
    def stamped(self, message, sequence=1):
        return stamp_server_message(
            message,
            sequence,
            clock=lambda: datetime(2026, 7, 30, 12, 34, 56, 123456,
                                   tzinfo=timezone.utc),
        )

    def test_server_catalog_requires_common_envelope(self):
        messages = [
            {"type": "AUTH_SUCCESS", "id": "alice#1234"},
            {"type": "CLIENT_LIST", "clients": ["alice#1234"],
             "roster_version": 1},
            {"type": "DM", "id": "m1", "from": "A#1", "to": "B#2",
             "body": "hi", "reply_to": None},
            make_dm_outcome("m1", "ACCEPTED"),
            make_dm_outcome("m1", "DELIVERED"),
            make_dm_outcome("m1", "READ"),
            make_correlated_error(
                {"type": "EXIT", "request_id": "exit-1"},
                CODE_PROTOCOL,
                "bad request",
            ),
            {"type": "PING", "ping_id": "ping-1"},
        ]
        for sequence, message in enumerate(messages, 1):
            with self.subTest(message=message["type"]):
                stamped = self.stamped(message, sequence)
                self.assertEqual(stamped["server_seq"], sequence)
                self.assertEqual(
                    stamped["server_time"], "2026-07-30T12:34:56.123456Z"
                )
                self.assertEqual(validate_server_message(stamped), stamped)

        with self.assertRaisesRegex(ProtocolError, "server_time"):
            validate_server_message({"type": "AUTH_SUCCESS", "id": "A#1"})

    def test_server_timestamp_and_sequence_are_strict(self):
        valid = self.stamped({"type": "AUTH_SUCCESS", "id": "A#1"})
        for bad_time in (
            "2026-07-30T12:34:56+00:00",
            "2026-07-30 12:34:56Z",
            "not-a-time",
        ):
            with self.subTest(server_time=bad_time):
                with self.assertRaisesRegex(ProtocolError, "server_time"):
                    validate_server_message({**valid, "server_time": bad_time})
        for bad_sequence in (0, -1, True, 1.5):
            with self.subTest(server_seq=bad_sequence):
                with self.assertRaisesRegex(ProtocolError, "server_seq"):
                    validate_server_message({**valid, "server_seq": bad_sequence})

    def test_client_list_roster_version_and_members_are_validated(self):
        valid = self.stamped({
            "type": "CLIENT_LIST",
            "clients": ["A#1"],
            "roster_version": 2,
        })
        self.assertEqual(validate_server_message(valid), valid)
        with self.assertRaisesRegex(ProtocolError, "roster_version"):
            validate_server_message({**valid, "roster_version": 0})
        with self.assertRaisesRegex(ProtocolError, r"clients\[1\]"):
            validate_server_message({**valid, "clients": ["A#1", 2]})

    def test_dm_outcome_invariants(self):
        failed = self.stamped(make_dm_outcome(
            "m1",
            "FAILED",
            code=CODE_DELIVERY_FAILED,
            detail="recipient write failed",
            retryable=True,
        ))
        self.assertEqual(validate_server_message(failed), failed)
        capacity_failed = self.stamped(make_dm_outcome(
            "m2",
            "FAILED",
            code=CODE_SERVER_FULL,
            detail="message history is full of in-flight DMs",
            retryable=True,
        ))
        self.assertEqual(validate_server_message(capacity_failed), capacity_failed)
        self.assertEqual(len(DM_FAILURE_CODES), 5)
        with self.assertRaises(ValueError):
            make_dm_outcome("m1", "DELIVERED", retryable=True)
        with self.assertRaises(ValueError):
            make_dm_outcome("m1", "FAILED")
        with self.assertRaises(ValueError):
            make_dm_outcome(
                "m1", "FAILED", code=CODE_PROTOCOL, detail="bad DM"
            )
        with self.assertRaises(ValueError):
            make_dm_outcome(
                "m1",
                "FAILED",
                code=CODE_UNKNOWN_RECIPIENT,
                detail="recipient is not connected",
                retryable=True,
            )
        with self.assertRaises(ValueError):
            make_dm_outcome(
                "m1",
                "FAILED",
                code=CODE_DELIVERY_FAILED,
                detail="recipient write failed",
                retryable=False,
            )

    def test_legacy_receipts_are_not_server_v3_messages(self):
        for message_type in ("ACK_DELIVERED", "ACK_READ"):
            with self.subTest(message_type=message_type):
                with self.assertRaisesRegex(ProtocolError, "server message type"):
                    validate_server_message({
                        "type": message_type,
                        "msg_id": "m1",
                        "server_time": "2026-07-30T12:34:56Z",
                        "server_seq": 1,
                    })

    def test_server_rejects_client_only_types(self):
        auth = make_auth_request("alice", "password", "auth-1")
        auth.update({
            "server_time": "2026-07-30T12:34:56Z",
            "server_seq": 1,
        })
        with self.assertRaisesRegex(ProtocolError, "server message type"):
            validate_server_message(auth)

    def test_non_string_server_message_types_are_protocol_errors(self):
        for message_type in ([], {}, None, True):
            with self.subTest(message_type=message_type):
                with self.assertRaisesRegex(ProtocolError, "must be a string"):
                    validate_server_message({
                        "type": message_type,
                        "server_time": "2026-07-30T12:34:56Z",
                        "server_seq": 1,
                    })


class TestCompatibilityValidation(unittest.TestCase):
    def test_non_string_message_types_are_protocol_errors(self):
        for message_type in ([], {}, None, True):
            with self.subTest(message_type=message_type):
                with self.assertRaisesRegex(ProtocolError, "must be a string"):
                    validate({"type": message_type})


class TestCorrelationAndCodes(unittest.TestCase):
    def test_safe_correlation_follows_request_rules(self):
        cases = [
            ({"type": "AUTH", "request_id": "a1"}, ("AUTH", "a1")),
            ({"type": "DM", "id": "m1"}, ("DM", "m1")),
            ({"type": "ACK_READ", "request_id": "r1", "msg_id": "m1"},
             ("ACK_READ", "r1")),
            ({"type": "PONG", "ping_id": "p1"}, ("PONG", "p1")),
            ({"type": "EXIT", "request_id": "e1"}, ("EXIT", "e1")),
        ]
        for message, expected in cases:
            with self.subTest(message=message):
                self.assertEqual(extract_safe_correlation(message), expected)

    def test_safe_correlation_never_copies_secrets_or_nested_data(self):
        message = {
            "type": "AUTH",
            "request_id": "x" * 129,
            "username": "alice",
            "password": "secret",
            "body": "private body",
            "nested": {"request_id": "nested-secret"},
        }
        request_type, request_id = extract_safe_correlation(message)
        self.assertEqual(request_type, "AUTH")
        self.assertIsNone(request_id)
        error = make_correlated_error(message, CODE_PROTOCOL, "invalid AUTH")
        self.assertNotIn("secret", repr(error))
        self.assertNotIn("private body", repr(error))
        self.assertNotIn("nested-secret", repr(error))

    def test_wire_code_catalog_is_complete_and_factories_reject_unknown_codes(self):
        self.assertEqual(len(WIRE_ERROR_CODES), 11)
        with self.assertRaises(ValueError):
            make_correlated_error({}, "TYPO", "bad")

    def test_heartbeat_factories_are_direction_specific(self):
        ping = make_ping("ping-1")
        pong = make_pong_response("ping-1")

        self.assertEqual(pong, {"type": "PONG", "ping_id": "ping-1"})
        self.assertEqual(validate_client_message(pong), pong)
        self.assertEqual(
            validate_server_message(stamp_server_message(ping, 1))["ping_id"],
            "ping-1",
        )
        # A server may not accept PING and a client may not accept PONG.
        with self.assertRaisesRegex(ProtocolError, "client message type"):
            validate_client_message(ping)
        with self.assertRaisesRegex(ProtocolError, "server message type"):
            validate_server_message(stamp_server_message(
                {"type": "PONG", "ping_id": "ping-1"}, 1
            ))

    def test_ping_ids_are_random_bounded_correlation_ids(self):
        generated = {new_ping_id() for _ in range(50)}

        self.assertEqual(len(generated), 50)
        for ping_id in generated:
            self.assertTrue(1 <= len(ping_id) <= MAX_CORRELATION_ID)
            self.assertEqual(
                extract_safe_correlation(make_pong_response(ping_id)),
                ("PONG", ping_id),
            )
        self.assertEqual(make_ping()["type"], "PING")
        self.assertNotEqual(make_ping()["ping_id"], make_ping()["ping_id"])

    def test_heartbeat_factories_reject_unbounded_ids(self):
        invalid = ("", "x" * (MAX_CORRELATION_ID + 1), 7)
        for factory in (make_ping, make_pong_response):
            for value in invalid:
                with self.subTest(factory=factory.__name__, value=value):
                    with self.assertRaises(ValueError):
                        factory(value)
        # Only PING may omit the id; PONG always answers a specific probe.
        with self.assertRaises(ValueError):
            make_pong_response(None)

    def test_wire_code_catalog_matches_protocol_documentation(self):
        specification = (
            Path(__file__).resolve().parents[1] / "docs" / "protocol-spec.md"
        ).read_text(encoding="utf-8")
        for code in WIRE_ERROR_CODES:
            with self.subTest(code=code):
                self.assertIn(f"`{code}`", specification)

        # Two-sided on purpose: the check above alone is the one-sided parity
        # shape this project has already caught — a code removed from the
        # source but still documented could never fail it. The doc's catalog
        # is the bulleted list between this heading and the example frame.
        marker = "Wire code catalog:"
        self.assertIn(marker, specification)
        catalog = specification.split(marker, 1)[1].split("```", 1)[0]
        documented = set(re.findall(r"`([A-Z][A-Z_]+)`", catalog))
        self.assertEqual(
            documented, WIRE_ERROR_CODES,
            "the documented wire-code catalog does not match WIRE_ERROR_CODES",
        )

    def test_message_catalog_matches_protocol_types(self):
        specification = (
            Path(__file__).resolve().parents[1] / "docs" / "protocol-spec.md"
        ).read_text(encoding="utf-8")
        headings = set(re.findall(
            r"^### `([A-Z][A-Z_]+)`", specification, flags=re.MULTILINE
        ))
        for message_type in TYPES:
            with self.subTest(message_type=message_type):
                self.assertIn(
                    message_type, headings,
                    f"{message_type} is accepted on the wire but has no "
                    "catalog section in docs/protocol-spec.md",
                )
        # Two-sided, like the wire-code parity above: a schema removed from
        # the source but still documented — or a fabricated section — must
        # fail here rather than linger. PING and PONG were live wire
        # messages with no catalog section from the phase that added them
        # until this test existed, because only the wire-code list was
        # pinned to the code; the message catalog itself needs the same
        # latch.
        self.assertEqual(
            headings, TYPES,
            "the documented message catalog does not match the wire schemas",
        )


if __name__ == "__main__":
    unittest.main()
