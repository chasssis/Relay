import unittest
from unittest.mock import patch
from relay.protocol import encode_frame, FrameDecoder, ProtocolError, MAX_FRAME
from relay.protocol import validate

class TestFraming(unittest.TestCase):
    def test_roundtrip_single_message(self):
        msg = {"type": "AUTH", "username": "alice", "password": "password"}
        dec = FrameDecoder()
        out = dec.feed(encode_frame(msg))
        self.assertEqual(out, [msg])

    def test_split_delivery(self):
        # TCP may hand us a frame one byte at a time
        msg = {"type": "AUTH", "username": "bob", "password": "password"}
        raw = encode_frame(msg)
        dec = FrameDecoder()
        out = []
        for i in range(len(raw)):
            out += dec.feed(raw[i:i+1])
        self.assertEqual(out, [msg])

    def test_coalesced_delivery(self):
        # TCP may hand us two frames in one recv()
        m1 = {"type": "EXIT"}
        m2 = {"type": "AUTH", "username": "c", "password": "password"}
        dec = FrameDecoder()
        out = dec.feed(encode_frame(m1) + encode_frame(m2))
        self.assertEqual(out, [m1, m2])

    def test_oversize_frame_rejected(self):
        with self.assertRaises(ProtocolError):
            encode_frame({"type": "DM", "body": "x" * MAX_FRAME})

    def test_oversize_header_rejected_on_decode(self):
        import struct
        dec = FrameDecoder()
        with self.assertRaises(ProtocolError):
            dec.feed(struct.pack(">I", MAX_FRAME + 1))

    def test_malformed_json_rejected(self):
        import struct
        bad = b"not json"
        dec = FrameDecoder()
        with self.assertRaises(ProtocolError):
            dec.feed(struct.pack(">I", len(bad)) + bad)

    def test_excessively_nested_json_is_a_protocol_error(self):
        import struct
        body = b"[]"
        dec = FrameDecoder()
        # The depth at which json.loads raises depends on the interpreter's
        # recursion limit and decoder implementation. Simulate the documented
        # decoder failure directly so this test is deterministic everywhere.
        with patch(
            "relay.protocol.json.loads",
            side_effect=RecursionError("maximum recursion depth exceeded"),
        ):
            with self.assertRaises(ProtocolError):
                dec.feed(struct.pack(">I", len(body)) + body)

class TestValidate(unittest.TestCase):
    def test_valid_auth(self):
        m = {"type": "AUTH", "username": "alice", "password": "password"}
        self.assertEqual(validate(m), m)

    def test_valid_dm(self):
        m = {"type": "DM", "id": "u1", "from": "A#1", "to": "B#2",
             "body": "hi", "reply_to": None}
        self.assertEqual(validate(m), m)

    def test_unknown_type_rejected(self):
        with self.assertRaises(ProtocolError):
            validate({"type": "HACK"})

    def test_missing_field_rejected(self):
        with self.assertRaises(ProtocolError):
            validate({"type": "DM", "id": "u1", "from": "A#1"})  # no to/body

    def test_wrong_field_type_rejected(self):
        with self.assertRaises(ProtocolError):
            validate({"type": "AUTH", "username": 42, "password": "password"})

    def test_not_a_dict_rejected(self):
        with self.assertRaises(ProtocolError):
            validate(["DM"])

    def test_extra_fields_rejected(self):
        with self.assertRaises(ProtocolError):
            validate({
                "type": "AUTH",
                "username": "a",
                "password": "password",
                "injected": "x",
            })
        with self.assertRaises(ProtocolError):
            validate({"type": "EXIT", "foo": 1})

    def test_client_list_elements_must_be_strings(self):
        with self.assertRaisesRegex(
                ProtocolError, r"CLIENT_LIST\.clients\[1\] must be a string"):
            validate({"type": "CLIENT_LIST", "clients": ["A#1", 2]})
        ok = {"type": "CLIENT_LIST", "clients": ["A#1"]}
        self.assertEqual(validate(ok), ok)

    def test_auth_and_message_lengths_are_bounded(self):
        with self.assertRaisesRegex(ProtocolError, "AUTH.username"):
            validate({"type": "AUTH", "username": "x" * 33,
                      "password": "password"})
        with self.assertRaisesRegex(ProtocolError, "AUTH.password"):
            validate({"type": "AUTH", "username": "alice", "password": ""})
        with self.assertRaisesRegex(ProtocolError, "DM.body"):
            validate({"type": "DM", "id": "m1", "from": "A#1", "to": "B#2",
                      "body": "x" * 4097, "reply_to": None})
        with self.assertRaisesRegex(ProtocolError, "AUTH_SUCCESS.id"):
            validate({"type": "AUTH_SUCCESS", "id": "x" * 65})
        with self.assertRaisesRegex(ProtocolError, "ERROR.detail"):
            validate({"type": "ERROR", "code": "PROTOCOL",
                      "detail": "x" * 513})

if __name__ == "__main__":
    unittest.main()
