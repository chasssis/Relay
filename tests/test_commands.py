import unittest
from relay.commands import parse_command

class TestParse(unittest.TestCase):
    def test_msg(self):
        out = parse_command(".msg Bob#1234 hello there", {}, "Alice#5678")
        self.assertEqual(out["type"], "DM")
        self.assertEqual(out["from"], "Alice#5678")
        self.assertEqual(out["to"], "Bob#1234")
        self.assertEqual(out["body"], "hello there")
        self.assertIsNone(out["reply_to"])
        self.assertTrue(out["id"])            # uuid was generated

    def test_reply_resolves_ref(self):
        seen = {1: {"msg_id": "u-99", "from": "Bob#1234"}}
        out = parse_command(".reply 1 got it", seen, "Alice#5678")
        self.assertEqual(out["from"], "Alice#5678")
        self.assertEqual(out["reply_to"], "u-99")
        self.assertEqual(out["to"], "Bob#1234")
        self.assertEqual(out["body"], "got it")

    def test_reply_unknown_ref_is_error(self):
        out = parse_command(".reply 7 hi", {}, "Alice#5678")
        self.assertEqual(out["type"], "_local")
        self.assertEqual(out["action"], "error")

    def test_list_exit(self):
        self.assertEqual(parse_command(".list", {}, "Alice#5678")["action"], "list")
        self.assertEqual(parse_command(".exit", {}, "Alice#5678")["type"], "EXIT")

    def test_bare_text_hints(self):
        out = parse_command("hello?", {}, "Alice#5678")
        self.assertEqual(out["action"], "error")

    def test_malformed_msg_is_error(self):
        self.assertEqual(parse_command(".msg", {}, "Alice#5678")["action"], "error")
        self.assertEqual(parse_command(".msg OnlyId", {}, "Alice#5678")["action"], "error")

    def test_msg_rejects_whitespace_recipient_or_body(self):
        self.assertEqual(parse_command(".msg    hello", {}, "Alice#5678")["action"], "error")
        self.assertEqual(parse_command(".msg Bob#1234    ", {}, "Alice#5678")["action"], "error")

    def test_reply_rejects_whitespace_body(self):
        seen = {1: {"msg_id": "u-99", "from": "Bob#1234"}}
        self.assertEqual(parse_command(".reply 1    ", seen, "Alice#5678")["action"], "error")

    def test_rejects_values_that_would_be_fatal_protocol_errors(self):
        too_long_id = "x" * 65
        self.assertEqual(
            parse_command(
                f".msg {too_long_id} hello", {}, "Alice#5678"
            )["action"],
            "error",
        )
        self.assertEqual(
            parse_command(
                f".msg Bob#1234 {'x' * 4097}", {}, "Alice#5678"
            )["action"],
            "error",
        )
        seen = {1: {"msg_id": "u-99", "from": "Bob#1234"}}
        self.assertEqual(
            parse_command(
                f".reply 1 {'x' * 4097}", seen, "Alice#5678"
            )["action"],
            "error",
        )

if __name__ == "__main__":
    unittest.main()
