import unittest
from relay.commands import parse_command

class TestParse(unittest.TestCase):
    def test_msg(self):
        out = parse_command(".msg Bob#1234 hello there", {})
        self.assertEqual(out["type"], "DM")
        self.assertEqual(out["to"], "Bob#1234")
        self.assertEqual(out["body"], "hello there")
        self.assertIsNone(out["reply_to"])
        self.assertTrue(out["id"])            # uuid was generated

    def test_reply_resolves_ref(self):
        seen = {1: {"msg_id": "u-99", "from": "Bob#1234"}}
        out = parse_command(".reply 1 got it", seen)
        self.assertEqual(out["reply_to"], "u-99")
        self.assertEqual(out["to"], "Bob#1234")
        self.assertEqual(out["body"], "got it")

    def test_reply_unknown_ref_is_error(self):
        out = parse_command(".reply 7 hi", {})
        self.assertEqual(out["type"], "_local")
        self.assertEqual(out["action"], "error")

    def test_list_exit(self):
        self.assertEqual(parse_command(".list", {})["action"], "list")
        self.assertEqual(parse_command(".exit", {})["type"], "EXIT")

    def test_bare_text_hints(self):
        out = parse_command("hello?", {})
        self.assertEqual(out["action"], "error")

    def test_malformed_msg_is_error(self):
        self.assertEqual(parse_command(".msg", {})["action"], "error")
        self.assertEqual(parse_command(".msg OnlyId", {})["action"], "error")

    def test_msg_rejects_whitespace_recipient_or_body(self):
        self.assertEqual(parse_command(".msg    hello", {})["action"], "error")
        self.assertEqual(parse_command(".msg Bob#1234    ", {})["action"], "error")

    def test_reply_rejects_whitespace_body(self):
        seen = {1: {"msg_id": "u-99", "from": "Bob#1234"}}
        self.assertEqual(parse_command(".reply 1    ", seen)["action"], "error")

if __name__ == "__main__":
    unittest.main()
