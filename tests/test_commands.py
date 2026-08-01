import unittest
from relay.commands import parse_command

class TestParse(unittest.TestCase):
    def test_msg(self):
        out = parse_command(".msg Bob#1234 hello there", {}, "Alice#5678")
        self.assertEqual(out["type"], "DM")
        self.assertNotIn("from", out)
        self.assertEqual(out["to"], "Bob#1234")
        self.assertEqual(out["body"], "hello there")
        self.assertIsNone(out["reply_to"])
        self.assertTrue(out["id"])            # uuid was generated

    def test_reply_resolves_ref(self):
        seen = {1: {"msg_id": "u-99", "from": "Bob#1234"}}
        out = parse_command(".reply 1 got it", seen, "Alice#5678")
        self.assertNotIn("from", out)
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

class TestRetryAndReconnect(unittest.TestCase):
    def parse(self, line):
        return parse_command(line, {}, "Alice#5678")

    def test_retry_returns_the_record_number_for_the_controller(self):
        out = self.parse(".retry 3")

        # Resolving the record needs live roster/history state, so the pure
        # parser only reports which record the user meant.
        self.assertEqual(out["type"], "_local")
        self.assertEqual(out["action"], "retry")
        self.assertEqual(out["number"], 3)
        self.assertIsInstance(out["number"], int)

    def test_retry_accepts_surrounding_whitespace(self):
        self.assertEqual(self.parse(".retry   7  ")["number"], 7)

    def test_malformed_retry_is_an_error_not_a_retry(self):
        for line in (".retry", ".retry ", ".retry -1", ".retry x",
                     ".retry 1.5", ".retry 2 extra", ".retryX 1"):
            with self.subTest(line=line):
                out = self.parse(line)
                self.assertEqual(out["action"], "error", line)
                self.assertNotIn("number", out)

    def test_reconnect_is_a_local_action(self):
        out = self.parse(".reconnect")

        self.assertEqual(out["type"], "_local")
        self.assertEqual(out["action"], "reconnect")

    def test_help_lists_every_supported_command(self):
        detail = self.parse("nonsense")["detail"]

        for command in (".list", ".msg", ".reply", ".retry", ".reconnect",
                        ".exit"):
            self.assertIn(command, detail)


if __name__ == "__main__":
    unittest.main()
