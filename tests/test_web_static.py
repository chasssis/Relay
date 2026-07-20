from pathlib import Path
import unittest


ROOT = Path(__file__).parent.parent


class TestWebStateAndLayout(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.js = (ROOT / "web" / "chat.js").read_text(encoding="utf-8")
        cls.css = (ROOT / "web" / "style.css").read_text(encoding="utf-8")
        cls.html = (ROOT / "web" / "index.html").read_text(encoding="utf-8")

    def test_read_receipts_require_visible_active_peer(self):
        self.assertIn('document.visibilityState !== "visible"', self.js)
        self.assertIn('document.addEventListener("visibilitychange"', self.js)
        self.assertIn("acknowledgedReadIds", self.js)

    def test_reply_and_outgoing_render_are_send_scoped(self):
        self.assertIn("replyTo = { peerId, msgId:", self.js)
        self.assertIn("if (!send(msg)) return;", self.js)

    def test_replaced_socket_events_are_ignored(self):
        self.assertIn("ws = socket;", self.js)
        self.assertGreaterEqual(self.js.count("if (socket !== ws) return;"), 4)

    def test_mobile_sidebar_has_three_contained_rows(self):
        self.assertIn('grid-template-areas: "signal" "peers" "identity"', self.css)
        self.assertIn("overflow-x: auto", self.css)
        self.assertIn("grid-template-columns: minmax(0, 1fr)", self.css)

    def test_composer_is_named(self):
        self.assertIn('aria-label="Message composer"', self.html)
        self.assertIn('maxlength="4096"', self.html)

    def test_login_uses_password_field_and_secure_websocket_default(self):
        self.assertIn('id="password" type="password"', self.html)
        self.assertIn('autocomplete="current-password"', self.html)
        self.assertIn('`wss://${location.hostname', self.js)
        self.assertIn('type: "AUTH"', self.js)
        self.assertIn('$("password").value = "";', self.js)


if __name__ == "__main__":
    unittest.main()
