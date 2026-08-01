"""Browser E2E: the real web client, over real WSS, against the real server.

Everything in tests/ that touches the browser client executes web/chat.js in a
Node VM with a fake DOM and fake sockets. This suite is the other half of that
bargain: a real Chromium loads web/index.html over HTTP, connects wss:// to a
real `server.py` subprocess, and every assertion is made against what a user
would actually see. The injected-failure scenario here is the plan's automated
real-socket fault test — the injector closes a genuine WebSocket beneath a
genuine browser, which no in-process FakeSession can represent.

Hard-fail policy: if Playwright or Chromium is missing, this suite ERRORS — it
never skips. A skipped test is a test that cannot fail, and this suite guards
completion criteria (the ws:// gate, injected failure driving reconnect) that
have no other behavioural coverage in a real browser.

Run:
    python -m pip install -r requirements-dev.txt
    python -m playwright install chromium
    python -m unittest discover -s e2e -t . -v
"""
import json
import queue
import re
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.request
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from relay.auth import create_password_record          # noqa: E402
from relay.protocol import FrameDecoder, encode_frame  # noqa: E402

# A missing Playwright is an ImportError, which unittest reports as a loader
# ERROR: the job fails. Deliberately no try/except-skip around this.
from playwright.sync_api import Error as PlaywrightError  # noqa: E402
from playwright.sync_api import expect, sync_playwright   # noqa: E402

PASSWORD = "correct horse battery staple"
USERS = ("alice", "bob", "carol")
CERT = ROOT / "certs" / "dev.crt"
KEY = ROOT / "certs" / "dev.key"
# CI machines are slow; every wait is a ceiling, not a duration.
expect.set_options(timeout=15_000)

_playwright = None
_browser = None
_users_file = None
_tmpdir = None


def setUpModule():
    global _playwright, _browser, _users_file, _tmpdir
    if not CERT.is_file() or not KEY.is_file():
        raise AssertionError(
            "certs/dev.crt or certs/dev.key is missing. "
            "Run: python certs/make_certs.py"
        )
    _tmpdir = tempfile.TemporaryDirectory(prefix="relay-e2e-")
    _users_file = Path(_tmpdir.name) / "users.json"
    _users_file.write_text(json.dumps({
        "version": 1,
        "users": {name: create_password_record(PASSWORD) for name in USERS},
    }), encoding="utf-8")
    _playwright = sync_playwright().start()
    try:
        # --ignore-certificate-errors: the dev certificate is self-signed and
        # Chromium's cert prompt cannot be scripted for a WebSocket handshake.
        # This relaxation is test-only and browser-side only; rejection of
        # untrusted certificates is covered by tests/test_integration_tls.py,
        # including its positive control.
        _browser = _playwright.chromium.launch(
            args=["--ignore-certificate-errors"]
        )
    except PlaywrightError as exc:
        _playwright.stop()
        raise AssertionError(
            "Chromium is not installed for Playwright, so the browser E2E "
            "suite cannot run. This is a hard failure by design — a skip "
            "here would silently drop the only real-browser coverage of the "
            "ws:// gate and the injected-failure reconnect. "
            "Run: python -m playwright install chromium"
        ) from exc


def tearDownModule():
    if _browser is not None:
        _browser.close()
    if _playwright is not None:
        _playwright.stop()
    if _tmpdir is not None:
        _tmpdir.cleanup()


def free_port() -> int:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


def wait_until(predicate, timeout=15, message="condition not met"):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        result = predicate()
        if result:
            return result
        time.sleep(0.05)
    raise AssertionError(message)


class RelayServer:
    """One real `python server.py` subprocess on loopback TLS ports."""

    def __init__(self, *, static_port, fail_delivery_on=None,
                 heartbeat=None):
        self.port = free_port()
        self.ws_port = free_port()
        self.observe_port = free_port()
        self.log = tempfile.NamedTemporaryFile(
            mode="w+", encoding="utf-8", suffix=".log", delete=False
        )
        command = [
            sys.executable, str(ROOT / "server.py"),
            "--host", "127.0.0.1",
            "--port", str(self.port),
            "--ws-port", str(self.ws_port),
            "--observe-port", str(self.observe_port),
            "--users", str(_users_file),
            "--audit-log", str(Path(_tmpdir.name) / "audit.jsonl"),
            "--ws-origin", f"http://127.0.0.1:{static_port}",
        ]
        if fail_delivery_on is not None:
            command += ["--enable-local-fault-injection",
                        "--fail-delivery-on", str(fail_delivery_on)]
        if heartbeat is not None:
            interval, deadline = heartbeat
            command += ["--heartbeat-interval", str(interval),
                        "--heartbeat-timeout", str(deadline)]
        self.process = subprocess.Popen(
            command, cwd=str(ROOT),
            stdout=self.log, stderr=subprocess.STDOUT,
        )
        try:
            self._await_ready()
        except Exception:
            self.stop()
            raise

    def _await_ready(self):
        # The observability listener starts before serve_tcp; the TCP listener
        # is the last thing main() starts, so it is the readiness signal.
        wait_until(lambda: self._observing(), 20,
                   f"observability never came up:\n{self.tail()}")
        wait_until(lambda: self._accepting(self.port), 20,
                   f"relay TCP listener never came up:\n{self.tail()}")

    def _observing(self):
        if self.process.poll() is not None:
            raise AssertionError(
                f"server exited {self.process.returncode}:\n{self.tail()}"
            )
        try:
            self.snapshot()
            return True
        except OSError:
            return False

    @staticmethod
    def _accepting(port):
        try:
            socket.create_connection(("127.0.0.1", port), timeout=0.5).close()
            return True
        except OSError:
            return False

    def snapshot(self) -> dict:
        with urllib.request.urlopen(
            f"http://127.0.0.1:{self.observe_port}/api/snapshot", timeout=5
        ) as response:
            return json.loads(response.read())

    def read_event_stream(self, max_seconds=2.0) -> str:
        """Read the raw SSE byte stream for a bounded time."""
        sock = socket.create_connection(
            ("127.0.0.1", self.observe_port), timeout=max_seconds
        )
        collected = b""
        try:
            sock.sendall(
                b"GET /api/events HTTP/1.1\r\n"
                b"Host: 127.0.0.1\r\nLast-Event-ID: 0\r\n\r\n"
            )
            deadline = time.monotonic() + max_seconds
            while time.monotonic() < deadline:
                sock.settimeout(max(0.1, deadline - time.monotonic()))
                try:
                    chunk = sock.recv(65536)
                except socket.timeout:
                    break
                if not chunk:
                    break
                collected += chunk
        finally:
            sock.close()
        return collected.decode("utf-8", "replace")

    def tail(self) -> str:
        try:
            self.log.flush()
            return Path(self.log.name).read_text(encoding="utf-8")[-2000:]
        except OSError:
            return "<no server log>"

    def stop(self):
        if self.process.poll() is None:
            self.process.terminate()
            try:
                self.process.wait(10)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait(10)
        self.log.close()


class StaticSite:
    """Serves web/ the way the documented workflow does (python -m http.server)."""

    def __init__(self):
        handler = type(
            "WebRootHandler", (SimpleHTTPRequestHandler,),
            {"directory": str(ROOT / "web"),
             "log_message": lambda self, *args: None},
        )
        # SimpleHTTPRequestHandler resolves `directory` at __init__ time.
        def factory(*args, **kwargs):
            return handler(*args, directory=str(ROOT / "web"), **kwargs)
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), factory)
        self.port = self.httpd.server_address[1]
        self.thread = threading.Thread(
            target=self.httpd.serve_forever, name="e2e-static", daemon=True
        )
        self.thread.start()

    def stop(self):
        self.httpd.shutdown()
        self.httpd.server_close()
        self.thread.join(5)


class PausableProxy:
    """A loopback TCP relay that can stop forwarding, then cut its streams.

    This is how the suite makes "connection lost with a DM in flight"
    deterministic: pause forwarding, let the browser send (its write lands in
    kernel buffers and never reaches the server), then cut. No timing window,
    no signal games, and the TLS stream passes through untouched.
    """

    def __init__(self, upstream_port):
        self.upstream_port = upstream_port
        self.paused = threading.Event()
        self._pairs = []
        self._lock = threading.Lock()
        self.listener = socket.socket()
        self.listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen(8)
        self.port = self.listener.getsockname()[1]
        self._stopping = threading.Event()
        self.thread = threading.Thread(
            target=self._accept_loop, name="e2e-proxy", daemon=True
        )
        self.thread.start()

    def _accept_loop(self):
        while not self._stopping.is_set():
            try:
                client, _ = self.listener.accept()
            except OSError:
                return
            try:
                upstream = socket.create_connection(
                    ("127.0.0.1", self.upstream_port), timeout=5
                )
            except OSError:
                client.close()
                continue
            with self._lock:
                self._pairs.append((client, upstream))
            for source, sink in ((client, upstream), (upstream, client)):
                threading.Thread(
                    target=self._pump, args=(source, sink),
                    name="e2e-proxy-pump", daemon=True,
                ).start()

    def _pump(self, source, sink):
        try:
            while True:
                source.settimeout(0.2)
                try:
                    data = source.recv(65536)
                except socket.timeout:
                    continue
                if not data:
                    break
                # The hold sits BETWEEN recv and forward: a pump that was
                # already parked inside recv() when pause was set would
                # otherwise wake up holding the frozen bytes and forward
                # them anyway. Held bytes die with the sockets on cut(),
                # which is the semantics of a genuine mid-flight loss.
                while self.paused.is_set():
                    time.sleep(0.02)
                sink.sendall(data)
        except OSError:
            pass
        finally:
            for peer in (source, sink):
                try:
                    peer.close()
                except OSError:
                    pass

    def cut(self):
        """Close every live stream; new connections still work (unpaused).

        Order matters: the sockets must be dead BEFORE the pumps are
        unpaused. A pump parked in the pause loop with held bytes polls
        `paused` every 20ms; unpausing first opens a window where such a
        pump wakes between clear() and close() and forwards the "stranded"
        bytes to the server after all — observed as dm.accepted becoming 1
        when the clear->close gap is widened. Closing first means a woken
        pump can only die on sendall(), which is the promised semantics.
        """
        with self._lock:
            pairs, self._pairs = self._pairs, []
        for client, upstream in pairs:
            for peer in (client, upstream):
                try:
                    peer.close()
                except OSError:
                    pass
        self.paused.clear()

    def stop(self):
        self._stopping.set()
        self.listener.close()
        self.cut()


class TcpUser:
    """A terminal-shaped participant: real TLS/TCP, answers PING, tracks state.

    Every SSL operation — send and receive alike — happens on the single pump
    thread; `send()` only enqueues. This is not a style choice: an earlier
    version of this harness wrote from the caller's thread while the pump read
    in TIMEOUT mode (``settimeout`` puts the fd in non-blocking mode, so
    SSL_read runs WANT_READ retry loops with partially consumed internal
    state), and that specific overlap — a timeout-mode read concurrent with a
    write on one SSL object — lost the AUTH frame silently about one
    connection in twenty, surfacing under repetition as
    ``ssl.SSLError: [BIO: UNINITIALIZED]``. Production never combines those
    two: its concurrent-reader states use blocking reads with lock-serialized
    writes, and its timeout-mode reads are single-threaded — the verified
    boundary is written up in docs/security.md ("TLS objects and threads").
    Do not reintroduce a second thread that touches ``self.sock`` here: this
    harness has no reason to run near that edge at all.
    """

    def __init__(self, port, username):
        context = ssl.create_default_context(cafile=str(CERT))
        raw = socket.create_connection(("127.0.0.1", port), timeout=10)
        self.sock = context.wrap_socket(raw, server_hostname="127.0.0.1")
        self.decoder = FrameDecoder()
        self.inbox = []
        self.roster = []
        self.outbox = queue.SimpleQueue()
        self.identity = None
        self._lock = threading.Lock()
        self._stopped = threading.Event()
        self.thread = threading.Thread(
            target=self._pump, name=f"e2e-tcp-{username}", daemon=True
        )
        self.thread.start()
        self.send({
            "type": "AUTH", "protocol_version": 3,
            "request_id": f"auth-{username}",
            "username": username, "password": PASSWORD,
        })
        success = self.expect_message(
            lambda m: m["type"] == "AUTH_SUCCESS"
        )
        self.identity = success["id"]

    def send(self, message):
        """Queue a message; the pump thread performs the actual SSL write."""
        self.outbox.put(message)

    def _pump(self):
        try:
            while not self._stopped.is_set():
                try:
                    while True:
                        self.sock.sendall(
                            encode_frame(self.outbox.get_nowait())
                        )
                except queue.Empty:
                    pass
                self.sock.settimeout(0.1)
                try:
                    data = self.sock.recv(65536)
                except socket.timeout:
                    continue
                except OSError:
                    return
                if not data:
                    return
                for message in self.decoder.feed(data):
                    if message["type"] == "PING":
                        self.outbox.put({"type": "PONG",
                                         "ping_id": message["ping_id"]})
                    with self._lock:
                        if message["type"] == "CLIENT_LIST":
                            self.roster = list(message["clients"])
                        self.inbox.append(message)
        except OSError:
            pass
        finally:
            self._stopped.set()

    def expect_message(self, predicate, timeout=15, description="message"):
        def find():
            with self._lock:
                for index, message in enumerate(self.inbox):
                    if predicate(message):
                        return self.inbox.pop(index)
            return None
        return wait_until(
            find, timeout, f"no {description}; inbox: {self._peek()}"
        )

    def expect_outcome(self, msg_id, outcome, timeout=15):
        return self.expect_message(
            lambda m: (m["type"] == "DM_OUTCOME"
                       and m["msg_id"] == msg_id
                       and m["outcome"] == outcome),
            timeout, f"DM_OUTCOME/{outcome} for {msg_id}",
        )

    def wait_for_peer(self, username, timeout=15):
        def present():
            with self._lock:
                for peer in self.roster:
                    if peer.startswith(f"{username}#"):
                        return peer
            return None
        return wait_until(
            present, timeout, f"{username} never appeared in the roster"
        )

    def _peek(self):
        with self._lock:
            return [m["type"] for m in self.inbox]

    def close(self):
        self._stopped.set()
        try:
            self.sock.close()
        except OSError:
            pass
        self.thread.join(2)


class BrowserE2E(unittest.TestCase):
    """Shared plumbing: one static site per test class, pages per test."""

    @classmethod
    def setUpClass(cls):
        cls.site = StaticSite()

    @classmethod
    def tearDownClass(cls):
        cls.site.stop()

    def open_page(self):
        context = _browser.new_context(ignore_https_errors=True)
        self.addCleanup(context.close)
        page = context.new_page()
        page.goto(f"http://127.0.0.1:{self.site.port}/index.html")
        return page

    def join(self, page, username, ws_port):
        page.fill("#username", username)
        page.fill("#password", PASSWORD)
        page.fill("#server", f"wss://127.0.0.1:{ws_port}")
        page.click("#connect")
        expect(page.locator("#signal")).to_have_attribute(
            "data-state", "online"
        )
        identity = page.locator("#me").inner_text().strip()
        self.assertTrue(
            identity.startswith(f"{username}#"),
            f"unexpected identity {identity!r}",
        )
        return identity

    def select_peer(self, page, peer_id):
        page.locator("#clients button", has_text=peer_id).click()

    def outcome_locator(self, page, body):
        return (page.locator("#messages li.me", has_text=body)
                .locator(".ticks"))

    def expect_outcome_label(self, ticks, outcome, visible_word):
        """The state is the attribute; the label is what a human reads.

        Both matter: data-outcome pins the exact client state, and the text
        assertion proves the plan's visible-label requirement (words, not
        ticks or colour alone).
        """
        expect(ticks).to_have_attribute("data-outcome", outcome)
        expect(ticks).to_contain_text(visible_word)

    def record_status_states(self, page):
        """Record every #signal state transition; polling would race them."""
        page.evaluate("""() => {
            window.__states = [];
            const signal = document.getElementById("signal");
            new MutationObserver(() => {
                window.__states.push({
                    state: signal.getAttribute("data-state"),
                    text: signal.textContent,
                });
            }).observe(signal, {
                attributes: true, childList: true, subtree: true,
            });
        }""")

    def recorded_states(self, page):
        return page.evaluate("() => window.__states || []")


class TestBrowserOverRealWss(BrowserE2E):
    def start_server(self, **kwargs):
        server = RelayServer(static_port=self.site.port, **kwargs)
        self.addCleanup(server.stop)
        return server

    def test_authenticates_over_wss_and_gets_a_connection_scoped_identity(self):
        server = self.start_server()
        page = self.open_page()

        identity = self.join(page, "alice", server.ws_port)

        expect(page.locator("#app")).to_be_visible()
        expect(page.locator("#join")).to_be_hidden()
        sessions = server.snapshot()["sessions"]
        self.assertIn(identity, [s["identity"] for s in sessions])
        self.assertEqual(
            [s["transport"] for s in sessions if s["identity"] == identity],
            ["ws"],
        )

    def test_cross_transport_dm_with_visible_outcome_labels_reaching_read(self):
        server = self.start_server()
        alice = TcpUser(server.port, "alice")
        self.addCleanup(alice.close)
        page = self.open_page()
        bob_id = self.join(page, "bob", server.ws_port)
        alice.wait_for_peer("bob")

        # Browser -> TCP: every label a user would see, ending in read.
        self.select_peer(page, alice.identity)
        page.fill("#input", "hello from the browser")
        page.click("#composer button")
        delivered = alice.expect_message(
            lambda m: m["type"] == "DM"
            and m["body"] == "hello from the browser"
        )
        self.assertEqual(delivered["from"], bob_id)
        ticks = self.outcome_locator(page, "hello from the browser")
        self.expect_outcome_label(ticks, "DELIVERED", "✓ delivered")
        alice.send({"type": "ACK_READ", "request_id": "read-1",
                    "msg_id": delivered["id"]})
        self.expect_outcome_label(ticks, "READ", "✓✓ read")

        # TCP -> browser: the message renders as text, and reading it in the
        # selected conversation drives the READ outcome back to the sender.
        alice.send({"type": "DM", "id": "tcp-dm-1", "to": bob_id,
                    "body": "hello from the terminal", "reply_to": None})
        alice.expect_outcome("tcp-dm-1", "ACCEPTED")
        alice.expect_outcome("tcp-dm-1", "DELIVERED")
        expect(page.locator("#messages li.them",
                            has_text="hello from the terminal")
               ).to_be_visible()
        alice.expect_outcome("tcp-dm-1", "READ")

    def test_heartbeat_is_answered_on_the_receiver_path(self):
        # Interval + deadline of 1.2s: an unanswered PING evicts well inside
        # the window this test stays online, so survival proves PONG.
        server = self.start_server(heartbeat=(0.6, 0.6))
        page = self.open_page()
        identity = self.join(page, "bob", server.ws_port)

        page.wait_for_timeout(3000)   # several full PING/PONG cycles

        expect(page.locator("#signal")).to_have_attribute(
            "data-state", "online"
        )
        snapshot = server.snapshot()
        self.assertIn(identity, [s["identity"] for s in snapshot["sessions"]])
        self.assertGreaterEqual(
            snapshot["counters"].get("heartbeat.rtt", 0), 1,
            "no PONG round-trip was ever measured",
        )
        self.assertEqual(
            snapshot["counters"].get("heartbeat.timeout", 0), 0,
            "the browser missed a heartbeat deadline",
        )

    def test_observability_redacts_live_browser_traffic(self):
        server = self.start_server()
        alice = TcpUser(server.port, "alice")
        self.addCleanup(alice.close)
        page = self.open_page()
        bob_id = self.join(page, "bob", server.ws_port)
        alice.wait_for_peer("bob")

        secret_body = "the observability dashboard must never see this body"
        self.select_peer(page, alice.identity)
        page.fill("#input", secret_body)
        page.click("#composer button")
        alice.expect_message(
            lambda m: m["type"] == "DM" and m["body"] == secret_body
        )

        snapshot_text = json.dumps(server.snapshot())
        stream_text = server.read_event_stream()
        for channel, text in (("snapshot", snapshot_text),
                              ("event stream", stream_text)):
            self.assertNotIn(PASSWORD, text, f"password leaked to {channel}")
            self.assertNotIn(secret_body, text, f"body leaked to {channel}")
        # Positive control: the channels carry real data, so the absence
        # above is redaction rather than emptiness.
        self.assertIn(bob_id, snapshot_text)
        self.assertIn("dm.accepted", snapshot_text)
        self.assertIn("event_seq", stream_text)

    def test_remote_plaintext_ws_url_is_refused_by_the_real_url_parser(self):
        # No server at all: the gate must refuse before any socket exists.
        page = self.open_page()
        page.fill("#username", "alice")
        page.fill("#password", PASSWORD)
        # 203.0.113.7 is TEST-NET-3: unambiguously not loopback, never routed.
        page.fill("#server", "ws://203.0.113.7:12001")
        page.click("#connect")

        error = page.locator("#join-error")
        expect(error).to_be_visible()
        expect(error).to_contain_text("unencrypted ws://")
        expect(page.locator("#signal")).to_have_attribute(
            "data-state", "offline"
        )
        # The refusal drops the credentials, so a later reconnect cannot
        # accidentally replay them over plaintext.
        self.assertEqual(
            page.evaluate("() => document.getElementById('password').value"),
            "",
        )


class TestInjectedDeliveryFailure(BrowserE2E):
    """The automated real-socket fault test.

    The injector closes a genuine WebSocket under a genuine Chromium
    immediately before the second valid delivery write. Everything the manual
    evidence run will capture by hand is asserted here mechanically: the
    sender's correlated FAILED outcome, the recipient's bounded reconnect and
    new identity, no implicit resend, and the explicit retry under a new id.
    """

    def start_server(self, fail_on=2):
        server = RelayServer(
            static_port=self.site.port, fail_delivery_on=fail_on
        )
        self.addCleanup(server.stop)
        return server

    def test_injected_failure_fails_sender_and_drives_browser_reconnect(self):
        server = self.start_server(fail_on=2)
        alice = TcpUser(server.port, "alice")
        self.addCleanup(alice.close)
        page = self.open_page()
        old_identity = self.join(page, "bob", server.ws_port)
        bob_id = alice.wait_for_peer("bob")
        # Bob opens the conversation so incoming bodies render in the page.
        self.select_peer(page, alice.identity)
        self.record_status_states(page)

        # Delivery 1: the baseline, proving the path works before the fault.
        alice.send({"type": "DM", "id": "dm-1", "to": bob_id,
                    "body": "baseline delivery", "reply_to": None})
        alice.expect_outcome("dm-1", "DELIVERED")
        expect(page.locator("#messages li.them",
                            has_text="baseline delivery")).to_be_visible()

        # Delivery 2: the injector closes Bob's real socket before the write.
        alice.send({"type": "DM", "id": "dm-2", "to": bob_id,
                    "body": "the message the fault drops", "reply_to": None})
        alice.expect_outcome("dm-2", "ACCEPTED")
        failed = alice.expect_outcome("dm-2", "FAILED")
        self.assertEqual(failed["code"], "DELIVERY_FAILED")
        self.assertTrue(failed["retryable"])

        # The browser reconnects within the bounded policy and reauthenticates
        # as a NEW connection-scoped identity.
        expect(page.locator("#signal")).to_have_attribute(
            "data-state", "online"
        )
        new_identity = page.locator("#me").inner_text().strip()
        self.assertTrue(new_identity.startswith("bob#"))
        self.assertNotEqual(new_identity, old_identity)
        states = [s["state"] for s in self.recorded_states(page)]
        self.assertIn(
            "reconnecting-in", states,
            f"no bounded-backoff countdown was shown; states: {states}",
        )
        countdowns = [s["text"] for s in self.recorded_states(page)
                      if s["state"] == "reconnecting-in"]
        self.assertRegex(countdowns[0], r"reconnecting in \d+s \(attempt 1/8\)")

        # The dropped DM was never implicitly resent to the new connection.
        self.assertEqual(
            page.locator("#messages li",
                         has_text="the message the fault drops").count(),
            0,
        )

        # Routing works after recovery: the sender re-targets the NEW identity
        # by hand, which is exactly what the terminal's .retry refusal makes a
        # human do in evidence step 8.
        new_bob = alice.wait_for_peer("bob")
        self.assertEqual(new_bob, new_identity)
        alice.send({"type": "DM", "id": "dm-3", "to": new_bob,
                    "body": "delivered after recovery", "reply_to": None})
        alice.expect_outcome("dm-3", "DELIVERED")
        expect(page.locator("#messages li.them",
                            has_text="delivered after recovery")
               ).to_be_visible()

        # The dashboard saw the whole story, with the right correlation.
        counters = server.snapshot()["counters"]
        self.assertEqual(counters.get("fault.injected"), 1)
        self.assertGreaterEqual(counters.get("dm.failed", 0), 1)
        stream = server.read_event_stream()
        self.assertIn('"fault"', stream)
        self.assertIn("dm-2", stream)

    def test_browser_retry_uses_a_new_id_and_refuses_the_stale_identity(self):
        server = self.start_server(fail_on=2)
        sender = self.open_page()
        recipient = self.open_page()
        alice_id = self.join(sender, "alice", server.ws_port)
        old_bob = self.join(recipient, "bob", server.ws_port)
        # Bob opens the conversation so delivered bodies render in his page.
        self.select_peer(recipient, alice_id)

        # Baseline delivery, then the injected failure on the second DM. Bob
        # has the conversation open, so the baseline runs all the way to READ
        # — asserting the intermediate DELIVERED here would race his receipt.
        self.select_peer(sender, old_bob)
        sender.fill("#input", "first message")
        sender.click("#composer button")
        self.expect_outcome_label(
            self.outcome_locator(sender, "first message"),
            "READ", "✓✓ read",
        )
        sender.fill("#input", "second message")
        sender.click("#composer button")
        ticks = self.outcome_locator(sender, "second message")
        self.expect_outcome_label(ticks, "FAILED", "✕ failed")

        retry = (sender.locator("#messages li.me", has_text="second message")
                 .locator("button.retry"))
        expect(retry).to_be_visible()
        self.assertIn(
            "second message", retry.get_attribute("aria-label"),
            "the retry control does not identify its message accessibly",
        )

        # Wait for Bob to return under a fresh identity, then retry. The old
        # id is stale, so the client must refuse to guess and hand the body
        # back for explicit re-targeting.
        expect(recipient.locator("#signal")).to_have_attribute(
            "data-state", "online"
        )
        new_bob = recipient.locator("#me").inner_text().strip()
        self.assertNotEqual(new_bob, old_bob)
        expect(sender.locator("#clients button", has_text=new_bob)
               ).to_be_visible()
        retry.click()
        self.assertEqual(
            sender.evaluate("() => document.getElementById('input').value"),
            "second message",
            "the stale-recipient refusal must hand the body back",
        )
        expect(sender.locator("#messages li.sys",
                              has_text="is not connected now")).to_be_visible()

        # Explicit re-target and send: delivered exactly once.
        self.select_peer(sender, new_bob)
        sender.click("#composer button")
        recipient.bring_to_front()
        expect(recipient.locator("#messages li.them",
                                 has_text="second message")).to_be_visible()
        self.assertEqual(
            recipient.locator("#messages li.them",
                              has_text="second message").count(),
            1,
            "the retried body arrived more than once",
        )
        # Three distinct DMs reached the server: original, failed, retry.
        # A retry reusing the failed id would have been rejected as a
        # duplicate rather than accepted.
        self.assertEqual(
            server.snapshot()["counters"].get("dm.accepted"), 3
        )


class TestConnectionLossLeavesUnknown(BrowserE2E):
    def test_pending_becomes_unknown_and_only_explicit_retry_resends(self):
        server = RelayServer(static_port=self.site.port)
        self.addCleanup(server.stop)
        proxy = PausableProxy(server.ws_port)
        self.addCleanup(proxy.stop)
        bob = TcpUser(server.port, "bob")
        self.addCleanup(bob.close)

        page = self.open_page()
        self.join(page, "alice", proxy.port)
        bob.wait_for_peer("alice")   # both parties see the shared roster
        self.select_peer(page, bob.identity)

        # Freeze the pipe, send, and confirm the DM is parked at PENDING:
        # the server never saw it, so no outcome can arrive.
        proxy.paused.set()
        page.fill("#input", "stranded in flight")
        page.click("#composer button")
        ticks = self.outcome_locator(page, "stranded in flight")
        self.expect_outcome_label(ticks, "PENDING", "pending")

        # Cut the stream: the in-flight DM becomes UNKNOWN, never FAILED —
        # the client cannot know, so it must say so. Composing is disabled in
        # the same breath (checked first: reconnect re-enables it shortly).
        proxy.cut()
        expect(page.locator("#input")).to_be_disabled()
        self.expect_outcome_label(ticks, "UNKNOWN", "? unknown")

        # Bounded reconnect brings a fresh generation back online.
        expect(page.locator("#signal")).to_have_attribute(
            "data-state", "online"
        )
        expect(page.locator("#input")).to_be_enabled()

        # Nothing was implicitly resent: the server has still accepted zero
        # DMs, and Bob received nothing.
        self.assertEqual(
            server.snapshot()["counters"].get("dm.accepted", 0), 0
        )
        self.expect_outcome_label(ticks, "UNKNOWN", "? unknown")

        # Explicit retry: Bob's identity survived (his connection never
        # dropped), so the retry sends immediately — under a new id, exactly
        # once, while the UNKNOWN record keeps its state as local evidence.
        # The stranded DM's id only ever existed in the browser (the server
        # never saw it), so the new-id property must be checked against the
        # page's own record; `byMsgId` is a top-level binding in chat.js and
        # is therefore reachable from an evaluated script in the same realm.
        # This is the ONE place in the whole corpus where retryMessage itself
        # performs the send — the Node tests only exercise its refusal path,
        # then re-send through the composer, which mints a fresh id anyway.
        stranded_ids = page.evaluate("() => Object.keys(byMsgId)")
        self.assertEqual(len(stranded_ids), 1)
        retry = (page.locator("#messages li.me", has_text="stranded in flight")
                 .locator("button.retry"))
        retry.click()
        delivered = bob.expect_message(
            lambda m: m["type"] == "DM" and m["body"] == "stranded in flight"
        )
        self.assertTrue(delivered["id"])
        self.assertNotEqual(
            delivered["id"], stranded_ids[0],
            "the explicit retry reused the stranded message's id; a retry "
            "must always be a NEW message under a NEW id",
        )
        self.assertEqual(
            server.snapshot()["counters"].get("dm.accepted"), 1,
            "the retry must be the first and only DM the server accepted",
        )
        labels = page.locator("#messages li.me", has_text="stranded in flight")
        self.assertEqual(labels.count(), 2)
        self.expect_outcome_label(
            labels.first.locator(".ticks"), "UNKNOWN", "? unknown"
        )
        # The retried copy progresses on its own; the old record never moves.
        expect(labels.last.locator(".ticks")).to_have_attribute(
            "data-outcome", re.compile("ACCEPTED|DELIVERED|READ")
        )


if __name__ == "__main__":
    unittest.main()
