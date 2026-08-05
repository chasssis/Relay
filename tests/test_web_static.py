import json
from pathlib import Path
import shutil
import subprocess
import textwrap
import unittest

import client


ROOT = Path(__file__).parent.parent

# Shared fake DOM, WebSocket, and timer environment for the browser client.
# Timers are captured rather than fired so a test decides exactly when a
# reconnect happens; `runTimers()` fires the pending ones.
HARNESS_PRELUDE = r"""
const fs = require("fs");
const vm = require("vm");

class FakeElement {
  constructor(id = "") {
    this.id = id;
    this.listeners = {};
    this.children = [];
    this.classList = {
      add() {}, remove() {}, toggle() {},
    };
    this.textContent = "";
    this.value = "";
    this.hidden = false;
    this.disabled = false;
    this.className = "";
    this.attributes = {};
    this.button = null;
  }
  addEventListener(type, listener) {
    (this.listeners[type] ||= []).push(listener);
  }
  dispatch(type, event = {}) {
    const fullEvent = { preventDefault() {}, ...event };
    for (const listener of this.listeners[type] || []) listener(fullEvent);
  }
  append(...children) {
    for (const child of children) { child.parent = this; this.children.push(child); }
  }
  remove() {
    const siblings = this.parent?.children;
    if (siblings) siblings.splice(siblings.indexOf(this), 1);
  }
  replaceChildren(...children) { this.children = [...children]; }
  querySelector(selector) {
    if (selector === "button") {
      return this.button ||= new FakeElement(`${this.id}-button`);
    }
    if (selector === ".ticks") return findByClass(this, "ticks");
    return null;
  }
  setAttribute(name, value) { this.attributes[name] = value; }
  getAttribute(name) { return this.attributes[name]; }
  focus() {}
  get scrollHeight() { return this.children.length; }
  set scrollTop(value) { this._scrollTop = value; }
}

function findByClass(element, className) {
  if (element?.className === className) return element;
  for (const child of element?.children || []) {
    const found = findByClass(child, className);
    if (found) return found;
  }
  return null;
}

function collect(element, className, found = []) {
  if (element?.className === className) found.push(element);
  for (const child of element?.children || []) collect(child, className, found);
  return found;
}

const ids = [
  "server", "join-form", "username", "password", "connect",
  "join-error", "me", "join", "app", "chat", "signal",
  "input", "composer", "messages", "clients", "peer-head",
  "reply-quote", "reply-bar", "cancel-reply", "exit", "reconnect",
];
const elements = Object.fromEntries(ids.map((id) => [id, new FakeElement(id)]));
const document = {
  visibilityState: "visible",
  getElementById: (id) => elements[id],
  createElement: () => new FakeElement(),
  createTextNode: (text) => ({ textContent: text }),
  addEventListener() {},
};

let socket;
const sockets = [];
class FakeWebSocket {
  static CONNECTING = 0;
  static OPEN = 1;
  static CLOSING = 2;
  static CLOSED = 3;
  constructor(url) {
    this.url = url;
    this.readyState = FakeWebSocket.CONNECTING;
    this.listeners = {};
    this.sent = [];
    this.closeCalls = 0;
    socket = this;
    sockets.push(this);
  }
  addEventListener(type, listener) {
    (this.listeners[type] ||= []).push(listener);
  }
  emit(type, event = {}) {
    for (const listener of this.listeners[type] || []) listener(event);
  }
  open() {
    this.readyState = FakeWebSocket.OPEN;
    this.emit("open");
  }
  send(payload) { this.sent.push(JSON.parse(payload)); }
  close() {
    if (this.readyState >= FakeWebSocket.CLOSING) return;
    this.readyState = FakeWebSocket.CLOSING;
    this.closeCalls += 1;
    this.emit("close");
  }
}

let timerId = 0;
const timers = new Map();
const scheduled = [];
function setTimeout(fn, ms) {
  timerId += 1;
  timers.set(timerId, fn);
  scheduled.push(ms);
  return timerId;
}
function clearTimeout(id) { timers.delete(id); }
function setInterval(fn, ms) { return setTimeout(fn, ms); }
function clearInterval(id) { clearTimeout(id); }
function runTimers() {
  const pending = [...timers.entries()];
  timers.clear();
  for (const [, fn] of pending) fn();
}

let nextId = 0;
const context = {
  console,
  crypto: { randomUUID: () => `id-${++nextId}` },
  document,
  location: { hostname: "127.0.0.1", reload() {} },
  WebSocket: FakeWebSocket,
  URL,
  setTimeout, clearTimeout, setInterval, clearInterval,
  Math: Object.create(Math, { random: { value: () => 0.5 } }),
  Date,
};
const source = fs.readFileSync(process.argv[1], "utf8");
vm.runInNewContext(source, context, { filename: process.argv[1] });

function join(username = "alice", password = "password") {
  elements.username.value = username;
  elements.password.value = password;
  elements["join-form"].dispatch("submit");
}

let serverSeq = 0;
function resetSeq() { serverSeq = 0; }
function receive(message, target = socket) {
  target.emit("message", { data: JSON.stringify({
    ...message,
    server_time: "2026-07-30T12:34:56Z",
    server_seq: message.server_seq ?? ++serverSeq,
  }) });
}
function authenticate(identity = "alice#1") {
  socket.open();
  receive({ type: "AUTH_SUCCESS", id: identity });
}
"""


def run_harness(scenario, *args):
    """Run one browser scenario under Node and return its JSON result."""
    completed = subprocess.run(
        ["node", "-e", HARNESS_PRELUDE + textwrap.dedent(scenario),
         str(ROOT / "web" / "chat.js"), *args],
        check=True,
        capture_output=True,
        text=True,
    )
    return json.loads(completed.stdout)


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
        self.assertGreaterEqual(self.js.count("socket !== ws"), 4)
        self.assertIn("socket !== ws || serverProtocolFailed", self.js)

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
        self.assertIn("protocol_version: protocolVersion", self.js)
        self.assertIn("request_id: makeRequestId()", self.js)
        self.assertIn('$("password").value = "";', self.js)

    def test_protocol_v3_sequence_and_client_direction_fields(self):
        self.assertIn("expectedServerSeq = 1", self.js)
        self.assertIn("msg.server_seq !== expectedServerSeq", self.js)
        self.assertIn('case "DM_OUTCOME": setOutcome(msg)', self.js)
        self.assertIn('FAILED: "✕ failed"', self.js)
        self.assertNotIn("id: makeMessageId(), from: myId", self.js)
        self.assertNotIn('case "ACK_DELIVERED"', self.js)

    def test_ping_is_answered_on_the_receiver_path(self):
        self.assertIn('case "PING": send({ type: "PONG", ping_id: msg.ping_id })',
                      self.js)

    def test_credentials_are_never_persisted_outside_page_memory(self):
        for forbidden in ("localStorage", "sessionStorage", "document.cookie",
                          "console.log(password", "credentials.password}"):
            self.assertNotIn(forbidden, self.js)
        self.assertIn("function forgetCredentials()", self.js)
        self.assertIn("credentials = null;", self.js)

    def test_reconnect_policy_matches_the_terminal_client(self):
        # Build every expectation from the terminal client's own constants, so
        # this fails if EITHER side changes. Pinning literals on the JS side
        # would make the name a promise the assertion cannot keep.
        delays = ", ".join(
            str(int(delay * 1000)) for delay in client.RECONNECT_DELAYS
        )
        self.assertIn(f"const RECONNECT_DELAYS = [{delays}];", self.js)
        self.assertIn(f"const RECONNECT_JITTER = {client.RECONNECT_JITTER};",
                      self.js)
        self.assertIn(
            f"const STABLE_ONLINE_MS = {int(client.STABLE_ONLINE_SECONDS * 1000)};",
            self.js,
        )
        self.assertIn(
            f"const MAX_PROTOCOL_FAILURES = {client.MAX_PROTOCOL_FAILURES};",
            self.js,
        )
        # Both sides derive the attempt cap from the table rather than
        # restating it, so the two can never drift apart.
        self.assertEqual(client.MAX_RECONNECT_ATTEMPTS,
                         len(client.RECONNECT_DELAYS))
        self.assertIn(
            "const MAX_RECONNECT_ATTEMPTS = RECONNECT_DELAYS.length;", self.js
        )

    @unittest.skipUnless(shutil.which("node"), "Node.js is required")
    def test_authenticated_sequence_violations_close_and_quarantine_socket(self):
        scenario = r"""
            join();
            authenticate();
            receive({ type: "CLIENT_LIST", clients: ["alice#1", "bob#2"],
                      roster_version: 1 });
            elements.clients.children[0].children[0].dispatch("click");

            const badSequences = { duplicate: 2, regression: 1, gap: 9 };
            receive({ type: "CLIENT_LIST", clients: ["alice#1", "bob#2"],
                      roster_version: 2,
                      server_seq: badSequences[process.argv[2]] });
            const renderedAfterFailure = elements.messages.children.length;

            receive({ type: "DM", id: "late", from: "bob#2", to: "alice#1",
                      body: "must not render", reply_to: null });
            const renderedAfterLateMessage = elements.messages.children.length;

            const sentBeforeCompose = socket.sent.length;
            elements.input.value = "must not send";
            elements.composer.dispatch("submit");
            console.log(JSON.stringify({
              closeCalls: socket.closeCalls,
              inputDisabled: elements.input.disabled,
              composeDisabled: elements.composer.querySelector("button").disabled,
              offline: elements.signal.textContent.includes("reconnecting"),
              lateMessageIgnored: renderedAfterLateMessage === renderedAfterFailure,
              sendBlocked: socket.sent.length === sentBeforeCompose,
              outgoingNotRendered: !elements.messages.children.some(
                (child) => child.className === "me"
              ),
            }));
        """
        for case_name in ("duplicate", "regression", "gap"):
            with self.subTest(case=case_name):
                self.assertEqual(run_harness(scenario, case_name), {
                    "closeCalls": 1,
                    "inputDisabled": True,
                    "composeDisabled": True,
                    "offline": True,
                    "lateMessageIgnored": True,
                    "sendBlocked": True,
                    "outgoingNotRendered": True,
                })

    @unittest.skipUnless(shutil.which("node"), "Node.js is required")
    def test_duplicate_failure_cannot_downgrade_delivered_or_read(self):
        scenario = r"""
            join();
            authenticate();
            receive({ type: "CLIENT_LIST", clients: ["alice#1", "bob#2"],
                      roster_version: 1 });
            elements.clients.children[0].children[0].dispatch("click");
            elements.input.value = "hello";
            elements.composer.dispatch("submit");
            const dm = socket.sent[socket.sent.length - 1];
            const ticks = findByClass(elements.messages, "ticks");

            receive({ type: "DM_OUTCOME", msg_id: dm.id, outcome: "ACCEPTED",
                      code: null, detail: null, retryable: false });
            receive({ type: "DM_OUTCOME", msg_id: dm.id, outcome: "DELIVERED",
                      code: null, detail: null, retryable: false });
            const delivered = ticks.textContent;
            receive({ type: "DM_OUTCOME", msg_id: dm.id, outcome: "FAILED",
                      code: "DUPLICATE_MESSAGE_ID",
                      detail: "message id already exists", retryable: false });
            const afterDeliveredDuplicate = ticks.textContent;

            receive({ type: "DM_OUTCOME", msg_id: dm.id, outcome: "READ",
                      code: null, detail: null, retryable: false });
            const read = ticks.textContent;
            receive({ type: "DM_OUTCOME", msg_id: dm.id, outcome: "FAILED",
                      code: "DUPLICATE_MESSAGE_ID",
                      detail: "message id already exists", retryable: false });
            const afterReadDuplicate = ticks.textContent;
            const systemText = collect(elements.messages, "sys")
              .map((child) => child.textContent).join("\n");

            console.log(JSON.stringify({
              deliveredStable: delivered === afterDeliveredDuplicate,
              readStable: read === afterReadDuplicate,
              deliveredLabel: delivered.includes("delivered"),
              readLabel: read.includes("read"),
              mentionsDelivered: systemText.includes("remains delivered"),
              mentionsRead: systemText.includes("remains read"),
            }));
        """
        self.assertEqual(run_harness(scenario), {
            "deliveredStable": True,
            "readStable": True,
            "deliveredLabel": True,
            "readLabel": True,
            "mentionsDelivered": True,
            "mentionsRead": True,
        })

    @unittest.skipUnless(shutil.which("node"), "Node.js is required")
    def test_browser_answers_ping_without_rendering_or_user_input(self):
        scenario = r"""
            join();
            authenticate();
            const renderedBefore = elements.messages.children.length;
            const sentBefore = socket.sent.length;
            receive({ type: "PING", ping_id: "ping-abc" });
            const pong = socket.sent[socket.sent.length - 1];
            receive({ type: "CLIENT_LIST", clients: ["alice#1", "bob#2"],
                      roster_version: 1 });
            console.log(JSON.stringify({
              pongType: pong.type,
              pongId: pong.ping_id,
              exactlyOneReply: socket.sent.length === sentBefore + 1,
              nothingRendered: elements.messages.children.length === renderedBefore,
              rosterStillRendered: elements.clients.children.length === 1,
            }));
        """
        self.assertEqual(run_harness(scenario), {
            "pongType": "PONG",
            "pongId": "ping-abc",
            "exactlyOneReply": True,
            "nothingRendered": True,
            "rosterStillRendered": True,
        })

    @unittest.skipUnless(shutil.which("node"), "Node.js is required")
    def test_one_physical_failure_produces_one_status_line(self):
        scenario = r"""
            join();
            authenticate();
            const before = collect(elements.messages, "sys").length;
            // Both events fire for a single physical failure.
            socket.emit("error");
            socket.close();
            socket.emit("error");
            console.log(JSON.stringify({
              systemLines: collect(elements.messages, "sys").length - before,
              scheduledReconnects: scheduled.length,
            }));
        """
        self.assertEqual(run_harness(scenario), {
            "systemLines": 1,
            "scheduledReconnects": 2,  # backoff timer plus its countdown tick
        })

    @unittest.skipUnless(shutil.which("node"), "Node.js is required")
    def test_reconnect_reauthenticates_with_a_new_identity_and_sequence(self):
        scenario = r"""
            join();
            authenticate("alice#1");
            receive({ type: "CLIENT_LIST", clients: ["alice#1", "bob#2"],
                      roster_version: 1 });
            elements.clients.children[0].children[0].dispatch("click");
            elements.input.value = "before the drop";
            elements.composer.dispatch("submit");
            const firstId = socket.sent[socket.sent.length - 1].id;
            const historyBefore = elements.messages.children.length;

            socket.close();
            const statusWhileDown = elements.signal.textContent;
            const disabledWhileDown = elements.input.disabled;
            runTimers();                       // fire the reconnect

            const second = sockets[sockets.length - 1];
            resetSeq();
            second.open();
            const authAgain = second.sent[0];
            receive({ type: "AUTH_SUCCESS", id: "alice#7" }, second);
            receive({ type: "CLIENT_LIST", clients: ["alice#7", "bob#9"],
                      roster_version: 1 }, second);

            console.log(JSON.stringify({
              newSocket: sockets.length === 2,
              statusShowsCountdown: statusWhileDown.includes("reconnecting in"),
              statusShowsAttempt: statusWhileDown.includes("attempt 1/8"),
              disabledWhileDown,
              reauthenticated: authAgain.type === "AUTH",
              sameCredentials: authAgain.username === "alice",
              // A generation restarts sequencing at 1; a stale seq would throw.
              acceptedFreshSequence: elements.me.textContent === "alice#7",
              rosterReplaced: elements.clients.children.length === 1,
              // Count the surviving outgoing message, not total children: a
              // wiped pane plus a fresh system line would satisfy a >= check.
              historyPreserved: collect(elements.messages, "me").length === 1
                && elements.messages.children.length >= historyBefore,
              composingReenabled: elements.input.disabled === false,
              online: elements.signal.textContent.includes("online"),
              noResend: !second.sent.some((m) => m.id === firstId),
            }));
        """
        self.assertEqual(run_harness(scenario), {
            "newSocket": True,
            "statusShowsCountdown": True,
            "statusShowsAttempt": True,
            "disabledWhileDown": True,
            "reauthenticated": True,
            "sameCredentials": True,
            "acceptedFreshSequence": True,
            "rosterReplaced": True,
            "historyPreserved": True,
            "composingReenabled": True,
            "online": True,
            "noResend": True,
        })

    @unittest.skipUnless(shutil.which("node"), "Node.js is required")
    def test_in_flight_message_becomes_unknown_and_offers_retry(self):
        scenario = r"""
            join();
            authenticate();
            receive({ type: "CLIENT_LIST", clients: ["alice#1", "bob#2"],
                      roster_version: 1 });
            elements.clients.children[0].children[0].dispatch("click");
            elements.input.value = "in flight";
            elements.composer.dispatch("submit");
            const original = socket.sent[socket.sent.length - 1];
            receive({ type: "DM_OUTCOME", msg_id: original.id,
                      outcome: "ACCEPTED", code: null, detail: null,
                      retryable: false });

            socket.close();
            const ticks = findByClass(elements.messages, "ticks");
            const unknownLabel = ticks.textContent;
            const retryButton = collect(elements.messages, "retry")[0];

            runTimers();
            const second = sockets[sockets.length - 1];
            resetSeq();
            second.open();
            // Both identities change: a reconnect is a brand new connection,
            // so Bob comes back under a different connection-scoped id.
            receive({ type: "AUTH_SUCCESS", id: "alice#7" }, second);
            receive({ type: "CLIENT_LIST", clients: ["alice#7", "bob#9"],
                      roster_version: 1 }, second);
            const sentAfterReconnect = second.sent.length;

            // The retry control must be reachable from the post-reconnect UI,
            // not merely from a reference captured before the drop.
            const liveRetry = collect(elements.messages, "retry")[0];
            liveRetry.dispatch("click");
            const staleRefused = second.sent.length === sentAfterReconnect;
            const composerHolds = elements.input.value;

            // Bob's new id is a current peer, so an explicit send works.
            elements.clients.children[0].children[0].dispatch("click");
            elements.composer.dispatch("submit");
            const retried = second.sent[second.sent.length - 1];

            console.log(JSON.stringify({
              unknownLabel: unknownLabel.includes("unknown"),
              outcomeAttribute: ticks.getAttribute("data-outcome"),
              sameButton: liveRetry === retryButton,
              retryHasAccessibleName:
                (liveRetry.getAttribute("aria-label") || "").includes("in flight"),
              staleRecipientRefused: staleRefused,
              bodyMovedToComposer: composerHolds === "in flight",
              noAutomaticResend: !second.sent.some((m) => m.id === original.id),
              retriedBody: retried.body,
              newMessageId: retried.id !== original.id,
            }));
        """
        self.assertEqual(run_harness(scenario), {
            "unknownLabel": True,
            "outcomeAttribute": "UNKNOWN",
            # The surviving element proves the history was not rebuilt or wiped.
            "sameButton": True,
            "retryHasAccessibleName": True,
            "staleRecipientRefused": True,
            "bodyMovedToComposer": True,
            "noAutomaticResend": True,
            "retriedBody": "in flight",
            "newMessageId": True,
        })

    @unittest.skipUnless(shutil.which("node"), "Node.js is required")
    def test_retry_to_an_absent_recipient_requires_choosing_a_current_peer(self):
        scenario = r"""
            join();
            authenticate();
            receive({ type: "CLIENT_LIST", clients: ["alice#1", "bob#2"],
                      roster_version: 1 });
            elements.clients.children[0].children[0].dispatch("click");
            elements.input.value = "stale target";
            elements.composer.dispatch("submit");
            // Peer ids are connection-scoped, so a dropped connection makes
            // every recorded recipient id unusable until a roster proves
            // otherwise.
            socket.close();

            const sentBefore = socket.sent.length;
            collect(elements.messages, "retry")[0].dispatch("click");
            const systemText = collect(elements.messages, "sys")
              .map((child) => child.textContent).join("\n");

            console.log(JSON.stringify({
              nothingSent: socket.sent.length === sentBefore,
              bodyRestoredToComposer: elements.input.value === "stale target",
              explains: systemText.includes("bob#2 is not connected now"),
              historyPreserved: collect(elements.messages, "me").length === 1,
            }));
        """
        self.assertEqual(run_harness(scenario), {
            "nothingSent": True,
            "bodyRestoredToComposer": True,
            "explains": True,
            "historyPreserved": True,
        })

    @unittest.skipUnless(shutil.which("node"), "Node.js is required")
    def test_bad_credentials_are_never_retried(self):
        scenario = r"""
            join();
            socket.open();
            receive({ type: "ERROR", code: "AUTH_FAILED",
                      detail: "authentication failed", request_type: "AUTH",
                      request_id: "r-1", fatal: true });
            console.log(JSON.stringify({
              sockets: sockets.length,
              scheduledReconnects: scheduled.length,
              joinErrorShown: elements["join-error"].hidden === false,
              connectButtonUsable: elements.connect.disabled === false,
            }));
        """
        self.assertEqual(run_harness(scenario), {
            "sockets": 1,
            "scheduledReconnects": 0,
            "joinErrorShown": True,
            "connectButtonUsable": True,
        })

    @unittest.skipUnless(shutil.which("node"), "Node.js is required")
    def test_remote_plaintext_websockets_are_refused_with_no_override(self):
        # Behavioural, not a source grep: the harness drives the real join
        # handler and asserts no socket is created and no password is sent.
        # (A grep would only prove a string exists — see the checkpoint.)
        scenario = r"""
            const results = {};
            for (const url of [
              "ws://relay.example.com:12001",
              "ws://203.0.113.5:12001",
              "ws://192.0.2.10:12001",
              "ws://[2001:db8::1]:12001",
              "ws://128.0.0.1:12001",
              // The WebSocket constructor runs the URL parser, which resolves
              // relative references and maps http->ws. Each of these becomes a
              // plaintext remote connection while never literally starting
              // "ws://", so a scheme-text check would wave them through.
              "http://198.51.100.7:12001",
              "//198.51.100.7:12001",
              "ws:198.51.100.7:12001",
              "ws:/198.51.100.7:12001",
              "HTTP://198.51.100.7:12001",
            ]) {
              elements.server.value = url;
              const before = sockets.length;
              join();
              results[url] = {
                noSocket: sockets.length === before,
                errorShown: elements["join-error"].hidden === false,
                connectUsable: elements.connect.disabled === false,
              };
            }
            console.log(JSON.stringify(results));
        """
        for url, outcome in run_harness(scenario).items():
            with self.subTest(url=url):
                self.assertEqual(outcome, {
                    "noSocket": True,
                    "errorShown": True,
                    "connectUsable": True,
                })

    @unittest.skipUnless(shutil.which("node"), "Node.js is required")
    def test_loopback_and_secure_urls_still_connect(self):
        scenario = r"""
            const results = {};
            for (const url of [
              "ws://localhost:12001",
              "ws://127.0.0.1:12001",
              "ws://127.0.0.53:12001",
              "ws://[::1]:12001",
              "wss://relay.example.com:12001",
            ]) {
              elements.server.value = url;
              const before = sockets.length;
              join();
              results[url] = sockets.length === before + 1;
            }
            console.log(JSON.stringify(results));
        """
        for url, connected in run_harness(scenario).items():
            with self.subTest(url=url):
                self.assertTrue(connected, f"{url} should have been allowed")

    @unittest.skipUnless(shutil.which("node"), "Node.js is required")
    def test_the_gate_is_re_checked_on_every_reconnect(self):
        # The server field stays editable while the join panel is visible, and
        # openConnection() re-reads it, so a join-time-only check is bypassable
        # by editing the field during backoff.
        scenario = r"""
            elements.server.value = "ws://127.0.0.1:12001";
            join();
            sockets[0].emit("error");        // retryable: schedules a reconnect
            const scheduledBefore = timers.size;
            elements.server.value = "ws://203.0.113.5:12001";
            runTimers();
            console.log(JSON.stringify({
              reconnectWasScheduled: scheduledBefore > 0,
              noRemoteSocket: sockets.every(
                (s) => !String(s.url || "").includes("203.0.113.5")
              ),
              socketCount: sockets.length,
            }));
        """
        result = run_harness(scenario)
        self.assertTrue(result["reconnectWasScheduled"])
        self.assertTrue(result["noRemoteSocket"])
        # Only the original loopback socket was ever created.
        self.assertEqual(result["socketCount"], 1)

    def test_the_browser_offers_no_dangerous_insecure_override(self):
        # The terminal client and benchmark tool have an explicit override
        # because an operator runs them deliberately; a web page can be opened
        # by anyone, so a UI toggle disabling transport encryption is not
        # offered at all.
        self.assertNotIn("dangerously", self.js.lower())
        self.assertNotIn("dangerously", self.html.lower())

    @unittest.skipUnless(shutil.which("node"), "Node.js is required")
    def test_fatal_auth_failure_after_a_session_offers_visible_recovery(self):
        # Reachable in practice: relay/auth.py locks an account out after
        # repeated failures, so a flapping reconnect can trip AUTH_FAILED long
        # after the join overlay was hidden behind the chat view.
        scenario = r"""
            join();
            authenticate("alice#1");
            receive({ type: "CLIENT_LIST", clients: ["alice#1", "bob#2"],
                      roster_version: 1 });
            socket.close();
            runTimers();

            const second = sockets[sockets.length - 1];
            resetSeq();
            second.open();
            receive({ type: "ERROR", code: "AUTH_FAILED",
                      detail: "authentication failed", request_type: "AUTH",
                      request_id: "r-1", fatal: true }, second);
            second.close();

            const systemText = collect(elements.messages, "sys")
              .map((child) => child.textContent).join("\n");
            const recoveryLabel = elements.reconnect.textContent;
            elements.reconnect.dispatch("click");

            console.log(JSON.stringify({
              statusIsOffline: elements.signal.textContent.includes("offline"),
              reasonVisibleInChat: systemText.includes("AUTH_FAILED"),
              recoveryOffered: recoveryLabel === "sign in again",
              // Clicking recovery returns to the join form ...
              joinFormShown: elements.join.hidden === false,
              connectButtonUsable: elements.connect.disabled === false,
              // ... without discarding the conversation already on screen.
              historyPreserved: collect(elements.messages, "sys").length > 0,
              noFurtherReconnect: timers.size === 0,
            }));
        """
        self.assertEqual(run_harness(scenario), {
            "statusIsOffline": True,
            "reasonVisibleInChat": True,
            "recoveryOffered": True,
            "joinFormShown": True,
            "connectButtonUsable": True,
            "historyPreserved": True,
            "noFurtherReconnect": True,
        })

    @unittest.skipUnless(shutil.which("node"), "Node.js is required")
    def test_authenticating_does_not_refresh_the_attempt_budget(self):
        # A server that accepts a client and immediately drops it must not be
        # retried forever: only 30 seconds continuously online refreshes the
        # budget, and these generations last no time at all.
        scenario = r"""
            join();
            authenticate("alice#1");
            for (let attempt = 0; attempt < 12; attempt += 1) {
              sockets[sockets.length - 1].close();
              if (timers.size === 0) break;
              runTimers();
              const next = sockets[sockets.length - 1];
              if (next.readyState === FakeWebSocket.CONNECTING) {
                resetSeq();
                next.open();
                receive({ type: "AUTH_SUCCESS", id: `alice#${attempt + 2}` }, next);
              }
            }
            console.log(JSON.stringify({
              sockets: sockets.length,
              gaveUp: elements.signal.textContent.includes("gave up"),
              reconnectOffered: elements.reconnect.hidden === false,
            }));
        """
        result = run_harness(scenario)
        # One original connection plus exactly the eight allowed attempts.
        self.assertEqual(result["sockets"], 9)
        self.assertTrue(result["gaveUp"])
        self.assertTrue(result["reconnectOffered"])

    @unittest.skipUnless(shutil.which("node"), "Node.js is required")
    def test_budget_is_exhausted_after_eight_attempts_then_manual_retry(self):
        scenario = r"""
            join();
            authenticate();
            const delays = [];
            for (let attempt = 0; attempt < 8; attempt += 1) {
              sockets[sockets.length - 1].close();
              // scheduleReconnect registers the 1s countdown tick first, then
              // the backoff timer itself.
              delays.push(scheduled[scheduled.length - 1]);
              runTimers();
            }
            const socketsAfterBudget = sockets.length;
            sockets[sockets.length - 1].close();
            const gaveUp = elements.signal.textContent;
            const reconnectOffered = elements.reconnect.hidden === false;

            elements.reconnect.dispatch("click");
            console.log(JSON.stringify({
              delays,
              gaveUp: gaveUp.includes("gave up after 8 attempts"),
              reconnectOffered,
              manualRetryConnected: sockets.length === socketsAfterBudget + 1,
            }));
        """
        result = run_harness(scenario)
        # Math.random is stubbed to 0.5, so jitter contributes nothing.
        self.assertEqual(result["delays"],
                         [500, 1000, 2000, 4000, 8000, 10000, 10000, 10000])
        self.assertTrue(result["gaveUp"])
        self.assertTrue(result["reconnectOffered"])
        self.assertTrue(result["manualRetryConnected"])


if __name__ == "__main__":
    unittest.main()
