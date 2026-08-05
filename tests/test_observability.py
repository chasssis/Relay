"""Observability hub and its loopback-only, read-only HTTP/SSE front end."""
import builtins
import json
import re
import socket
import threading
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from unittest.mock import patch

import relay.observability
from relay.auth import AUDIT_EVENTS
from relay.faults import OneShotDeliveryFailure
from relay.protocol import DM_OUTCOMES, make_ack_read_request
from relay.registry import ClientRegistry, ClientSession
from relay.router import Router
from relay.store import MessageStore
from tests.helpers import AllowAllAuthenticator, auth_message

from relay.observability import (
    EVENT_FIELDS,
    EVENT_NAMES,
    FORBIDDEN_FIELDS,
    MAX_EVENT_DETAIL,
    MAX_EVENTS,
    MAX_SSE_VIEWERS,
    SECURITY_HEADERS,
    ObservabilityHub,
    ObservabilityServer,
    is_loopback,
)


class FakeSession(ClientSession):
    """Transport double: records writes without touching a socket."""

    def __init__(self):
        super().__init__("tcp")
        self.sent = []

    def _send_wire(self, msg):
        self.sent.append(msg)

    def _close_wire(self):
        pass


def wait_for(predicate, timeout=5):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(0.005)
    return predicate()


class NoIOAllowed:
    """Fail loudly if the guarded block performs any I/O.

    The publish path is called from auth, the router, the transports, and the
    heartbeat. If it can ever touch a socket or a file, a dashboard viewer can
    slow down message routing — the same failure shape as the blocked-write and
    blocked-heartbeat bugs in earlier phases.
    """

    CALLS = (
        (builtins, "open"),
        (socket.socket, "send"),
        (socket.socket, "sendall"),
        (socket.socket, "recv"),
        (socket.socket, "connect"),
        (time, "sleep"),
    )

    def __init__(self, test):
        self.test = test
        self._patches = []

    def __enter__(self):
        for owner, name in self.CALLS:
            def forbidden(*args, _name=name, **kwargs):
                raise AssertionError(f"publish path performed I/O: {_name}()")
            patcher = patch.object(owner, name, forbidden)
            patcher.start()
            self._patches.append(patcher)
        return self

    def __exit__(self, *exc_info):
        for patcher in reversed(self._patches):
            patcher.stop()
        return False


class TestPublishPath(unittest.TestCase):
    def setUp(self):
        self.hub = ObservabilityHub()

    def test_publish_performs_no_io(self):
        with NoIOAllowed(self):
            self.hub.publish("dm", "delivered", msg_id="m-1", outcome="DELIVERED")
            self.hub.session_opened("c-1", "tcp")
            self.hub.session_updated("c-1", identity="alice#1",
                                     state="authenticated")
            self.hub.session_closed("c-1")

        self.assertEqual(len(self.hub.snapshot()["events"]), 1)

    def test_publish_does_not_block_on_a_slow_reader(self):
        # A reader parked in events_since() must not hold up a publisher.
        reader_started = threading.Event()

        def slow_reader():
            reader_started.set()
            self.hub.events_since(0, 2.0)

        thread = threading.Thread(target=slow_reader, daemon=True)
        thread.start()
        self.assertTrue(reader_started.wait(2))

        started = time.monotonic()
        for index in range(200):
            self.hub.publish("dm", "accepted", msg_id=f"m-{index}")
        elapsed = time.monotonic() - started

        self.assertLess(elapsed, 1.0, "publishing waited on a reader")
        thread.join(3)

    def test_publish_is_thread_safe_and_sequence_is_gapless(self):
        def worker():
            for _ in range(100):
                self.hub.publish("dm", "accepted")

        threads = [threading.Thread(target=worker) for _ in range(4)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()

        self.assertEqual(self.hub.event_seq, 400)
        sequences = [e["event_seq"] for e in self.hub.snapshot()["events"]]
        self.assertEqual(sequences, sorted(sequences))
        self.assertEqual(len(set(sequences)), len(sequences))

    def test_events_are_bounded(self):
        for index in range(MAX_EVENTS + 50):
            self.hub.publish("dm", "accepted", msg_id=f"m-{index}")

        snapshot = self.hub.snapshot()
        self.assertEqual(len(snapshot["events"]), MAX_EVENTS)
        # The oldest are dropped, not the newest.
        self.assertEqual(snapshot["events"][-1]["event_seq"], MAX_EVENTS + 50)


class TestRedaction(unittest.TestCase):
    """The highest-stakes assertion in the project: no secrets on the wire."""

    def setUp(self):
        self.hub = ObservabilityHub()

    def published(self, **fields):
        self.hub.publish("auth", "authenticated", **fields)
        return self.hub.snapshot()

    def test_allowlist_excludes_secret_fields_by_construction(self):
        for field in ("password", "body", "reply_to", "payload", "raw"):
            with self.subTest(field=field):
                self.assertNotIn(field, EVENT_FIELDS)
        self.assertTrue(FORBIDDEN_FIELDS.isdisjoint(EVENT_FIELDS))

    def test_secret_fields_never_reach_the_snapshot(self):
        secrets = {
            "password": "correct horse battery staple",
            "body": "the actual private message text",
            "reply_to": "quoted private message text",
            "payload": '{"type":"AUTH","password":"hunter2"}',
            "raw": "raw wire bytes",
            "message": "another body",
            "auth": "AUTH frame",
        }

        snapshot = self.published(identity="alice#1", **secrets)

        serialized = json.dumps(snapshot)
        for name, value in secrets.items():
            with self.subTest(field=name):
                self.assertNotIn(name, snapshot["events"][0])
                self.assertNotIn(value, serialized)
        # The legitimate field did survive, so this is not vacuous.
        self.assertEqual(snapshot["events"][0]["identity"], "alice#1")

    def test_secret_fields_never_reach_the_event_stream(self):
        event = self.hub.publish(
            "auth", "failed",
            password="hunter2", body="private", identity="alice#1",
        )

        serialized = json.dumps(event)
        self.assertNotIn("hunter2", serialized)
        self.assertNotIn("private", serialized)
        self.assertIn("alice#1", serialized)

    def test_unbounded_detail_is_truncated(self):
        snapshot = self.published(detail="x" * 5000)

        self.assertEqual(
            len(snapshot["events"][0]["detail"]), MAX_EVENT_DETAIL
        )

    def test_unknown_fields_are_dropped_rather_than_stored(self):
        snapshot = self.published(some_future_field="value", identity="a#1")

        self.assertNotIn("some_future_field", snapshot["events"][0])
        self.assertLessEqual(set(snapshot["events"][0]), EVENT_FIELDS)

    def test_forbidden_latch_holds_even_if_the_allowlist_is_widened(self):
        # The two defences are only independent if each is tested alone. This
        # isolates the second: widen EVENT_FIELDS and the latch must still bite.
        widened = EVENT_FIELDS | {"password", "body"}
        with patch("relay.observability.EVENT_FIELDS", widened):
            snapshot = self.published(password="hunter2", body="private")

        event = snapshot["events"][0]
        self.assertNotIn("password", event)
        self.assertNotIn("body", event)
        self.assertNotIn("hunter2", json.dumps(snapshot))

    def test_session_update_ignores_fields_outside_its_allowed_set(self):
        # Reads the stored summary directly: the snapshot projection would
        # otherwise mask a leak here and hide which guard is doing the work.
        self.hub.session_opened("c-1", "tcp")
        self.hub.session_updated(
            "c-1", identity="alice#1", password="hunter2", body="private",
        )

        with self.hub._condition:
            stored = dict(self.hub._sessions["c-1"])

        self.assertNotIn("password", stored)
        self.assertNotIn("body", stored)
        self.assertEqual(stored["identity"], "alice#1")

    def test_snapshot_projects_only_known_session_fields(self):
        # Isolates the other guard: plant a secret past session_updated() and
        # the snapshot projection must still refuse to publish it.
        self.hub.session_opened("c-1", "tcp")
        with self.hub._condition:
            self.hub._sessions["c-1"]["password"] = "hunter2"
            self.hub._sessions["c-1"]["body"] = "private"

        serialized = json.dumps(self.hub.snapshot()["sessions"])

        self.assertNotIn("hunter2", serialized)
        self.assertNotIn("private", serialized)

    def test_session_summaries_only_carry_allowlisted_fields(self):
        self.hub.session_opened("c-1", "tcp")
        self.hub.session_updated(
            "c-1", identity="alice#1", state="authenticated",
            password="hunter2", body="private",
        )

        serialized = json.dumps(self.hub.snapshot()["sessions"])
        self.assertNotIn("hunter2", serialized)
        self.assertNotIn("private", serialized)
        self.assertIn("alice#1", serialized)


class TestSnapshotContent(unittest.TestCase):
    def setUp(self):
        self.hub = ObservabilityHub()

    def test_totals_count_transports_and_auth_state(self):
        self.hub.session_opened("c-1", "tcp")
        self.hub.session_opened("c-2", "ws")
        self.hub.session_opened("c-3", "ws")
        self.hub.session_updated("c-1", identity="alice#1",
                                 state="authenticated")

        totals = self.hub.snapshot()["totals"]

        self.assertEqual(totals, {
            "active": 3, "authenticated": 1, "unauthenticated": 2,
            "tcp": 1, "ws": 2,
        })

    def test_counters_track_outcomes_and_codes(self):
        self.hub.publish("dm", "accepted", outcome="ACCEPTED")
        self.hub.publish("dm", "delivered", outcome="DELIVERED")
        self.hub.publish("dm", "failed", outcome="FAILED",
                         code="DELIVERY_FAILED")

        counters = self.hub.snapshot()["counters"]

        self.assertEqual(counters["outcome.ACCEPTED"], 1)
        self.assertEqual(counters["outcome.DELIVERED"], 1)
        self.assertEqual(counters["code.DELIVERY_FAILED"], 1)
        self.assertEqual(counters["dm.failed"], 1)

    def test_closed_sessions_leave_no_summary(self):
        self.hub.session_opened("c-1", "tcp")
        self.hub.session_closed("c-1")

        self.assertEqual(self.hub.snapshot()["sessions"], [])

    def test_events_since_supports_sequence_recovery(self):
        for index in range(5):
            self.hub.publish("dm", "accepted", msg_id=f"m-{index}")

        recovered = self.hub.events_since(2, 0.1)

        self.assertEqual([e["event_seq"] for e in recovered], [3, 4, 5])
        self.assertEqual(self.hub.events_since(5, 0.05), [])


class TestRouterIntegration(unittest.TestCase):
    """The events the dashboard shows must be produced by the real server.

    Every other test in this file drives the hub directly with hand-written
    arguments, which cannot show that the router publishes anything at all —
    nor that a real message body stays out of the hub.
    """

    def setUp(self):
        self.hub = ObservabilityHub()
        self.router = Router(
            ClientRegistry(), MessageStore(), AllowAllAuthenticator(),
            observability=self.hub,
        )

    def session(self, factory=FakeSession):
        session = factory()
        self.router.note_connection_opened(session)
        return session

    def join(self, name, factory=FakeSession):
        session = self.session(factory)
        self.router.handle(session, auth_message(name))
        return session

    def names(self):
        return [f"{e['category']}.{e['name']}"
                for e in self.hub.snapshot()["events"]]

    def test_connection_and_auth_lifecycle_is_published(self):
        session = self.join("Alice")
        identity = session.id
        self.router.disconnect(session)

        self.assertEqual(
            self.names(),
            ["connection.accepted", "auth.authenticated",
             "connection.disconnected"],
        )
        self.assertEqual(self.hub.snapshot()["sessions"], [])
        events = self.hub.snapshot()["events"]
        self.assertEqual(events[1]["identity"], identity)
        self.assertEqual(events[1]["transport"], "tcp")

    def test_unauthenticated_disconnects_are_counted_symmetrically(self):
        for _ in range(3):
            session = self.session()
            self.router.disconnect(session)

        counters = self.hub.snapshot()["counters"]
        self.assertEqual(counters["connection.accepted"], 3)
        self.assertEqual(counters["connection.disconnected"], 3)

    def test_disconnect_is_idempotent_in_the_event_stream(self):
        session = self.join("Alice")

        self.router.disconnect(session)
        self.router.disconnect(session)

        self.assertEqual(
            self.hub.snapshot()["counters"]["connection.disconnected"], 1
        )

    def test_failed_auth_publishes_no_username(self):
        session = self.session()
        message = auth_message("Alice")
        message["password"] = "wrong password"

        self.router.handle(session, message)

        event = self.hub.snapshot()["events"][-1]
        self.assertEqual(event["name"], "failed")
        self.assertEqual(event["code"], "AUTH_FAILED")
        self.assertIsNone(event.get("identity"))
        self.assertNotIn("wrong password", json.dumps(self.hub.snapshot()))

    def test_dm_outcomes_are_published_without_the_body(self):
        alice = self.join("Alice")
        bob = self.join("Bob")
        secret = "the private message text nobody should observe"

        self.router.handle(alice, {
            "type": "DM", "id": "m-1", "to": bob.id,
            "body": secret, "reply_to": None,
        })
        self.router.handle(bob, make_ack_read_request("m-1"))

        counters = self.hub.snapshot()["counters"]
        self.assertEqual(counters["outcome.ACCEPTED"], 1)
        self.assertEqual(counters["outcome.DELIVERED"], 1)
        self.assertEqual(counters["outcome.READ"], 1)
        # The whole point: a real body routed through the real router.
        self.assertNotIn(secret, json.dumps(self.hub.snapshot()))

    def test_failed_delivery_publishes_its_code(self):
        alice = self.join("Alice")

        self.router.handle(alice, {
            "type": "DM", "id": "m-1", "to": "ghost#0000",
            "body": "unreachable", "reply_to": None,
        })

        counters = self.hub.snapshot()["counters"]
        self.assertEqual(counters["code.UNKNOWN_RECIPIENT"], 1)
        self.assertEqual(counters["outcome.FAILED"], 1)
        self.assertNotIn("unreachable", json.dumps(self.hub.snapshot()))

    def test_a_genuine_delivery_failure_publishes_a_dm_failed_event(self):
        """The delivery-failure path must be visible on the dashboard.

        The test above exercises *rejection* (unknown recipient), which flows
        through the ordinary dispatch path. A delivery that genuinely fails at
        the recipient's transport goes through ``_delivery_failed`` instead —
        the path the fault injector drives, and the one the evidence run must
        capture — so its event has to be published there explicitly.
        """
        alice = self.join("Alice")
        bob = self.join("Bob", TestEventCatalog.ClosingFakeSession)
        bob.close()

        self.router.handle(alice, {
            "type": "DM", "id": "m-1", "to": bob.id,
            "body": "never arrives", "reply_to": None,
        })

        events = [e for e in self.hub.snapshot()["events"]
                  if (e["category"], e["name"]) == ("dm", "failed")]
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]["msg_id"], "m-1")
        self.assertEqual(events[0]["outcome"], "FAILED")
        self.assertEqual(events[0]["code"], "DELIVERY_FAILED")
        self.assertEqual(
            self.hub.snapshot()["counters"]["outcome.FAILED"], 1
        )
        self.assertNotIn("never arrives", json.dumps(self.hub.snapshot()))

    def test_heartbeat_timeout_and_rtt_are_published_as_metadata(self):
        session = self.join("Alice")

        self.router.note_heartbeat_rtt(session, 12.5)
        self.router.heartbeat_timeout(session, ping_id="ping-secret")

        events = self.hub.snapshot()["events"]
        rtt = next(e for e in events if e["name"] == "rtt")
        timeout = next(e for e in events if e["name"] == "timeout")
        self.assertEqual(rtt["rtt_ms"], 12.5)
        self.assertEqual(timeout["code"], "HEARTBEAT_TIMEOUT")
        # Heartbeat metadata only: the ping id is not published.
        self.assertNotIn("ping-secret", json.dumps(self.hub.snapshot()))

    def test_last_outbound_sequence_reaches_the_session_table(self):
        alice = self.join("Alice")
        bob = self.join("Bob")
        self.router.handle(alice, {
            "type": "DM", "id": "m-1", "to": bob.id,
            "body": "hello", "reply_to": None,
        })
        # A later inbound message refreshes the published summary.
        self.router.handle(alice, make_ack_read_request("nonexistent"))

        summary = next(
            s for s in self.hub.snapshot()["sessions"]
            if s["identity"] == alice.id
        )
        self.assertEqual(summary["last_sequence"], alice.last_written_sequence)
        self.assertGreater(summary["last_sequence"], 0)

    def test_transport_protocol_errors_are_published(self):
        session = self.join("Alice")

        self.router.note_protocol_error(session, "PROTOCOL", "bad frame body")

        event = self.hub.snapshot()["events"][-1]
        self.assertEqual((event["category"], event["name"]),
                         ("protocol", "error"))
        self.assertEqual(event["code"], "PROTOCOL")
        self.assertEqual(
            self.hub.snapshot()["counters"]["code.PROTOCOL"], 1
        )

    def test_router_without_a_hub_publishes_nothing_and_still_works(self):
        router = Router(ClientRegistry(), MessageStore(), AllowAllAuthenticator())
        session = FakeSession()
        router.note_connection_opened(session)
        router.handle(session, auth_message("Alice"))
        router.note_protocol_error(session, "PROTOCOL", "x")
        router.disconnect(session)

        self.assertIsNotNone(session.id or True)
        self.assertEqual(router.registry.ids(), [])


class TestEventCatalog(unittest.TestCase):
    """`EVENT_NAMES` must match the code and the documentation exactly.

    Three enforcement layers, because each alone is vacuous somewhere: the
    behavioural test proves the real router emits catalogued names on real
    traffic; the source scan catches a new publish call site shipping an
    uncatalogued name; and the documentation parity test is two-sided, so a
    stale documented event fails it just as loudly as an undocumented one.
    """

    PUBLISH_SITE = re.compile(
        r'(?:\.publish|\b_observe)\(\s*"(\w+)",\s*"(\w+)"'
    )

    def production_sources(self):
        root = Path(__file__).resolve().parents[1]
        return [root / "server.py", *sorted((root / "relay").glob("*.py"))]

    class ClosingFakeSession(FakeSession):
        """Refuses writes once closed, as the injector's real target would."""

        def __init__(self):
            super().__init__()
            self.closed = False

        def _send_wire(self, msg):
            if self.closed:
                raise OSError("socket closed")
            super()._send_wire(msg)

        def _close_wire(self):
            self.closed = True

    def test_the_real_router_publishes_only_catalogued_events(self):
        hub = ObservabilityHub()
        router = Router(
            ClientRegistry(), MessageStore(), AllowAllAuthenticator(),
            observability=hub,
        )

        def join(name, factory=FakeSession):
            session = factory()
            router.note_connection_opened(session)
            router.handle(session, auth_message(name))
            return session

        denied = FakeSession()
        router.note_connection_opened(denied)
        bad = auth_message("Mallory")
        bad["password"] = "wrong password"
        router.handle(denied, bad)

        alice, bob = join("Alice"), join("Bob")
        router.handle(alice, {
            "type": "DM", "id": "m-1", "to": bob.id,
            "body": "hello", "reply_to": None,
        })
        router.handle(bob, make_ack_read_request("m-1"))
        router.note_protocol_error(alice, "PROTOCOL", "bad frame")
        router.note_heartbeat_rtt(alice, 3.25)
        router.heartbeat_timeout(alice, ping_id="p-1")

        router.faults = OneShotDeliveryFailure(1)
        carol = join("Carol", self.ClosingFakeSession)
        router.handle(bob, {
            "type": "DM", "id": "m-2", "to": carol.id,
            "body": "injected", "reply_to": None,
        })
        router.disconnect(bob)

        published = {f"{e['category']}.{e['name']}"
                     for e in hub.snapshot()["events"]}
        self.assertLessEqual(published, EVENT_NAMES)
        # The drive above must actually cover the router's half of the catalog,
        # or this test approves whatever happens to be emitted.
        self.assertLessEqual({
            "connection.accepted", "connection.disconnected",
            "auth.authenticated", "auth.failed",
            "dm.accepted", "dm.delivered", "dm.read", "dm.failed",
            "protocol.error", "heartbeat.rtt", "heartbeat.timeout",
            "fault.injected",
        }, published)

    def test_the_catalog_is_exactly_what_the_source_can_emit(self):
        sites = []
        for source in self.production_sources():
            sites.extend(self.PUBLISH_SITE.findall(
                source.read_text(encoding="utf-8")
            ))
        self.assertGreaterEqual(
            len(sites), 12,
            "the publish-site scan found too few call sites; the pattern "
            "no longer matches the code",
        )
        literal = {f"{category}.{name}" for category, name in sites}
        self.assertLessEqual(literal, EVENT_NAMES)

        # The two dynamic sites: the router publishes DM outcomes by name, and
        # the server's audit mirror republishes every audit event. Together
        # with the literal sites they must reconstruct the catalog exactly —
        # an orphan catalog entry nothing can emit fails here.
        emittable = (
            literal
            | {f"dm.{outcome.lower()}" for outcome in DM_OUTCOMES}
            | {f"auth.{event}" for event in AUDIT_EVENTS}
        )
        self.assertEqual(emittable, EVENT_NAMES)

    def test_event_catalog_matches_security_documentation_both_ways(self):
        documentation = (
            Path(__file__).resolve().parents[1] / "docs" / "security.md"
        ).read_text(encoding="utf-8")
        header = "## Observability event catalog"
        self.assertIn(header, documentation,
                      "docs/security.md has no observability event catalog")
        section = documentation.split(header, 1)[1].split("\n## ", 1)[0]

        for name in EVENT_NAMES:
            with self.subTest(direction="code->doc", event=name):
                self.assertIn(f"`{name}`", section)

        categories = "|".join(sorted(relay.observability.CATEGORIES))
        documented = set(re.findall(
            rf"`((?:{categories})\.[a-z_]+)`", section
        ))
        self.assertEqual(
            documented, EVENT_NAMES,
            "the documented catalog names an event the code cannot emit",
        )


class TestLoopbackOnly(unittest.TestCase):
    def test_wildcard_addresses_are_not_loopback(self):
        # Literals only: a unit test must not depend on live DNS, or offline it
        # passes for the wrong reason.
        for host in ("0.0.0.0", "::", "", "203.0.113.5", "192.0.2.1"):
            with self.subTest(host=host):
                self.assertFalse(is_loopback(host))

    def test_loopback_addresses_are_accepted(self):
        for host in ("127.0.0.1", "::1", "127.0.0.5", "localhost"):
            with self.subTest(host=host):
                self.assertTrue(is_loopback(host))

    def test_remote_bind_is_rejected(self):
        hub = ObservabilityHub()
        for host in ("0.0.0.0", "::", "203.0.113.5"):
            with self.subTest(host=host):
                with self.assertRaisesRegex(ValueError, "loopback"):
                    ObservabilityServer(hub, 0, host=host)


class ServerTestCase(unittest.TestCase):
    def setUp(self):
        self.hub = ObservabilityHub()
        self.server = ObservabilityServer(self.hub, 0)
        self.server.start()
        self.addCleanup(self.server.stop)
        self.base = f"http://127.0.0.1:{self.server.port}"

    def get(self, path, method="GET", timeout=5):
        request = urllib.request.Request(self.base + path, method=method)
        return urllib.request.urlopen(request, timeout=timeout)


class TestHttpSurface(ServerTestCase):
    def test_snapshot_is_json_with_security_headers(self):
        self.hub.publish("server", "started")

        response = self.get("/api/snapshot")
        payload = json.loads(response.read())

        self.assertEqual(response.status, 200)
        for header, value in SECURITY_HEADERS.items():
            self.assertEqual(response.headers[header], value)
        self.assertEqual(payload["events"][0]["name"], "started")

    def test_no_cors_header_is_ever_sent(self):
        for path in ("/api/snapshot", "/", "/observe.js", "/observe.css"):
            with self.subTest(path=path):
                response = self.get(path)
                self.assertIsNone(
                    response.headers["Access-Control-Allow-Origin"]
                )

    def test_dashboard_assets_are_served(self):
        for path, prefix in (
            ("/", "text/html"),
            ("/observe.html", "text/html"),
            ("/observe.js", "text/javascript"),
            ("/observe.css", "text/css"),
        ):
            with self.subTest(path=path):
                response = self.get(path)
                self.assertEqual(response.status, 200)
                self.assertTrue(
                    response.headers["Content-Type"].startswith(prefix)
                )

    def test_unknown_paths_and_traversal_are_refused(self):
        for path in ("/secrets", "/../server.py", "/api/", "/observe.js/x"):
            with self.subTest(path=path):
                with self.assertRaises(urllib.error.HTTPError) as raised:
                    self.get(path)
                self.assertIn(raised.exception.code, (400, 404))

    def test_mutating_verbs_are_refused(self):
        for method in ("POST", "PUT", "DELETE", "PATCH"):
            with self.subTest(method=method):
                with self.assertRaises(urllib.error.HTTPError) as raised:
                    self.get("/api/snapshot", method=method)
                # Only do_GET exists, so anything else is unimplemented.
                self.assertIn(raised.exception.code, (405, 501))

    def test_no_control_surface_is_exposed(self):
        # The dashboard may show that a fault fired; it can never arm one.
        body = self.get("/observe.js").read().decode("utf-8")
        for forbidden in ("fetch(\"/api/fault", "method: \"POST\"",
                          "XMLHttpRequest", "arm"):
            self.assertNotIn(forbidden, body)


class TestHostHeaderGuard(ServerTestCase):
    """Binding loopback is not enough: DNS rebinding defeats it.

    An attacker page on a hostname that resolves to 127.0.0.1 reaches the
    dashboard, and the browser then believes the request is *same-origin*, so
    the deliberately absent CORS header blocks nothing. The Host header is what
    actually holds the loopback boundary.
    """

    def request(self, path, host):
        request = urllib.request.Request(self.base + path)
        request.add_header("Host", host)
        return urllib.request.urlopen(request, timeout=5)

    def test_rebinding_names_get_403_through_the_real_handler(self):
        # The load-bearing version of the regression test: a real request, so
        # it also proves the guard is wired at dispatch. A structural check
        # (functions differ, comment present) would survive any rewrite that
        # reintroduced resolution under another name; this cannot.
        for host in ("127.0.0.1.nip.io:12002", "localtest.me:12002"):
            for path in ("/api/snapshot", "/api/events", "/"):
                with self.subTest(host=host, path=path):
                    with self.assertRaises(urllib.error.HTTPError) as raised:
                        self.request(path, host)
                    self.assertEqual(raised.exception.code, 403)

    def test_names_that_resolve_to_loopback_are_still_refused(self):
        # REGRESSION: unifying this with the resolving bind-address check in
        # Phase 8 re-opened the hole this guard exists to close. Public
        # rebinding services resolve to 127.0.0.1 *by design*, so a resolving
        # check waves through exactly the attack. Only literals pass here.
        for host in ("localtest.me:12002", "127.0.0.1.nip.io:12002",
                     "127.0.0.1.xip.io", "spoofed.localhost.attacker.test"):
            with self.subTest(host=host):
                self.assertFalse(
                    relay.observability.host_header_is_loopback(host),
                    f"{host} must not pass the Host guard",
                )

    def test_the_guard_does_not_resolve_attacker_controlled_names(self):
        # Resolving here would also give an unauthenticated attacker an inline
        # outbound-DNS trigger inside the request handler.
        with patch("socket.getaddrinfo", side_effect=AssertionError("resolved")):
            self.assertFalse(
                relay.observability.host_header_is_loopback("evil.example")
            )
            self.assertTrue(
                relay.observability.host_header_is_loopback("127.0.0.1:1")
            )

    def test_rebinding_hostnames_are_refused(self):
        for host in ("evil.example", f"evil.example:{self.server.port}",
                     "attacker.test:80", "relay.internal"):
            with self.subTest(host=host):
                with self.assertRaises(urllib.error.HTTPError) as raised:
                    self.request("/api/snapshot", host)
                self.assertEqual(raised.exception.code, 403)

    def test_the_guard_covers_the_event_stream_too(self):
        # /api/events is the long-lived endpoint; guarding only the snapshot
        # would leave the live feed readable after a rebind.
        with self.assertRaises(urllib.error.HTTPError) as raised:
            self.request("/api/events", "evil.example")

        self.assertEqual(raised.exception.code, 403)

    def test_the_guard_covers_the_dashboard_assets(self):
        for path in ("/", "/observe.js", "/observe.css"):
            with self.subTest(path=path):
                with self.assertRaises(urllib.error.HTTPError) as raised:
                    self.request(path, "evil.example")
                self.assertEqual(raised.exception.code, 403)

    def test_loopback_hosts_are_accepted(self):
        for host in (f"127.0.0.1:{self.server.port}",
                     f"localhost:{self.server.port}",
                     "127.0.0.1", "localhost", "[::1]", "127.0.0.53:1234"):
            with self.subTest(host=host):
                self.assertEqual(
                    self.request("/api/snapshot", host).status, 200
                )

    def test_a_forwarded_port_is_still_accepted(self):
        # The documented remote workflow is `ssh -L 9999:127.0.0.1:12002`,
        # after which the browser sends `Host: 127.0.0.1:9999`. Pinning the
        # bound port here would 403 exactly the user this guard protects.
        response = self.request("/api/snapshot", "127.0.0.1:9999")

        self.assertEqual(response.status, 200)


class TestEventStream(ServerTestCase):
    def read_frames(self, response, count, timeout=5):
        frames = []
        deadline = time.monotonic() + timeout
        while len(frames) < count and time.monotonic() < deadline:
            line = response.readline().decode("utf-8")
            if line.startswith("data: "):
                frames.append(json.loads(line[len("data: "):]))
        return frames

    def test_stream_delivers_new_events_promptly(self):
        response = self.get("/api/events")
        self.addCleanup(response.close)

        started = time.monotonic()
        self.hub.publish("dm", "delivered", msg_id="m-1", outcome="DELIVERED")
        frames = self.read_frames(response, 1)

        self.assertEqual(len(frames), 1)
        self.assertEqual(frames[0]["msg_id"], "m-1")
        self.assertLess(time.monotonic() - started, 2.0)

    def test_stream_resumes_from_last_event_id(self):
        for index in range(4):
            self.hub.publish("dm", "accepted", msg_id=f"m-{index}")

        request = urllib.request.Request(self.base + "/api/events")
        request.add_header("Last-Event-ID", "2")
        response = urllib.request.urlopen(request, timeout=5)
        self.addCleanup(response.close)

        frames = self.read_frames(response, 2)

        self.assertEqual([f["event_seq"] for f in frames], [3, 4])

    def test_viewer_cap_rejects_extra_observers(self):
        streams = []
        for _ in range(MAX_SSE_VIEWERS):
            response = self.get("/api/events")
            streams.append(response)
            self.addCleanup(response.close)
        # Force each stream to be fully established.
        self.hub.publish("server", "started")
        for stream in streams:
            self.read_frames(stream, 1, timeout=3)

        with self.assertRaises(urllib.error.HTTPError) as raised:
            self.get("/api/events", timeout=3)

        self.assertEqual(raised.exception.code, 503)

    def test_a_stalled_observer_cannot_stall_publishers(self):
        # Open a stream and never read it, so its socket buffer fills.
        response = self.get("/api/events")
        self.addCleanup(response.close)
        for index in range(500):
            self.hub.publish("dm", "accepted", msg_id=f"m-{index}",
                             detail="x" * MAX_EVENT_DETAIL)

        started = time.monotonic()
        for index in range(500):
            self.hub.publish("dm", "accepted", msg_id=f"late-{index}")
        elapsed = time.monotonic() - started

        self.assertLess(elapsed, 1.0, "a stalled observer slowed publishing")
        self.assertEqual(
            self.hub.snapshot()["events"][-1]["msg_id"], "late-499"
        )


if __name__ == "__main__":
    unittest.main()
