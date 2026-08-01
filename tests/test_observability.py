"""Observability hub and its loopback-only, read-only HTTP/SSE front end."""
import builtins
import json
import socket
import threading
import time
import unittest
import urllib.error
import urllib.request
from unittest.mock import patch

from relay.observability import (
    EVENT_FIELDS,
    FORBIDDEN_FIELDS,
    MAX_EVENT_DETAIL,
    MAX_EVENTS,
    MAX_SSE_VIEWERS,
    SECURITY_HEADERS,
    ObservabilityHub,
    ObservabilityServer,
    is_loopback,
)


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


class TestLoopbackOnly(unittest.TestCase):
    def test_wildcard_addresses_are_not_loopback(self):
        for host in ("0.0.0.0", "::", "", "10.0.0.5", "example.com"):
            with self.subTest(host=host):
                self.assertFalse(is_loopback(host))

    def test_loopback_addresses_are_accepted(self):
        for host in ("127.0.0.1", "::1", "127.0.0.5", "localhost"):
            with self.subTest(host=host):
                self.assertTrue(is_loopback(host))

    def test_remote_bind_is_rejected(self):
        hub = ObservabilityHub()
        for host in ("0.0.0.0", "::", "10.0.0.5"):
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
