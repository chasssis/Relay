"""Heartbeat worker behaviour with injected clocks and short intervals."""
import socket
import struct
import sys
import threading
import time
import unittest

from relay.heartbeat import (
    DEFAULT_INTERVAL,
    DEFAULT_PONG_DEADLINE,
    DEFAULT_WRITE_DEADLINE,
    HeartbeatMonitor,
    make_heartbeat_factory,
    set_write_deadline,
)
from relay.registry import ClientSession

# Real seconds a worker may sleep before rechecking the injected clock.
TICK = 0.01
# struct timeval on POSIX; a DWORD of milliseconds on Windows.
DEADLINE_OPTION_SIZE = 4 if sys.platform == "win32" else struct.calcsize("@ll")


def wait_for(predicate, timeout=5):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(0.002)
    return predicate()


class FakeClock:
    """Manually advanced monotonic clock shared with the worker thread."""

    def __init__(self, start=100.0):
        self.now = start

    def __call__(self):
        return self.now


class RecordingSession(ClientSession):
    def __init__(self):
        super().__init__("tcp")
        self.sent = []

    def _send_wire(self, msg):
        self.sent.append(msg)

    def _close_wire(self):
        pass


class RouterStub:
    """Only the surface a HeartbeatMonitor is allowed to touch."""

    def __init__(self, *, send_ok=True):
        self.send_ok = send_ok
        self.pings = []
        self.errors = []
        self.disconnects = []
        self.timeouts = []
        self.lock = threading.Lock()

    def send_heartbeat(self, session, msg):
        with self.lock:
            self.pings.append(msg)
        return self.send_ok

    def heartbeat_timeout(self, session, *, ping_id=None, detail="timed out"):
        with self.lock:
            self.timeouts.append(ping_id)
            self.errors.append(detail)
        self.disconnect(session)

    def disconnect(self, session):
        with self.lock:
            self.disconnects.append(session)


class HeartbeatTestCase(unittest.TestCase):
    def build(self, *, send_ok=True, interval=1.0, pong_deadline=1.0):
        clock = FakeClock()
        session = RecordingSession()
        router = RouterStub(send_ok=send_ok)
        monitor = HeartbeatMonitor(
            session,
            router,
            interval=interval,
            pong_deadline=pong_deadline,
            resolution=TICK,
            clock=clock,
            ping_id_factory=lambda: f"ping-{len(router.pings) + 1}",
        )
        self.addCleanup(monitor.stop)
        return clock, session, router, monitor

    def first_ping(self, router, monitor, clock, *, at=101.0):
        monitor.start()
        clock.now = at
        self.assertTrue(
            wait_for(lambda: router.pings),
            "worker did not send a PING after the interval elapsed",
        )
        return router.pings[0]["ping_id"]


class TestHeartbeatMonitor(HeartbeatTestCase):
    def test_matching_pong_records_rtt_from_the_injected_clock(self):
        clock, session, router, monitor = self.build()
        ping_id = self.first_ping(router, monitor, clock)

        clock.now = 101.25
        self.assertTrue(monitor.note_pong(ping_id))

        self.assertEqual(monitor.rtt_ms, 250.0)
        self.assertEqual(session.heartbeat_rtt_ms, 250.0)
        self.assertEqual(router.timeouts, [])
        self.assertEqual(router.disconnects, [])
        self.assertIsNone(session.outstanding_ping_id)
        self.assertTrue(monitor.running)

    def test_ping_is_a_stamped_server_message_on_the_ordered_path(self):
        clock, session, router, monitor = self.build()
        monitor.start()
        clock.now = 101.0
        self.assertTrue(wait_for(lambda: router.pings))

        self.assertEqual(router.pings[0]["type"], "PING")
        self.assertNotIn("server_seq", router.pings[0])
        self.assertEqual(session.outstanding_ping_id, router.pings[0]["ping_id"])
        self.assertEqual(session.ping_sent_monotonic, 101.0)

    def test_wrong_ping_id_is_ignored_and_the_deadline_still_fires(self):
        clock, session, router, monitor = self.build()
        ping_id = self.first_ping(router, monitor, clock)

        self.assertFalse(monitor.note_pong("not-the-outstanding-id"))
        self.assertIsNone(monitor.rtt_ms)

        clock.now = 102.0
        self.assertTrue(
            wait_for(lambda: router.timeouts),
            "a mismatched PONG must not satisfy the heartbeat deadline",
        )
        self.assertEqual(router.timeouts, [ping_id])
        self.assertEqual(router.disconnects, [session])

    def test_duplicate_pong_is_ignored_without_a_second_match(self):
        clock, session, router, monitor = self.build()
        ping_id = self.first_ping(router, monitor, clock)

        clock.now = 101.5
        self.assertTrue(monitor.note_pong(ping_id))
        self.assertFalse(monitor.note_pong(ping_id))

        self.assertEqual(monitor.snapshot()["pongs_matched"], 1)
        self.assertEqual(monitor.rtt_ms, 500.0)
        self.assertEqual(router.timeouts, [])

    def test_missing_pong_emits_heartbeat_timeout_then_disconnects(self):
        clock, session, router, monitor = self.build()
        ping_id = self.first_ping(router, monitor, clock)

        clock.now = 102.0
        self.assertTrue(wait_for(lambda: router.disconnects))

        self.assertEqual(router.timeouts, [ping_id])
        self.assertEqual(router.disconnects, [session])
        self.assertFalse(monitor.running)
        monitor.join(2)
        # Cleanup is idempotent: the worker exits without probing again.
        self.assertEqual(len(router.pings), 1)

    def test_failed_ping_write_converges_on_disconnect_without_an_error(self):
        clock, session, router, monitor = self.build(send_ok=False)
        monitor.start()
        clock.now = 101.0

        self.assertTrue(wait_for(lambda: router.disconnects))
        self.assertEqual(router.timeouts, [])
        self.assertEqual(router.disconnects, [session])
        self.assertIsNone(session.outstanding_ping_id)
        self.assertFalse(monitor.running)

    def test_worker_exits_when_the_session_closes(self):
        clock, session, router, monitor = self.build()
        monitor.start()
        session.close()

        monitor.join(2)
        clock.now = 200.0
        self.assertFalse(wait_for(lambda: router.pings, timeout=0.2))
        self.assertEqual(router.disconnects, [])

    def test_stop_is_idempotent_and_safe_before_start(self):
        _, _, router, monitor = self.build()
        monitor.stop()
        monitor.stop()
        monitor.start()

        self.assertFalse(monitor.running)
        self.assertEqual(router.pings, [])

    def test_snapshot_publishes_only_heartbeat_metadata(self):
        clock, session, router, monitor = self.build()
        ping_id = self.first_ping(router, monitor, clock)
        clock.now = 101.5

        snapshot = monitor.snapshot()

        self.assertEqual(set(snapshot), {
            "connection_id", "transport", "interval_seconds",
            "pong_deadline_seconds", "rtt_ms", "outstanding",
            "outstanding_age_seconds", "pings_sent", "pongs_matched",
            "running",
        })
        self.assertEqual(snapshot["connection_id"], session.connection_id)
        self.assertEqual(snapshot["transport"], "tcp")
        self.assertTrue(snapshot["outstanding"])
        self.assertEqual(snapshot["outstanding_age_seconds"], 0.5)
        self.assertEqual(snapshot["pings_sent"], 1)
        self.assertNotIn(ping_id, repr(snapshot))

    def test_intervals_must_be_positive_and_finite(self):
        session, router = RecordingSession(), RouterStub()
        for field in ("interval", "pong_deadline", "resolution"):
            for value in (0, -1.0, float("inf"), float("nan"), True, "5"):
                with self.subTest(field=field, value=value):
                    with self.assertRaises(ValueError):
                        HeartbeatMonitor(session, router, **{field: value})


class TestWriteDeadline(unittest.TestCase):
    """The wire-level bound that lets a heartbeat reap its own blocked write."""

    def socket_pair(self):
        listener = socket.socket()
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        client = socket.create_connection(listener.getsockname())
        server, _ = listener.accept()
        for resource in (listener, client, server):
            self.addCleanup(resource.close)
        return server

    def read_deadline_seconds(self, sock):
        raw = sock.getsockopt(
            socket.SOL_SOCKET, socket.SO_SNDTIMEO, DEADLINE_OPTION_SIZE
        )
        if sys.platform == "win32":
            return struct.unpack("I", raw[:4])[0] / 1000.0
        seconds, microseconds = struct.unpack("@ll", raw[:DEADLINE_OPTION_SIZE])
        return seconds + microseconds / 1e6

    def test_deadline_is_applied_to_a_real_socket_on_this_platform(self):
        sock = self.socket_pair()

        set_write_deadline(sock, 2.5)

        self.assertAlmostEqual(self.read_deadline_seconds(sock), 2.5, places=3)

    def test_deadline_survives_the_settimeout_calls_the_reader_makes(self):
        sock = self.socket_pair()
        set_write_deadline(sock, 3.0)

        # The TCP reader resets this on every loop iteration; SO_SNDTIMEO must
        # not be collateral damage, which is why settimeout is not used here.
        sock.settimeout(0.5)
        sock.settimeout(None)

        self.assertAlmostEqual(self.read_deadline_seconds(sock), 3.0, places=3)

    def test_sub_second_deadlines_never_round_down_to_no_timeout(self):
        sock = self.socket_pair()

        set_write_deadline(sock, 0.25)

        self.assertGreater(self.read_deadline_seconds(sock), 0)

    def test_default_is_documented_and_positive(self):
        self.assertEqual(DEFAULT_WRITE_DEADLINE, 10.0)

    def test_invalid_deadlines_are_rejected_before_touching_the_socket(self):
        sock = self.socket_pair()
        for value in (0, -1.0, float("inf"), float("nan"), True, "5"):
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    set_write_deadline(sock, value)


class TestHeartbeatFactory(unittest.TestCase):
    def test_defaults_match_the_documented_timings(self):
        self.assertEqual((DEFAULT_INTERVAL, DEFAULT_PONG_DEADLINE), (15.0, 10.0))

    def test_factory_builds_one_monitor_per_session(self):
        factory = make_heartbeat_factory(interval=2.0, pong_deadline=3.0)
        router = RouterStub()
        first = factory(RecordingSession(), router)
        second = factory(RecordingSession(), router)

        self.assertIsNot(first, second)
        snapshot = first.snapshot()
        self.assertEqual(snapshot["interval_seconds"], 2.0)
        self.assertEqual(snapshot["pong_deadline_seconds"], 3.0)
        self.assertFalse(snapshot["running"])

    def test_factory_rejects_invalid_timings_before_any_session_exists(self):
        with self.assertRaises(ValueError):
            make_heartbeat_factory(interval=0)
        with self.assertRaises(ValueError):
            make_heartbeat_factory(pong_deadline=-1)


if __name__ == "__main__":
    unittest.main()
