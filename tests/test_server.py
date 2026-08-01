import contextlib
import io
import sys
import threading
import unittest
from unittest.mock import patch

import server
from relay.registry import ClientSession


class FakeSession(ClientSession):
    def __init__(self):
        super().__init__("tcp")

    def _send_wire(self, msg):
        pass


class TestServerStartup(unittest.TestCase):
    def run_main(self, *extra_argv):
        captured = {}

        def fake_serve_tcp(host, port, router, ssl_context=None):
            captured["router"] = router

        argv = ["server.py", "--insecure", "--no-ws", *extra_argv]
        with (
            patch.object(sys, "argv", argv),
            patch.object(server.PasswordStore, "from_file", return_value=object()),
            patch.object(server, "serve_tcp", side_effect=fake_serve_tcp),
        ):
            server.main()
        return captured["router"]

    def test_auth_timeout_flag_reaches_router(self):
        router = self.run_main("--auth-timeout", "0.25")

        self.assertEqual(router.auth_timeout, 0.25)

    def test_heartbeat_defaults_are_15_and_10_seconds(self):
        router = self.run_main()
        monitor = router._heartbeat_factory(FakeSession(), router)

        snapshot = monitor.snapshot()
        self.assertEqual(snapshot["interval_seconds"], 15.0)
        self.assertEqual(snapshot["pong_deadline_seconds"], 10.0)
        self.assertFalse(snapshot["running"])

    def test_heartbeat_flags_reach_the_session_factory(self):
        router = self.run_main(
            "--heartbeat-interval", "0.5", "--heartbeat-timeout", "0.25"
        )
        monitor = router._heartbeat_factory(FakeSession(), router)

        snapshot = monitor.snapshot()
        self.assertEqual(snapshot["interval_seconds"], 0.5)
        self.assertEqual(snapshot["pong_deadline_seconds"], 0.25)

    def test_observability_is_disabled_by_default(self):
        router = self.run_main()

        self.assertIsNone(router._observability)

    def test_observe_port_enables_a_loopback_dashboard(self):
        started = {}

        class FakeObserver:
            def __init__(self, hub, port, **kwargs):
                started["hub"] = hub
                started["port"] = port
                self.port = 12002

            def start(self):
                started["started"] = True

            def stop(self):
                started["stopped"] = True

        with patch.object(server, "ObservabilityServer", FakeObserver):
            router = self.run_main("--observe-port", "12002")

        self.assertIsNotNone(router._observability)
        self.assertIs(started["hub"], router._observability)
        self.assertEqual(started["port"], 12002)
        self.assertTrue(started["started"])
        # The dashboard is torn down with the server, not leaked.
        self.assertTrue(started["stopped"])

    def test_auth_audit_events_reach_the_hub_without_credentials(self):
        with patch.object(server, "ObservabilityServer") as observer:
            observer.return_value.port = 12002
            router = self.run_main("--observe-port", "12002")

        hub = router._observability
        router.authenticator._audit("auth_failure", "alice", "127.0.0.1:1")

        events = hub.snapshot()["events"]
        self.assertEqual(events[-1]["name"], "auth_failure")
        self.assertEqual(events[-1]["identity"], "alice")
        self.assertNotIn("password", events[-1])

    def test_non_positive_timings_are_rejected_before_startup(self):
        for flag in ("--auth-timeout", "--heartbeat-interval", "--heartbeat-timeout"):
            for value in ("0", "-1", "nan", "abc"):
                with self.subTest(flag=flag, value=value):
                    with self.assertRaises(SystemExit) as raised:
                        with contextlib.redirect_stderr(io.StringIO()):
                            self.run_main(flag, value)
                    self.assertEqual(raised.exception.code, 2)

    def test_ws_startup_waits_for_readiness(self):
        stop = threading.Event()

        def ready_listener(host, port, router, **kwargs):
            kwargs["ready"].set()
            stop.wait(2)

        thread = server._start_ws_listener(
            ready_listener,
            host="127.0.0.1",
            port=0,
            router=object(),
            ssl_context=None,
            origins=[],
            startup_timeout=1,
        )
        self.assertTrue(thread.is_alive())
        stop.set()
        thread.join(2)
        self.assertFalse(thread.is_alive())

    def test_ws_startup_surfaces_bind_failure(self):
        failure = OSError("address already in use")

        def failing_listener(host, port, router, **kwargs):
            raise failure

        with self.assertRaises(OSError) as raised:
            server._start_ws_listener(
                failing_listener,
                host="127.0.0.1",
                port=12001,
                router=object(),
                ssl_context=None,
                origins=[],
                startup_timeout=1,
            )
        self.assertIs(raised.exception, failure)

    def test_main_aborts_before_tcp_when_ws_listener_fails(self):
        argv = ["server.py", "--insecure"]
        with (
            patch.object(sys, "argv", argv),
            patch.object(server.PasswordStore, "from_file", return_value=object()),
            patch("relay.ws.serve_ws", side_effect=OSError("bind failed")),
            patch.object(server, "serve_tcp") as serve_tcp,
            self.assertRaises(SystemExit) as raised,
        ):
            server.main()

        self.assertEqual(raised.exception.code, 2)
        serve_tcp.assert_not_called()


if __name__ == "__main__":
    unittest.main()
