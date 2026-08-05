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

        def fake_serve_tcp(host, port, router, **kwargs):
            captured["router"] = router
            captured["kwargs"] = kwargs

        # Loopback explicitly: --insecure on the default 0.0.0.0 is refused,
        # which is the point of the Phase 8 gate.
        argv = [
            "server.py", "--insecure", "--no-ws", "--host", "127.0.0.1",
            *extra_argv,
        ]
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

    def run_raw(self, *argv):
        """Run main() with no --insecure/--no-ws defaults injected."""
        captured = {}

        def fake_serve_tcp(host, port, router, **kwargs):
            captured["router"] = router
            captured["kwargs"] = kwargs

        with (
            patch.object(sys, "argv", ["server.py", *argv]),
            patch.object(server.PasswordStore, "from_file", return_value=object()),
            patch.object(server, "serve_tcp", side_effect=fake_serve_tcp),
        ):
            server.main()
        return captured

    def expect_error(self, *argv):
        stderr = io.StringIO()
        with self.assertRaises(SystemExit) as raised:
            with contextlib.redirect_stderr(stderr):
                self.run_raw(*argv)
        self.assertEqual(raised.exception.code, 2)
        return stderr.getvalue()

    def test_insecure_on_the_default_wildcard_bind_is_refused(self):
        # The headline Phase 8 criterion: --insecure must no longer be able to
        # expose plaintext on the default 0.0.0.0 by accident.
        message = self.expect_error("--insecure", "--no-ws")

        self.assertIn("refusing plaintext", message)
        self.assertIn("0.0.0.0", message)

    def test_insecure_on_a_routable_bind_is_refused(self):
        for host in ("203.0.113.5", "192.0.2.10", "::"):
            with self.subTest(host=host):
                message = self.expect_error(
                    "--insecure", "--no-ws", "--host", host
                )
                self.assertIn("refusing plaintext", message)

    def test_insecure_on_loopback_is_allowed(self):
        for host in ("127.0.0.1", "localhost"):
            with self.subTest(host=host):
                captured = self.run_raw(
                    "--insecure", "--no-ws", "--host", host
                )
                self.assertTrue(captured["kwargs"]["require_loopback"])

    def test_the_dangerous_override_permits_a_remote_plaintext_bind(self):
        with contextlib.redirect_stdout(io.StringIO()) as out:
            captured = self.run_raw(
                "--insecure", "--no-ws", "--host", "203.0.113.5",
                "--dangerously-allow-insecure-remote",
            )

        self.assertIn("INSECURE REMOTE MODE", out.getvalue())
        self.assertIn("plaintext", out.getvalue())
        # The post-bind re-check is disabled only by the explicit override.
        self.assertFalse(captured["kwargs"]["require_loopback"])

    def test_the_dangerous_override_requires_insecure(self):
        message = self.expect_error(
            "--no-ws", "--dangerously-allow-insecure-remote",
        )

        self.assertIn("requires --insecure", message)

    def test_tls_mode_does_not_restrict_the_bind_address(self):
        # Only plaintext is gated; a TLS listener may bind anywhere.
        captured = self.run_raw("--no-ws", "--host", "0.0.0.0")

        self.assertFalse(captured["kwargs"]["require_loopback"])

    def test_insecure_mode_publishes_a_secret_free_startup_event(self):
        with patch.object(server, "ObservabilityServer") as observer:
            observer.return_value.port = 12002
            with contextlib.redirect_stdout(io.StringIO()):
                captured = self.run_raw(
                    "--insecure", "--no-ws", "--host", "127.0.0.1",
                    "--observe-port", "12002",
                )

        events = captured["router"]._observability.snapshot()["events"]
        insecure = next(e for e in events if e["name"] == "insecure_mode")
        self.assertEqual(insecure["severity"], "warning")
        self.assertIn("loopback", insecure["detail"])

    def test_remote_insecure_startup_event_is_escalated(self):
        with patch.object(server, "ObservabilityServer") as observer:
            observer.return_value.port = 12002
            with contextlib.redirect_stdout(io.StringIO()):
                captured = self.run_raw(
                    "--insecure", "--no-ws", "--host", "203.0.113.5",
                    "--dangerously-allow-insecure-remote",
                    "--observe-port", "12002",
                )

        events = captured["router"]._observability.snapshot()["events"]
        insecure = next(e for e in events if e["name"] == "insecure_mode")
        self.assertEqual(insecure["severity"], "error")
        self.assertIn("REMOTE", insecure["detail"])

    def test_fault_injection_requires_both_flags(self):
        message = self.expect_error(
            "--insecure", "--no-ws", "--host", "127.0.0.1",
            "--fail-delivery-on", "2",
        )
        self.assertIn("requires --enable-local-fault-injection", message)

        message = self.expect_error(
            "--insecure", "--no-ws", "--host", "127.0.0.1",
            "--enable-local-fault-injection",
        )
        self.assertIn("requires --fail-delivery-on", message)

    def test_fault_injection_requires_a_loopback_bind(self):
        for host in ("0.0.0.0", "203.0.113.5", "::"):
            with self.subTest(host=host):
                message = self.expect_error(
                    "--no-ws", "--host", host,
                    "--enable-local-fault-injection", "--fail-delivery-on", "2",
                )
                self.assertIn("requires a loopback", message)

    def test_fault_injection_is_incompatible_with_the_dangerous_override(self):
        # The Phase 8 seam, deliberately left open until faults.py existed.
        message = self.expect_error(
            "--no-ws", "--insecure", "--host", "203.0.113.5",
            "--dangerously-allow-insecure-remote",
            "--enable-local-fault-injection", "--fail-delivery-on", "2",
        )

        self.assertIn("cannot be combined with", message)
        self.assertIn("--dangerously-allow-insecure-remote", message)

    def test_fault_injection_rejects_a_non_positive_trigger(self):
        for value in ("0", "-1"):
            with self.subTest(value=value):
                message = self.expect_error(
                    "--insecure", "--no-ws", "--host", "127.0.0.1",
                    "--enable-local-fault-injection", "--fail-delivery-on", value,
                )
                self.assertIn("must be 1 or greater", message)

    def run_with_ws(self, *argv):
        """Run main() capturing the WebSocket listener's keyword arguments."""
        captured = {}

        def fake_ws(target, **kwargs):
            captured["ws"] = kwargs

        with (
            patch.object(sys, "argv", ["server.py", *argv]),
            patch.object(server.PasswordStore, "from_file", return_value=object()),
            patch.object(server, "_start_ws_listener", side_effect=fake_ws),
            patch.object(server, "serve_tcp"),
            contextlib.redirect_stdout(io.StringIO()),
        ):
            server.main()
        return captured["ws"]

    def test_fault_injection_gates_the_websocket_bind_too(self):
        # Requirement 3 says EVERY relay bind must be loopback. serve_ws binds
        # and starts serving before arm_faults runs, so leaving it ungated
        # would put the whole TOCTOU that arm_faults closes on the other
        # listener: a name resolving loopback at pre-flight and remote at the
        # WS bind would yield an armed injector on a reachable listener.
        # Note there is no --insecure here: TLS must not exempt the WS bind.
        kwargs = self.run_with_ws(
            "--host", "127.0.0.1",
            "--enable-local-fault-injection", "--fail-delivery-on", "2",
        )

        self.assertTrue(kwargs["require_loopback"])

    def test_the_websocket_bind_is_not_gated_without_faults_or_insecure(self):
        # The gate is scoped: an ordinary TLS server may still bind anywhere.
        kwargs = self.run_with_ws("--host", "0.0.0.0")

        self.assertFalse(kwargs["require_loopback"])

    def test_faults_are_disabled_by_default(self):
        router = self.run_main()

        self.assertFalse(router.faults.enabled)

    def test_the_injector_is_armed_only_after_the_bind_is_confirmed(self):
        # Ordering: parse -> pre-flight resolve -> bind -> getsockname confirms
        # loopback -> arm. Arming on the pre-flight alone would rebuild the DNS
        # TOCTOU that Phase 8 closed, in the feature that must never be
        # reachable remotely.
        captured = self.run_raw(
            "--insecure", "--no-ws", "--host", "127.0.0.1",
            "--enable-local-fault-injection", "--fail-delivery-on", "2",
        )
        router = captured["router"]
        on_bound = captured["kwargs"]["on_bound"]

        # serve_tcp was patched out, so nothing has been bound yet.
        self.assertFalse(router.faults.enabled)

        on_bound("127.0.0.1")
        self.assertTrue(router.faults.enabled)
        self.assertTrue(router.faults.armed)

    def test_arming_refuses_a_non_loopback_bound_address(self):
        captured = self.run_raw(
            "--insecure", "--no-ws", "--host", "127.0.0.1",
            "--enable-local-fault-injection", "--fail-delivery-on", "2",
        )

        # DNS moved between the pre-flight check and the bind.
        with self.assertRaisesRegex(RuntimeError, "non-loopback"):
            captured["kwargs"]["on_bound"]("203.0.113.5")

        self.assertFalse(captured["router"].faults.enabled)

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


class TestAuditMirror(unittest.TestCase):
    """The audit sink republishes every audit event under a catalogued name.

    ``_audit_sink`` publishes ``auth.<audit event>`` with a *dynamic* name, so
    the static publish-site scan in tests/test_observability.py cannot see it.
    This drives the real sink with every member of ``AUDIT_EVENTS`` and pins
    what reaches the hub — including that the canonical username is mirrored
    (that is deliberate and documented; the JSONL audit log records it too)
    while the password never can be.
    """

    def test_every_audit_event_mirrors_to_a_catalogued_hub_event(self):
        import tempfile
        from pathlib import Path

        from relay.auth import AUDIT_EVENTS
        from relay.observability import EVENT_NAMES, ObservabilityHub

        hub = ObservabilityHub()
        with tempfile.TemporaryDirectory() as directory:
            sink = server._audit_sink(Path(directory) / "audit.jsonl", hub)
            for event in sorted(AUDIT_EVENTS):
                sink(event, "alice", "127.0.0.1:5000")

        published = hub.snapshot()["events"]
        names = {f"{e['category']}.{e['name']}" for e in published}
        self.assertEqual(names, {f"auth.{e}" for e in sorted(AUDIT_EVENTS)})
        self.assertLessEqual(names, EVENT_NAMES)
        for event in published:
            self.assertEqual(event["identity"], "alice")
        severities = {e["name"]: e["severity"] for e in published}
        self.assertEqual(severities["auth_success"], "info")
        for name, severity in severities.items():
            if name != "auth_success":
                self.assertEqual(severity, "warning", name)


if __name__ == "__main__":
    unittest.main()
