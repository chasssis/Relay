"""The single definition of "loopback" that gates plaintext everywhere."""
import socket
import unittest
from unittest.mock import patch

from relay.netaddr import (
    describe_binding,
    is_loopback_address,
    is_loopback_host,
    is_wildcard_address,
    parse_address,
    resolve_addresses,
)


class TestLiteralAddresses(unittest.TestCase):
    def test_loopback_literals_are_accepted(self):
        for value in ("127.0.0.1", "127.0.0.53", "127.255.255.254", "::1",
                      "0:0:0:0:0:0:0:1", "[::1]"):
            with self.subTest(value=value):
                self.assertTrue(is_loopback_address(value), value)

    def test_routable_literals_are_rejected(self):
        for value in ("203.0.113.5", "192.0.2.10", "198.51.100.8", "2001:db8::1",
                      "169.254.1.1"):
            with self.subTest(value=value):
                self.assertFalse(is_loopback_address(value), value)

    def test_wildcards_are_detected_structurally_not_by_string(self):
        # A string list would miss most spellings of the same address.
        for value in ("0.0.0.0", "::", "::0", "0:0:0:0:0:0:0:0", "[::]"):
            with self.subTest(value=value):
                self.assertTrue(is_wildcard_address(value), value)
                self.assertFalse(is_loopback_address(value), value)

    def test_ipv4_mapped_ipv6_is_unmapped_explicitly(self):
        # Whether ::ffff:127.0.0.1 reports is_loopback has varied across
        # CPython versions, and CI runs a 3.10/3.12/3.13 matrix.
        self.assertEqual(str(parse_address("::ffff:127.0.0.1")), "127.0.0.1")
        self.assertTrue(is_loopback_address("::ffff:127.0.0.1"))
        self.assertFalse(is_loopback_address("::ffff:203.0.113.5"))

    def test_unparseable_values_fail_closed(self):
        for value in ("", None, "not-an-address", "999.1.1.1", "  "):
            with self.subTest(value=value):
                self.assertFalse(is_loopback_address(value))
                self.assertFalse(is_wildcard_address(value))


class TestHostResolution(unittest.TestCase):
    def resolving_to(self, *addresses):
        infos = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (a, 0))
                 for a in addresses]
        return patch("socket.getaddrinfo", return_value=infos)

    def test_localhost_resolves_to_loopback_on_this_machine(self):
        self.assertTrue(is_loopback_host("localhost"))

    def test_empty_host_means_bind_everything_and_is_refused(self):
        for value in ("", "   ", None):
            with self.subTest(value=value):
                self.assertFalse(is_loopback_host(value))

    def test_dual_stack_loopback_is_accepted(self):
        with self.resolving_to("127.0.0.1", "::1"):
            self.assertTrue(is_loopback_host("localhost"))

    def test_every_resolved_address_must_be_loopback(self):
        # The dangerous case: a name that resolves to loopback AND a routable
        # address would pass an `any()` check and smuggle in a remote bind.
        with self.resolving_to("127.0.0.1", "203.0.113.5"):
            self.assertFalse(is_loopback_host("split-horizon.test"))
        with self.resolving_to("203.0.113.5", "127.0.0.1"):
            self.assertFalse(is_loopback_host("split-horizon.test"))

    def test_unresolvable_hosts_fail_closed(self):
        with patch("socket.getaddrinfo", side_effect=socket.gaierror("nope")):
            self.assertFalse(is_loopback_host("no-such-host.invalid"))
            self.assertEqual(resolve_addresses("no-such-host.invalid"), [])

    def test_a_host_resolving_to_nothing_fails_closed(self):
        with patch("socket.getaddrinfo", return_value=[]):
            self.assertFalse(is_loopback_host("empty.test"))

    def test_description_is_secret_free_and_shows_resolution(self):
        with self.resolving_to("127.0.0.1", "::1"):
            described = describe_binding("localhost", 12000)

        self.assertIn("localhost", described)
        self.assertIn("127.0.0.1", described)
        self.assertIn("::1", described)



class TestPostBindEnforcement(unittest.TestCase):
    """The TOCTOU defence: what was bound, not what was typed."""

    def serve(self, target, host, **kwargs):
        import threading
        from relay.registry import ClientRegistry
        from relay.router import Router
        from relay.store import MessageStore
        from tests.helpers import AllowAllAuthenticator

        router = Router(ClientRegistry(), MessageStore(), AllowAllAuthenticator())
        failure = []
        ready, stop = threading.Event(), threading.Event()

        def run():
            try:
                target(host, 0, router, ready=ready, stop=stop, **kwargs)
            except BaseException as exc:      # noqa: BLE001 - recorded, asserted
                failure.append(exc)
            finally:
                ready.set()

        thread = threading.Thread(target=run, daemon=True)
        thread.start()
        ready.wait(5)
        stop.set()
        thread.join(5)
        return failure

    def test_tcp_refuses_a_wildcard_bind_when_loopback_is_required(self):
        from relay.tcp import serve_tcp

        failure = self.serve(serve_tcp, "0.0.0.0", require_loopback=True)

        self.assertTrue(failure, "serve_tcp bound a wildcard address anyway")
        self.assertIsInstance(failure[0], RuntimeError)
        self.assertIn("non-loopback", str(failure[0]))

    def test_tcp_allows_a_loopback_bind_when_loopback_is_required(self):
        from relay.tcp import serve_tcp

        self.assertEqual(
            self.serve(serve_tcp, "127.0.0.1", require_loopback=True), []
        )

    def test_tcp_allows_a_wildcard_bind_when_loopback_is_not_required(self):
        from relay.tcp import serve_tcp

        self.assertEqual(self.serve(serve_tcp, "0.0.0.0"), [])

    @unittest.skipUnless(
        __import__("importlib").util.find_spec("websockets"),
        "pip install websockets",
    )
    def test_ws_refuses_a_wildcard_bind_when_loopback_is_required(self):
        from relay.ws import serve_ws

        failure = self.serve(serve_ws, "0.0.0.0", require_loopback=True)

        self.assertTrue(failure, "serve_ws bound a wildcard address anyway")
        self.assertIsInstance(failure[0], RuntimeError)
        self.assertIn("non-loopback", str(failure[0]))


class TestEveryListenerEnforcesPostBind(unittest.TestCase):
    """A future listener must fail a test rather than ship unguarded.

    A single bind-collector would need cross-thread plumbing for no security
    gain today, but the trap is structural: the WS listener shipped without the
    post-bind check because it was added one listener at a time. This
    enumerates them, so the fourth one has to opt out deliberately.
    """

    LISTENERS = (
        ("relay.tcp", "serve_tcp"),
        ("relay.ws", "serve_ws"),
    )

    def test_every_listener_accepts_require_loopback(self):
        import importlib
        import inspect

        for module_name, func_name in self.LISTENERS:
            with self.subTest(listener=func_name):
                module = importlib.import_module(module_name)
                signature = inspect.signature(getattr(module, func_name))
                self.assertIn(
                    "require_loopback", signature.parameters,
                    f"{func_name} has no post-bind loopback gate",
                )

    def test_every_listener_re_checks_the_bound_address(self):
        import importlib
        import inspect

        for module_name, func_name in self.LISTENERS:
            with self.subTest(listener=func_name):
                module = importlib.import_module(module_name)
                source = inspect.getsource(getattr(module, func_name))
                # The check must consult what was actually bound, not the
                # argument, which is the whole point of a post-bind re-check.
                self.assertIn("bound_address(", source, func_name)
                self.assertIn("is_loopback_address(", source, func_name)

    def test_the_enumeration_covers_every_serve_function_in_the_tree(self):
        # If a new serve_* listener appears, this fails until it is either
        # added above or deliberately excluded.
        import pkgutil
        import importlib

        import relay

        found = set()
        for info in pkgutil.iter_modules(relay.__path__):
            module = importlib.import_module(f"relay.{info.name}")
            for name in dir(module):
                if name.startswith("serve_"):
                    found.add((f"relay.{info.name}", name))

        self.assertEqual(found, set(self.LISTENERS))

if __name__ == "__main__":
    unittest.main()
