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
        for value in ("10.0.0.5", "192.168.1.10", "8.8.8.8", "2001:db8::1",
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
        self.assertFalse(is_loopback_address("::ffff:10.0.0.5"))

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
        with self.resolving_to("127.0.0.1", "10.0.0.5"):
            self.assertFalse(is_loopback_host("split-horizon.test"))
        with self.resolving_to("10.0.0.5", "127.0.0.1"):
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


if __name__ == "__main__":
    unittest.main()
