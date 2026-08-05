import os
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from relay.heartbeat import make_heartbeat_factory
from relay.protocol import FrameDecoder, encode_frame, make_dm_request
from relay.registry import ClientRegistry
from relay.router import Router
from relay.store import MessageStore
from relay.tcp import serve_tcp
from tests.helpers import TEST_PASSWORD, AllowAllAuthenticator
from tools.measure_latency import (
    FramedSocket,
    authenticate,
    connect,
    password_from_env_or_prompt,
    percentile,
)


class ChunkSocket:
    def __init__(self, incoming=()):
        self.incoming = iter(incoming)
        self.sent = []

    def recv(self, _size):
        return next(self.incoming, b"")

    def sendall(self, data):
        self.sent.append(data)


class TestFramedSocket(unittest.TestCase):
    def test_matching_skips_unrelated_and_requires_delivered_outcome(self):
        roster = {"type": "CLIENT_LIST", "clients": ["alice#1"]}
        accepted = {
            "type": "DM_OUTCOME",
            "msg_id": "m1",
            "outcome": "ACCEPTED",
        }
        delivered = {
            "type": "DM_OUTCOME",
            "msg_id": "m1",
            "outcome": "DELIVERED",
        }
        client = FramedSocket(ChunkSocket([encode_frame(delivered)]))
        client.pending.extend((roster, accepted))

        self.assertEqual(
            client.receive_matching(
                "DM_OUTCOME", "msg_id", "m1", outcome="DELIVERED"
            ),
            delivered,
        )
        self.assertEqual(client.receive(), roster)
        self.assertEqual(client.receive(), accepted)

    def test_auth_failure_is_explicit(self):
        failure = {
            "type": "AUTH_FAILED",
            "code": "AUTH_FAILED",
            "detail": "authentication failed",
        }
        client = FramedSocket(ChunkSocket([encode_frame(failure)]))
        with self.assertRaisesRegex(PermissionError, "authentication failed"):
            authenticate(client, "alice", "wrong password")
        self.assertEqual(len(client.sock.sent), 1)


    def test_heartbeat_pings_are_answered_and_never_buffered(self):
        ping = {"type": "PING", "ping_id": "ping-1"}
        roster = {"type": "CLIENT_LIST", "clients": ["alice#1"]}
        client = FramedSocket(ChunkSocket([encode_frame(ping) + encode_frame(roster)]))

        self.assertEqual(client.receive(), roster)
        self.assertEqual(
            [FrameDecoder().feed(frame)[0] for frame in client.sock.sent],
            [{"type": "PONG", "ping_id": "ping-1"}],
        )
        self.assertEqual(list(client.pending), [])

    def test_matching_answers_pings_while_waiting_for_an_outcome(self):
        pings = b"".join(
            encode_frame({"type": "PING", "ping_id": f"ping-{n}"})
            for n in range(3)
        )
        delivered = {
            "type": "DM_OUTCOME", "msg_id": "m1", "outcome": "DELIVERED",
        }
        client = FramedSocket(ChunkSocket([pings, encode_frame(delivered)]))

        self.assertEqual(
            client.receive_matching(
                "DM_OUTCOME", "msg_id", "m1", outcome="DELIVERED"
            ),
            delivered,
        )
        # Unanswered PINGs would otherwise accumulate in pending forever.
        self.assertEqual(list(client.pending), [])
        self.assertEqual(len(client.sock.sent), 3)

    def test_benchmark_survives_a_server_that_is_actively_probing(self):
        router = Router(
            ClientRegistry(),
            MessageStore(),
            AllowAllAuthenticator(),
            heartbeat_factory=make_heartbeat_factory(
                interval=0.05, pong_deadline=0.15, resolution=0.02
            ),
        )
        ready, stop = threading.Event(), threading.Event()
        thread = threading.Thread(
            target=serve_tcp,
            args=("127.0.0.1", 0, router),
            kwargs={"ready": ready, "stop": stop},
            daemon=True,
        )
        thread.start()
        self.addCleanup(thread.join, 2)
        self.addCleanup(stop.set)
        self.assertTrue(ready.wait(5))

        client = connect("127.0.0.1", ready.port, False, Path("unused"))
        try:
            client_id = authenticate(client, "bench", TEST_PASSWORD)
            client.receive_matching("CLIENT_LIST")
            for index in range(4):
                # Outlives several heartbeat intervals without being evicted.
                msg_id = f"bench-{index}"
                client.send(make_dm_request(client_id, "ping", None, msg_id))
                client.receive_matching(
                    "DM_OUTCOME", "msg_id", msg_id, outcome="DELIVERED"
                )
                time.sleep(0.08)
            self.assertEqual(router.registry.ids(), [client_id])
        finally:
            client.sock.close()


class TestBenchmarkHelpers(unittest.TestCase):
    def test_nearest_rank_percentile(self):
        self.assertEqual(percentile([1, 2, 3, 4, 5], 0.95), 5)

    def test_password_environment_variable_is_required(self):
        with patch.dict(os.environ, {"RELAY_TEST_PASSWORD": "secret"}):
            self.assertEqual(
                password_from_env_or_prompt(
                    "RELAY_TEST_PASSWORD", "unused prompt"
                ),
                "secret",
            )
        with self.assertRaisesRegex(ValueError, "is not set"):
            password_from_env_or_prompt(
                "RELAY_MISSING_PASSWORD", "unused prompt"
            )



class TestInsecureGate(unittest.TestCase):
    """Requirement 4: the benchmark tool refuses remote plaintext."""

    def run_main(self, *argv):
        import contextlib
        import io
        import sys
        from tools import measure_latency

        stderr = io.StringIO()
        with (
            patch.object(sys, "argv", ["measure_latency.py", *argv]),
            # Stops main() immediately after argument validation, so a test
            # never reaches the interactive password prompt or a real socket.
            patch.object(
                measure_latency, "password_from_env_or_prompt",
                side_effect=ValueError("STOPPED-AFTER-VALIDATION"),
            ),
            contextlib.redirect_stderr(stderr),
            contextlib.redirect_stdout(io.StringIO()),
        ):
            try:
                measure_latency.main()
                return 0, stderr.getvalue()
            except SystemExit as exit_error:
                return exit_error.code, stderr.getvalue()

    def remote(self, host, *extra):
        return self.run_main(
            "--host", host, "--sender", "alice", "--recipient", "bob",
            "--server-commit", "0" * 40, *extra,
        )

    def test_remote_plaintext_is_refused(self):
        for host in ("203.0.113.5", "relay.example.com"):
            with self.subTest(host=host):
                code, err = self.remote(host, "--insecure")
                self.assertEqual(code, 2)
                self.assertIn("refusing to measure plaintext", err)

    def test_the_override_requires_insecure(self):
        code, err = self.remote(
            "203.0.113.5", "--dangerously-allow-insecure-remote"
        )

        self.assertEqual(code, 2)
        self.assertIn("requires --insecure", err)

    def test_loopback_plaintext_passes_the_gate(self):
        code, err = self.remote("127.0.0.1", "--insecure")

        self.assertNotIn("refusing to measure plaintext", err)
        # Reaching the sentinel proves execution got past the gate rather than
        # being refused for some unrelated reason.
        self.assertIn("STOPPED-AFTER-VALIDATION", err)


class TestToolPeerRecheck(unittest.TestCase):
    def test_a_non_loopback_peer_is_refused_before_the_password_is_sent(self):
        from unittest.mock import MagicMock
        from tools.measure_latency import connect

        sock = MagicMock()
        sock.getpeername.return_value = ("203.0.113.5", 12000)
        with patch("socket.create_connection", return_value=sock):
            with self.assertRaisesRegex(ConnectionError, "non-loopback peer"):
                connect("relay.example.com", 12000, False, Path("unused"),
                        require_loopback_peer=True)

        sock.sendall.assert_not_called()
        sock.close.assert_called_once()

    def test_a_loopback_peer_is_accepted(self):
        from unittest.mock import MagicMock
        from tools.measure_latency import connect

        sock = MagicMock()
        sock.getpeername.return_value = ("127.0.0.1", 12000)
        with patch("socket.create_connection", return_value=sock):
            self.assertIsNotNone(
                connect("localhost", 12000, False, Path("unused"),
                        require_loopback_peer=True)
            )

if __name__ == "__main__":
    unittest.main()
