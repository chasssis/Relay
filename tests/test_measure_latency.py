import os
import unittest
from unittest.mock import patch

from relay.protocol import encode_frame
from tools.measure_latency import (
    FramedSocket,
    authenticate,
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
    def test_matching_skips_unrelated_pending_and_reads_more(self):
        roster = {"type": "CLIENT_LIST", "clients": ["alice#1"]}
        ack = {"type": "ACK_DELIVERED", "msg_id": "m1"}
        client = FramedSocket(ChunkSocket([encode_frame(ack)]))
        client.pending.append(roster)

        self.assertEqual(
            client.receive_matching("ACK_DELIVERED", "msg_id", "m1"),
            ack,
        )
        self.assertEqual(client.receive(), roster)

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


if __name__ == "__main__":
    unittest.main()
