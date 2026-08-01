"""End-to-end over real sockets on localhost (ephemeral port)."""
import socket
import struct
import sys
import threading
import time
import unittest

from relay.protocol import (
    FrameDecoder,
    MAX_FRAME,
    encode_frame,
    make_ack_read_request,
    make_exit_request,
    make_pong_response,
    validate_server_message,
)
from relay.commands import parse_command
from relay.heartbeat import DEFAULT_WRITE_DEADLINE, make_heartbeat_factory

# struct timeval on POSIX; a DWORD of milliseconds on Windows.
DEADLINE_OPTION_SIZE = 4 if sys.platform == "win32" else struct.calcsize("@ll")


def unpack_deadline(raw):
    if sys.platform == "win32":
        return struct.unpack("I", raw[:4])[0] / 1000.0
    seconds, microseconds = struct.unpack("@ll", raw[:DEADLINE_OPTION_SIZE])
    return seconds + microseconds / 1e6
from relay.registry import ClientRegistry
from relay.router import Router
from relay.store import MessageStore
from relay.tcp import TLS_HANDSHAKE_TIMEOUT, serve_tcp
from tests.helpers import AllowAllAuthenticator, auth_message


def wait_for(predicate, timeout=5):
    """Poll a server-side condition that converges after a client-visible write."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(0.005)
    return predicate()


class TestClient:
    """Minimal blocking test client speaking the frame protocol."""
    def __init__(self, port):
        self.sock = socket.create_connection(("127.0.0.1", port), timeout=5)
        self.dec = FrameDecoder()
        self.inbox = []

    def send(self, msg):
        self.sock.sendall(encode_frame(msg))

    def recv_until(self, mtype, timeout=5):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            for index, m in enumerate(self.inbox):
                if m["type"] == mtype:
                    return self.inbox.pop(index)
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            self.sock.settimeout(remaining)
            data = self.sock.recv(4096)
            if not data:
                raise AssertionError(
                    f"connection closed before {mtype}; got {self.inbox}"
                )
            self.inbox.extend(self.dec.feed(data))
        raise AssertionError(f"no {mtype} within timeout; got {self.inbox}")

    def close(self):
        try:
            self.sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        self.sock.close()


class AutoPongClient:
    """Test peer whose receiver thread answers PING the way real clients do."""

    def __init__(self, port):
        self.sock = socket.create_connection(("127.0.0.1", port), timeout=5)
        self.dec = FrameDecoder()
        self.inbox = []
        self.inbox_lock = threading.Lock()
        self.send_lock = threading.Lock()
        self.stopped = threading.Event()
        self.thread = threading.Thread(target=self._pump, daemon=True)
        self.thread.start()

    def send(self, msg):
        with self.send_lock:
            self.sock.sendall(encode_frame(msg))

    def _pump(self):
        try:
            while not self.stopped.is_set():
                self.sock.settimeout(0.2)
                try:
                    data = self.sock.recv(4096)
                except socket.timeout:
                    continue
                except OSError:
                    return
                if not data:
                    return
                for message in self.dec.feed(data):
                    if message["type"] == "PING":
                        self.send(make_pong_response(message["ping_id"]))
                    with self.inbox_lock:
                        self.inbox.append(message)
        finally:
            self.stopped.set()

    def recv_until(self, mtype, timeout=5):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            with self.inbox_lock:
                for index, message in enumerate(self.inbox):
                    if message["type"] == mtype:
                        return self.inbox.pop(index)
            time.sleep(0.005)
        raise AssertionError(f"no {mtype} within timeout; got {self.inbox}")

    def close(self):
        self.stopped.set()
        try:
            self.sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        self.sock.close()
        self.thread.join(2)


class BlockingTLSContext:
    """Test double that stalls one handshake while observing later accepts."""
    def __init__(self):
        self.calls = 0
        self.timeouts = []
        self.second_handshake = threading.Event()
        self.release_first = threading.Event()
        self.lock = threading.Lock()

    def wrap_socket(self, sock, server_side):
        self.assert_server_side = server_side
        with self.lock:
            self.calls += 1
            call = self.calls
            self.timeouts.append(sock.gettimeout())
        if call == 1:
            self.release_first.wait(5)
        else:
            self.second_handshake.set()
        return sock


class TestTCPIntegration(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.router = Router(
            ClientRegistry(), MessageStore(), AllowAllAuthenticator()
        )
        # Port 0 = OS picks a free port; serve_tcp stores it on the event.
        cls.ready = threading.Event()
        cls.stop = threading.Event()
        cls.thread = threading.Thread(
            target=serve_tcp,
            args=("127.0.0.1", 0, cls.router),
            kwargs={"ready": cls.ready, "stop": cls.stop}, daemon=True)
        cls.thread.start()
        assert cls.ready.wait(5), "server did not start"
        cls.port = cls.ready.port     # set by serve_tcp before set()

    @classmethod
    def tearDownClass(cls):
        cls.stop.set()
        cls.thread.join(2)
        assert not cls.thread.is_alive(), "TCP test server did not stop"

    def start_auth_server(self, auth_timeout, heartbeat_factory=None):
        router = Router(
            ClientRegistry(),
            MessageStore(),
            AllowAllAuthenticator(),
            auth_timeout=auth_timeout,
            heartbeat_factory=heartbeat_factory,
        )
        ready = threading.Event()
        stop = threading.Event()
        thread = threading.Thread(
            target=serve_tcp,
            args=("127.0.0.1", 0, router),
            kwargs={"ready": ready, "stop": stop},
            daemon=True,
        )
        thread.start()
        self.assertTrue(ready.wait(2), "auth deadline server did not start")
        return router, ready.port, stop, thread

    def start_heartbeat_server(self, interval=0.1, pong_deadline=0.3):
        return self.start_auth_server(
            5.0,
            make_heartbeat_factory(
                interval=interval,
                pong_deadline=pong_deadline,
                resolution=0.02,
            ),
        )

    def test_accepted_socket_gets_the_bounded_write_deadline(self):
        router, port, stop, thread = self.start_auth_server(5.0)
        client = TestClient(port)
        try:
            client.send(auth_message("Bound"))
            client.recv_until("AUTH_SUCCESS")
            session = router.registry.get(router.registry.ids()[0])
            deadline = session._sock.getsockopt(
                socket.SOL_SOCKET, socket.SO_SNDTIMEO, DEADLINE_OPTION_SIZE
            )
        finally:
            client.close()
            stop.set()
            thread.join(2)

        # The reader thread has already called settimeout(None) on this socket;
        # SO_SNDTIMEO must still be in force, which is why settimeout is not
        # used to bound writes.
        self.assertEqual(unpack_deadline(deadline), DEFAULT_WRITE_DEADLINE)

    def test_answering_client_keeps_its_session_and_reports_rtt(self):
        router, port, stop, thread = self.start_heartbeat_server()
        client = TestClient(port)
        try:
            client.send(auth_message("Healthy"))
            client_id = client.recv_until("AUTH_SUCCESS")["id"]

            for _ in range(3):
                ping = client.recv_until("PING", timeout=3)
                self.assertTrue(1 <= len(ping["ping_id"]) <= 128)
                client.send(make_pong_response(ping["ping_id"]))

            self.assertEqual(router.registry.ids(), [client_id])
            session = router.registry.get(client_id)
            snapshot = router.heartbeat_snapshot(session)
            self.assertGreaterEqual(snapshot["pongs_matched"], 2)
            self.assertIsNotNone(snapshot["rtt_ms"])
            self.assertTrue(snapshot["running"])

            # The session is still fully usable, not merely open.
            client.send({"type": "DM", "id": "after-pongs", "to": client_id,
                         "body": "still routing", "reply_to": None})
            self.assertEqual(client.recv_until("DM")["body"], "still routing")
        finally:
            client.close()
            stop.set()
            thread.join(2)
        self.assertFalse(thread.is_alive())

    def test_client_that_suppresses_pong_is_removed_in_bounded_time(self):
        router, port, stop, thread = self.start_heartbeat_server(
            interval=0.1, pong_deadline=0.2
        )
        silent = TestClient(port)
        witness = AutoPongClient(port)
        try:
            silent.send(auth_message("Silent"))
            silent_id = silent.recv_until("AUTH_SUCCESS")["id"]
            witness.send(auth_message("Witness"))
            witness_id = witness.recv_until("AUTH_SUCCESS")["id"]
            witness.recv_until("CLIENT_LIST")

            started = time.monotonic()
            silent.recv_until("PING", timeout=3)
            error = silent.recv_until("ERROR", timeout=3)
            self.assertEqual(error["code"], "HEARTBEAT_TIMEOUT")
            self.assertEqual(error["request_type"], "PING")
            self.assertIsNotNone(error["request_id"])
            self.assertTrue(error["fatal"])
            silent.sock.settimeout(2)
            self.assertEqual(silent.sock.recv(1), b"")
            self.assertLess(time.monotonic() - started, 2.0)

            # The eviction converges on the ordinary disconnect path.
            roster = witness.recv_until("CLIENT_LIST", timeout=3)
            while silent_id in roster["clients"]:
                roster = witness.recv_until("CLIENT_LIST", timeout=3)
            self.assertEqual(roster["clients"], [witness_id])
            self.assertEqual(router.registry.ids(), [witness_id])
        finally:
            silent.close()
            witness.close()
            stop.set()
            thread.join(2)
        self.assertFalse(thread.is_alive())

    def test_wrong_pong_id_does_not_keep_a_dead_session_alive(self):
        router, port, stop, thread = self.start_heartbeat_server(
            interval=0.1, pong_deadline=0.2
        )
        client = TestClient(port)
        try:
            client.send(auth_message("Liar"))
            client.recv_until("AUTH_SUCCESS")
            ping = client.recv_until("PING", timeout=3)
            client.send(make_pong_response(ping["ping_id"] + "-wrong"))

            error = client.recv_until("ERROR", timeout=3)
            self.assertEqual(error["code"], "HEARTBEAT_TIMEOUT")
            # The notification is written before cleanup converges, so wait for
            # the eviction rather than racing the disconnect path.
            self.assertTrue(
                wait_for(lambda: router.registry.ids() == [], timeout=3),
                f"session was not evicted: {router.registry.ids()}",
            )
        finally:
            client.close()
            stop.set()
            thread.join(2)
        self.assertFalse(thread.is_alive())

    def test_full_conversation(self):
        a, b = TestClient(self.port), TestClient(self.port)
        try:
            a.send(auth_message("Alice"))
            auth_a = a.recv_until("AUTH_SUCCESS")
            aid = auth_a["id"]
            roster_a = a.recv_until("CLIENT_LIST")
            self.assertEqual(roster_a["clients"], [aid])
            self.assertEqual(roster_a["roster_version"], 1)
            self.assertEqual((auth_a["server_seq"], roster_a["server_seq"]), (1, 2))

            b.send(auth_message("Bob"))
            auth_b = b.recv_until("AUTH_SUCCESS")
            bid = auth_b["id"]
            updated_a = a.recv_until("CLIENT_LIST")
            self.assertEqual(set(updated_a["clients"]), {aid, bid})
            self.assertEqual(updated_a["roster_version"], 2)
            self.assertEqual(updated_a["server_seq"], 3)

            a.send({"type": "DM", "id": "x1", "to": bid,
                    "body": "hello bob", "reply_to": None})
            dm = b.recv_until("DM")
            self.assertEqual(dm["body"], "hello bob")
            self.assertEqual(dm["server_seq"], 3)
            accepted = a.recv_until("DM_OUTCOME")
            self.assertEqual(accepted["outcome"], "ACCEPTED")
            self.assertEqual(accepted["server_seq"], 4)
            delivered = a.recv_until("DM_OUTCOME")
            self.assertEqual(delivered["outcome"], "DELIVERED")
            self.assertEqual(delivered["server_seq"], 5)

            b.send(make_ack_read_request("x1"))
            read = a.recv_until("DM_OUTCOME")
            self.assertEqual(read["outcome"], "READ")
            self.assertEqual(read["msg_id"], "x1")
            self.assertEqual(read["server_seq"], 6)

            b.send(make_exit_request())
            departed = a.recv_until("CLIENT_LIST")
            self.assertEqual(departed["clients"], [aid])
            self.assertEqual(departed["roster_version"], 3)
            self.assertEqual(departed["server_seq"], 7)
        finally:
            a.close()
            b.close()

    def test_terminal_parser_dm_uses_authenticated_sender_and_stays_connected(self):
        client = TestClient(self.port)
        try:
            client.send(auth_message("Terminal"))
            client_id = client.recv_until("AUTH_SUCCESS")["id"]
            client.recv_until("CLIENT_LIST")

            command = parse_command(
                f".msg {client_id} yo", {}, client_id
            )
            self.assertNotIn("from", command)
            client.send(command)

            delivered = client.recv_until("DM")
            self.assertEqual(delivered["body"], "yo")
            self.assertEqual(delivered["from"], client_id)
            accepted = client.recv_until("DM_OUTCOME")
            self.assertEqual(
                (accepted["msg_id"], accepted["outcome"]),
                (delivered["id"], "ACCEPTED"),
            )
            outcome = client.recv_until("DM_OUTCOME")
            self.assertEqual(
                (outcome["msg_id"], outcome["outcome"]),
                (delivered["id"], "DELIVERED"),
            )

            client.send(make_exit_request())
            client.sock.settimeout(2)
            self.assertEqual(client.sock.recv(1), b"")
        finally:
            client.close()

    def test_silent_client_is_closed_at_auth_deadline_without_roster_ghost(self):
        router, port, stop, thread = self.start_auth_server(0.15)
        client = TestClient(port)
        started = time.monotonic()
        try:
            error = client.recv_until("ERROR", timeout=2)
            self.assertEqual(error["code"], "AUTH_TIMEOUT")
            self.assertIsNone(error["request_type"])
            self.assertIsNone(error["request_id"])
            self.assertTrue(error["fatal"])
            self.assertLess(time.monotonic() - started, 1.5)
            client.sock.settimeout(1)
            self.assertEqual(client.sock.recv(1), b"")
            self.assertEqual(router.registry.ids(), [])
        finally:
            client.close()
            stop.set()
            thread.join(2)
        self.assertFalse(thread.is_alive())

    def test_failed_auth_closes_connection_and_fresh_connection_can_retry(self):
        router, port, stop, thread = self.start_auth_server(1.0)
        failed = TestClient(port)
        retry = None
        try:
            message = auth_message("Alice")
            message["password"] = "wrong password"
            failed.send(message)
            error = failed.recv_until("ERROR")
            self.assertEqual(error["code"], "AUTH_FAILED")
            self.assertEqual(error["detail"], "authentication failed")
            self.assertTrue(error["fatal"])
            failed.sock.settimeout(1)
            self.assertEqual(failed.sock.recv(1), b"")
            self.assertEqual(router.registry.ids(), [])

            retry = TestClient(port)
            retry.send(auth_message("Alice"))
            self.assertEqual(retry.recv_until("AUTH_SUCCESS")["type"],
                             "AUTH_SUCCESS")
        finally:
            failed.close()
            if retry is not None:
                retry.close()
            stop.set()
            thread.join(2)
        self.assertFalse(thread.is_alive())

    def test_authenticated_client_is_not_closed_by_auth_deadline(self):
        _, port, stop, thread = self.start_auth_server(0.15)
        client = TestClient(port)
        try:
            client.send(auth_message("Alive"))
            client_id = client.recv_until("AUTH_SUCCESS")["id"]
            client.recv_until("CLIENT_LIST")
            threading.Event().wait(0.25)
            client.send({
                "type": "DM",
                "id": "after-auth-deadline",
                "to": client_id,
                "body": "still connected",
                "reply_to": None,
            })
            self.assertEqual(client.recv_until("DM")["body"],
                             "still connected")
        finally:
            client.close()
            stop.set()
            thread.join(2)
        self.assertFalse(thread.is_alive())

    def test_stalled_tls_handshake_does_not_block_accept(self):
        ready = threading.Event()
        stop = threading.Event()
        context = BlockingTLSContext()
        router = Router(
            ClientRegistry(), MessageStore(), AllowAllAuthenticator()
        )
        thread = threading.Thread(
            target=serve_tcp,
            args=("127.0.0.1", 0, router),
            kwargs={"ssl_context": context, "ready": ready, "stop": stop},
            daemon=True)
        thread.start()
        self.assertTrue(ready.wait(5), "TLS server did not start")

        first = second = None
        try:
            first = socket.create_connection(("127.0.0.1", ready.port), timeout=5)
            second = socket.create_connection(("127.0.0.1", ready.port), timeout=5)
            self.assertTrue(context.second_handshake.wait(1),
                            "second connection was blocked by first handshake")
            self.assertTrue(context.assert_server_side)
            self.assertTrue(all(
                timeout == TLS_HANDSHAKE_TIMEOUT
                for timeout in context.timeouts
            ))
        finally:
            context.release_first.set()
            if first is not None:
                first.close()
            if second is not None:
                second.close()
            stop.set()
            thread.join(2)
        self.assertFalse(thread.is_alive())

    def test_oversized_frame_disconnects_and_removes_client(self):
        client = TestClient(self.port)
        try:
            client.send(auth_message("Oversized"))
            client_id = client.recv_until("AUTH_SUCCESS")["id"]
            client.recv_until("CLIENT_LIST")

            client.sock.sendall(struct.pack(">I", MAX_FRAME + 1))
            error = client.recv_until("ERROR")
            self.assertEqual(validate_server_message(error), error)
            self.assertEqual(error["code"], "PROTOCOL")
            self.assertTrue(error["fatal"])
            self.assertEqual(error["server_seq"], 3)
            client.sock.settimeout(2)
            self.assertEqual(client.sock.recv(1), b"")

            deadline = time.monotonic() + 1
            while (client_id in self.router.registry.ids()
                   and time.monotonic() < deadline):
                threading.Event().wait(0.01)
            self.assertNotIn(client_id, self.router.registry.ids())
        finally:
            client.close()

    def test_unsupported_version_error_is_stamped_and_correlated(self):
        client = TestClient(self.port)
        try:
            message = auth_message("OldClient")
            message["protocol_version"] = 2
            message["request_id"] = "old-auth"
            client.send(message)

            error = client.recv_until("ERROR")
            self.assertEqual(validate_server_message(error), error)
            self.assertEqual(error["code"], "UNSUPPORTED_VERSION")
            self.assertEqual(error["request_type"], "AUTH")
            self.assertEqual(error["request_id"], "old-auth")
            self.assertTrue(error["fatal"])
            self.assertEqual(error["server_seq"], 1)
            client.sock.settimeout(2)
            self.assertEqual(client.sock.recv(1), b"")
        finally:
            client.close()

    def test_non_string_message_types_receive_stamped_protocol_errors(self):
        for message_type in ([], {}, None, True):
            with self.subTest(message_type=message_type):
                client = TestClient(self.port)
                try:
                    client.send({"type": message_type})
                    error = client.recv_until("ERROR")
                    self.assertEqual(validate_server_message(error), error)
                    self.assertEqual(error["code"], "PROTOCOL")
                    self.assertIsNone(error["request_type"])
                    self.assertIsNone(error["request_id"])
                    self.assertTrue(error["fatal"])
                    self.assertEqual(error["server_seq"], 1)
                    client.sock.settimeout(2)
                    self.assertEqual(client.sock.recv(1), b"")
                finally:
                    client.close()

    def test_stop_releases_listener_port_for_rebind(self):
        ready = threading.Event()
        stop = threading.Event()
        thread = threading.Thread(
            target=serve_tcp,
            args=(
                "127.0.0.1",
                0,
                Router(
                    ClientRegistry(),
                    MessageStore(),
                    AllowAllAuthenticator(),
                ),
            ),
            kwargs={"ready": ready, "stop": stop},
        )
        thread.start()
        self.assertTrue(ready.wait(2), "owned listener did not start")
        port = ready.port

        stop.set()
        thread.join(2)
        self.assertFalse(thread.is_alive(), "owned listener did not stop")

        rebound = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            rebound.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            rebound.bind(("127.0.0.1", port))
        finally:
            rebound.close()

if __name__ == "__main__":
    unittest.main()
