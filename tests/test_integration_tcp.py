"""End-to-end over real sockets on localhost (ephemeral port)."""
import socket
import struct
import threading
import time
import unittest

from relay.protocol import FrameDecoder, MAX_FRAME, encode_frame
from relay.commands import parse_command
from relay.registry import ClientRegistry
from relay.router import Router
from relay.store import MessageStore
from relay.tcp import serve_tcp
from tests.helpers import AllowAllAuthenticator, auth_message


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

    def test_full_conversation(self):
        a, b = TestClient(self.port), TestClient(self.port)
        try:
            a.send(auth_message("Alice"))
            aid = a.recv_until("AUTH_SUCCESS")["id"]
            self.assertEqual(a.recv_until("CLIENT_LIST")["clients"], [aid])

            b.send(auth_message("Bob"))
            bid = b.recv_until("AUTH_SUCCESS")["id"]
            self.assertEqual(set(a.recv_until("CLIENT_LIST")["clients"]),
                             {aid, bid})

            a.send({"type": "DM", "id": "x1", "from": aid, "to": bid,
                    "body": "hello bob", "reply_to": None})
            dm = b.recv_until("DM")
            self.assertEqual(dm["body"], "hello bob")
            a.recv_until("ACK_DELIVERED")

            b.send({"type": "ACK_READ", "msg_id": "x1"})
            self.assertEqual(a.recv_until("ACK_READ")["msg_id"], "x1")

            b.send({"type": "EXIT"})
            self.assertEqual(a.recv_until("CLIENT_LIST")["clients"], [aid])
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
            self.assertEqual(command["from"], client_id)
            client.send(command)

            delivered = client.recv_until("DM")
            self.assertEqual(delivered["body"], "yo")
            self.assertEqual(delivered["from"], client_id)
            self.assertEqual(
                client.recv_until("ACK_DELIVERED")["msg_id"],
                delivered["id"],
            )

            client.send({"type": "EXIT"})
            client.sock.settimeout(2)
            self.assertEqual(client.sock.recv(1), b"")
        finally:
            client.close()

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
            self.assertTrue(all(timeout is not None and timeout > 0
                                for timeout in context.timeouts))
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
            self.assertEqual(error["code"], "PROTOCOL")
            client.sock.settimeout(2)
            self.assertEqual(client.sock.recv(1), b"")

            deadline = time.monotonic() + 1
            while (client_id in self.router.registry.ids()
                   and time.monotonic() < deadline):
                threading.Event().wait(0.01)
            self.assertNotIn(client_id, self.router.registry.ids())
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
