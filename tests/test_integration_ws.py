"""Bidirectional integration coverage between WebSocket and TCP clients."""
import json
import socket
import threading
import time
import unittest

from relay.protocol import MAX_FRAME, FrameDecoder, encode_frame
from relay.registry import ClientRegistry
from relay.router import Router
from relay.store import MessageStore
from relay.tcp import serve_tcp
from tests.helpers import AllowAllAuthenticator, auth_message

try:
    from websockets.exceptions import ConnectionClosed
    from websockets.sync.client import connect as ws_connect
except ImportError:
    serve_ws = None
    ws_connect = None
    HAVE_WS = False
else:
    from relay.ws import serve_ws
    HAVE_WS = True


class TCPWireClient:
    """Framed test peer with predicate-based receive buffering."""

    def __init__(self, port):
        self.sock = socket.create_connection(("127.0.0.1", port), timeout=5)
        self.decoder = FrameDecoder()
        self.pending = []

    def send(self, message):
        self.sock.sendall(encode_frame(message))

    def receive_matching(self, predicate, timeout=5):
        deadline = time.monotonic() + timeout
        while True:
            for index, message in enumerate(self.pending):
                if predicate(message):
                    return self.pending.pop(index)
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise AssertionError(f"no matching TCP message; got {self.pending}")
            self.sock.settimeout(remaining)
            data = self.sock.recv(4096)
            if not data:
                raise EOFError("TCP connection closed before matching message")
            self.pending.extend(self.decoder.feed(data))

    def close(self):
        try:
            self.sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        self.sock.close()


class WSWireClient:
    """WebSocket test peer with the same receive interface as TCPWireClient."""

    def __init__(self, port):
        self.conn = ws_connect(f"ws://127.0.0.1:{port}")
        self.pending = []

    def send(self, message):
        self.conn.send(json.dumps(message))

    def receive_matching(self, predicate, timeout=5):
        deadline = time.monotonic() + timeout
        while True:
            for index, message in enumerate(self.pending):
                if predicate(message):
                    return self.pending.pop(index)
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise AssertionError(f"no matching WS message; got {self.pending}")
            raw = self.conn.recv(timeout=remaining)
            self.pending.append(json.loads(raw))

    def close(self):
        self.conn.close()


@unittest.skipUnless(HAVE_WS, "pip install websockets")
class TestCrossTransport(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        router = Router(
            ClientRegistry(), MessageStore(), AllowAllAuthenticator()
        )
        cls.tcp_ready, cls.ws_ready = threading.Event(), threading.Event()
        cls.tcp_stop = threading.Event()
        cls.ws_stop = threading.Event()
        cls.tcp_thread = threading.Thread(
            target=serve_tcp, args=("127.0.0.1", 0, router),
            kwargs={"ready": cls.tcp_ready, "stop": cls.tcp_stop}, daemon=True)
        cls.tcp_thread.start()
        cls.ws_thread = threading.Thread(
            target=serve_ws, args=("127.0.0.1", 0, router),
            kwargs={"ready": cls.ws_ready, "stop": cls.ws_stop}, daemon=True)
        cls.ws_thread.start()
        assert cls.tcp_ready.wait(5) and cls.ws_ready.wait(5)

    @classmethod
    def tearDownClass(cls):
        cls.ws_stop.set()
        cls.tcp_stop.set()
        cls.ws_thread.join(5)
        cls.tcp_thread.join(5)
        if cls.ws_thread.is_alive():
            raise AssertionError("WebSocket test server did not stop")
        if cls.tcp_thread.is_alive():
            raise AssertionError("TCP test server did not stop")

    def test_bidirectional_dm_and_receipts(self):
        tsock = None
        ws = None
        try:
            tsock = socket.create_connection(
                ("127.0.0.1", self.tcp_ready.port), timeout=5)
            tdec = FrameDecoder()
            tinbox = []

            def tcp_recv(mtype, timeout=5):
                deadline = time.monotonic() + timeout
                while True:
                    for index, message in enumerate(tinbox):
                        if message["type"] == mtype:
                            return tinbox.pop(index)
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        raise AssertionError(
                            f"no TCP {mtype} within timeout; got {tinbox}")
                    tsock.settimeout(remaining)
                    try:
                        data = tsock.recv(4096)
                    except socket.timeout as exc:
                        raise AssertionError(
                            f"no TCP {mtype} within timeout; got {tinbox}") from exc
                    if not data:
                        raise EOFError(f"TCP connection closed before {mtype}")
                    tinbox.extend(tdec.feed(data))

            tsock.sendall(encode_frame(auth_message("Alice")))
            aid = tcp_recv("AUTH_SUCCESS")["id"]

            ws = ws_connect(f"ws://127.0.0.1:{self.ws_ready.port}")
            winbox = []

            def ws_recv(mtype, timeout=5):
                deadline = time.monotonic() + timeout
                while True:
                    for index, message in enumerate(winbox):
                        if message["type"] == mtype:
                            return winbox.pop(index)
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        raise AssertionError(
                            f"no WS {mtype} within timeout; got {winbox}")
                    raw = ws.recv(timeout=remaining)
                    if not isinstance(raw, str):
                        raise AssertionError("server sent an unexpected binary frame")
                    winbox.append(json.loads(raw))

            ws.send(json.dumps(auth_message("Webby")))
            wid = ws_recv("AUTH_SUCCESS")["id"]

            # WebSocket -> TCP, including both receipt directions.
            ws.send(json.dumps({"type": "DM", "id": "w1", "from": wid,
                                "to": aid, "body": "hi from browser",
                                "reply_to": None}))
            dm = tcp_recv("DM")
            self.assertEqual((dm["body"], dm["from"]),
                             ("hi from browser", wid))
            self.assertEqual(ws_recv("ACK_DELIVERED")["msg_id"], "w1")
            tsock.sendall(encode_frame({"type": "ACK_READ", "msg_id": "w1"}))
            self.assertEqual(ws_recv("ACK_READ")["msg_id"], "w1")

            # TCP -> WebSocket proves the shared router works both ways.
            tsock.sendall(encode_frame({"type": "DM", "id": "t1",
                                        "from": aid, "to": wid,
                                        "body": "hi from terminal",
                                        "reply_to": None}))
            dm = ws_recv("DM")
            self.assertEqual((dm["body"], dm["from"]),
                             ("hi from terminal", aid))
            self.assertEqual(tcp_recv("ACK_DELIVERED")["msg_id"], "t1")
            ws.send(json.dumps({"type": "ACK_READ", "msg_id": "t1"}))
            self.assertEqual(tcp_recv("ACK_READ")["msg_id"], "t1")
        finally:
            if ws is not None:
                ws.close()
            if tsock is not None:
                try:
                    tsock.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
                tsock.close()

    def test_simultaneous_group_clients_share_roster_and_route(self):
        clients = [
            TCPWireClient(self.tcp_ready.port) for _ in range(3)
        ] + [
            WSWireClient(self.ws_ready.port) for _ in range(3)
        ]
        ids = [None] * len(clients)
        errors = []
        join_barrier = threading.Barrier(len(clients))

        def authenticate(index, client):
            try:
                join_barrier.wait(5)
                client.send(auth_message(f"Group{index}"))
                success = client.receive_matching(
                    lambda message: message["type"] == "AUTH_SUCCESS"
                )
                ids[index] = success["id"]
            except BaseException as exc:
                errors.append(exc)

        threads = [
            threading.Thread(target=authenticate, args=(index, client))
            for index, client in enumerate(clients)
        ]
        try:
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join(8)
            self.assertTrue(all(not thread.is_alive() for thread in threads))
            self.assertEqual(errors, [])
            self.assertEqual(len(set(ids)), len(clients))

            expected_roster = set(ids)
            for client in clients:
                listing = client.receive_matching(
                    lambda message: (
                        message["type"] == "CLIENT_LIST"
                        and set(message["clients"]) == expected_roster
                    )
                )
                self.assertEqual(set(listing["clients"]), expected_roster)

            send_barrier = threading.Barrier(len(clients))

            def send_ring_message(index, client):
                send_barrier.wait(5)
                client.send({
                    "type": "DM",
                    "id": f"group-ring-{index}",
                    "from": ids[index],
                    "to": ids[(index + 1) % len(ids)],
                    "body": f"message from group member {index}",
                    "reply_to": None,
                })

            senders = [
                threading.Thread(target=send_ring_message, args=(index, client))
                for index, client in enumerate(clients)
            ]
            for thread in senders:
                thread.start()
            for thread in senders:
                thread.join(8)
            self.assertTrue(all(not thread.is_alive() for thread in senders))

            for sender_index in range(len(clients)):
                message_id = f"group-ring-{sender_index}"
                recipient = clients[(sender_index + 1) % len(clients)]
                dm = recipient.receive_matching(
                    lambda message, expected=message_id: (
                        message["type"] == "DM" and message["id"] == expected
                    )
                )
                self.assertEqual(dm["from"], ids[sender_index])
                recipient.send({"type": "ACK_READ", "msg_id": message_id})

            for sender_index, client in enumerate(clients):
                message_id = f"group-ring-{sender_index}"
                client.receive_matching(
                    lambda message, expected=message_id: (
                        message["type"] == "ACK_DELIVERED"
                        and message["msg_id"] == expected
                    )
                )
                client.receive_matching(
                    lambda message, expected=message_id: (
                        message["type"] == "ACK_READ"
                        and message["msg_id"] == expected
                    )
                )
        finally:
            for client in clients:
                client.close()

    def test_binary_frame_is_rejected(self):
        ws = ws_connect(f"ws://127.0.0.1:{self.ws_ready.port}")
        try:
            ws.send(b'{"type":"EXIT"}')
            response = json.loads(ws.recv(timeout=5))
            self.assertEqual(response["type"], "ERROR")
            self.assertEqual(response["code"], "PROTOCOL")
            self.assertIn("must be text", response["detail"])
        finally:
            ws.close()

    def test_excessively_nested_json_returns_protocol_error(self):
        ws = ws_connect(f"ws://127.0.0.1:{self.ws_ready.port}")
        try:
            ws.send("[" * 2000 + "0" + "]" * 2000)
            response = json.loads(ws.recv(timeout=5))
            self.assertEqual(response["type"], "ERROR")
            self.assertEqual(response["code"], "PROTOCOL")
        finally:
            ws.close()

    def test_oversize_text_frame_is_rejected(self):
        ws = ws_connect(f"ws://127.0.0.1:{self.ws_ready.port}")
        try:
            ws.send("x" * (MAX_FRAME + 1))
            with self.assertRaises(ConnectionClosed):
                ws.recv(timeout=5)
        finally:
            ws.close()


if __name__ == "__main__":
    unittest.main()
