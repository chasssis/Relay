"""Bidirectional integration coverage between WebSocket and TCP clients."""
import inspect
import json
import socket
import threading
import time
import unittest
from unittest.mock import patch

from relay.protocol import (
    MAX_FRAME,
    FrameDecoder,
    encode_frame,
    make_ack_read_request,
    make_pong_response,
    validate_server_message,
)
from relay.heartbeat import make_heartbeat_factory
from relay.registry import ClientRegistry
from relay.router import Router
from relay.store import MessageStore
from relay.tcp import serve_tcp
from tests.helpers import AllowAllAuthenticator, auth_message

try:
    from websockets.exceptions import ConnectionClosed, InvalidStatus
    from websockets.sync.client import connect as ws_connect
except ImportError:
    serve_ws = None
    ws_connect = None
    HAVE_WS = False
else:
    import relay.ws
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
            target=serve_ws,
            args=("127.0.0.1", 0, router),
            kwargs={"ready": ready, "stop": stop},
            daemon=True,
        )
        thread.start()
        self.assertTrue(ready.wait(2), "WS auth deadline server did not start")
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

    def test_ws_connection_socket_gets_the_bounded_write_deadline(self):
        # websockets' sync send() takes no timeout, so the bound must land on
        # the underlying socket of every accepted connection.
        applied = []
        real = relay.ws.set_write_deadline

        def record(sock, seconds):
            applied.append((sock, seconds))
            real(sock, seconds)

        router = Router(ClientRegistry(), MessageStore(), AllowAllAuthenticator())
        ready, stop = threading.Event(), threading.Event()
        with patch.object(relay.ws, "set_write_deadline", record):
            thread = threading.Thread(
                target=serve_ws,
                args=("127.0.0.1", 0, router),
                kwargs={"ready": ready, "stop": stop, "write_deadline": 4.0},
                daemon=True,
            )
            thread.start()
            self.assertTrue(ready.wait(5))
            client = ws_connect(f"ws://127.0.0.1:{ready.port}")
            try:
                client.send(json.dumps(auth_message("WebBound")))
                self.assertEqual(
                    json.loads(client.recv(timeout=5))["type"], "AUTH_SUCCESS"
                )
            finally:
                client.close()
                stop.set()
                thread.join(5)

        self.assertEqual(len(applied), 1)
        sock, seconds = applied[0]
        self.assertEqual(seconds, 4.0)
        self.assertIsInstance(sock, socket.socket)

    def test_answering_ws_client_keeps_its_session_and_reports_rtt(self):
        router, port, stop, thread = self.start_heartbeat_server()
        client = WSWireClient(port)
        try:
            client.send(auth_message("WebHealthy"))
            client_id = client.receive_matching(
                lambda message: message["type"] == "AUTH_SUCCESS"
            )["id"]

            for _ in range(3):
                ping = client.receive_matching(
                    lambda message: message["type"] == "PING", timeout=3
                )
                client.send(make_pong_response(ping["ping_id"]))

            self.assertEqual(router.registry.ids(), [client_id])
            snapshot = router.heartbeat_snapshot(router.registry.get(client_id))
            self.assertGreaterEqual(snapshot["pongs_matched"], 2)
            self.assertIsNotNone(snapshot["rtt_ms"])
            self.assertEqual(snapshot["transport"], "ws")
        finally:
            client.close()
            stop.set()
            thread.join(2)
        self.assertFalse(thread.is_alive())

    def test_silent_ws_client_is_removed_within_the_heartbeat_bound(self):
        router, port, stop, thread = self.start_heartbeat_server(
            interval=0.1, pong_deadline=0.2
        )
        ws = ws_connect(f"ws://127.0.0.1:{port}")
        try:
            ws.send(json.dumps(auth_message("WebSilent")))
            started = time.monotonic()
            seen = []
            while True:
                message = json.loads(ws.recv(timeout=3))
                seen.append(message["type"])
                if message["type"] == "ERROR":
                    break
            self.assertIn("PING", seen)
            self.assertEqual(message["code"], "HEARTBEAT_TIMEOUT")
            self.assertEqual(message["request_type"], "PING")
            self.assertTrue(message["fatal"])
            with self.assertRaises(ConnectionClosed):
                ws.recv(timeout=2)
            self.assertLess(time.monotonic() - started, 2.0)
            self.assertEqual(router.registry.ids(), [])
        finally:
            ws.close()
            stop.set()
            thread.join(2)
        self.assertFalse(thread.is_alive())

    def test_silent_ws_client_is_closed_at_auth_deadline(self):
        router, port, stop, thread = self.start_auth_server(0.15)
        ws = ws_connect(f"ws://127.0.0.1:{port}")
        started = time.monotonic()
        try:
            error = json.loads(ws.recv(timeout=2))
            self.assertEqual(error["code"], "AUTH_TIMEOUT")
            self.assertIsNone(error["request_type"])
            self.assertIsNone(error["request_id"])
            self.assertTrue(error["fatal"])
            self.assertLess(time.monotonic() - started, 1.5)
            with self.assertRaises(ConnectionClosed):
                ws.recv(timeout=1)
            self.assertEqual(router.registry.ids(), [])
        finally:
            ws.close()
            stop.set()
            thread.join(2)
        self.assertFalse(thread.is_alive())

    def test_failed_ws_auth_closes_and_new_connection_can_retry(self):
        router, port, stop, thread = self.start_auth_server(1.0)
        failed = ws_connect(f"ws://127.0.0.1:{port}")
        retry = None
        try:
            message = auth_message("WebAlice")
            message["password"] = "wrong password"
            failed.send(json.dumps(message))
            error = json.loads(failed.recv(timeout=2))
            self.assertEqual(error["code"], "AUTH_FAILED")
            self.assertEqual(error["detail"], "authentication failed")
            self.assertTrue(error["fatal"])
            with self.assertRaises(ConnectionClosed):
                failed.recv(timeout=1)
            self.assertEqual(router.registry.ids(), [])

            retry = ws_connect(f"ws://127.0.0.1:{port}")
            retry.send(json.dumps(auth_message("WebAlice")))
            self.assertEqual(json.loads(retry.recv(timeout=2))["type"],
                             "AUTH_SUCCESS")
        finally:
            failed.close()
            if retry is not None:
                retry.close()
            stop.set()
            thread.join(2)
        self.assertFalse(thread.is_alive())

    def test_authenticated_ws_client_survives_auth_deadline(self):
        _, port, stop, thread = self.start_auth_server(0.15)
        client = WSWireClient(port)
        try:
            client.send(auth_message("WebAlive"))
            success = client.receive_matching(
                lambda message: message["type"] == "AUTH_SUCCESS"
            )
            client_id = success["id"]
            client.receive_matching(
                lambda message: message["type"] == "CLIENT_LIST"
            )
            threading.Event().wait(0.25)
            client.send({
                "type": "DM",
                "id": "ws-after-auth-deadline",
                "to": client_id,
                "body": "still connected",
                "reply_to": None,
            })
            delivered = client.receive_matching(
                lambda message: message["type"] == "DM"
            )
            self.assertEqual(delivered["body"], "still connected")
        finally:
            client.close()
            stop.set()
            thread.join(2)
        self.assertFalse(thread.is_alive())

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
            ws.send(json.dumps({"type": "DM", "id": "w1",
                                "to": aid, "body": "hi from browser",
                                "reply_to": None}))
            dm = tcp_recv("DM")
            self.assertEqual((dm["body"], dm["from"]),
                             ("hi from browser", wid))
            accepted = ws_recv("DM_OUTCOME")
            self.assertEqual((accepted["msg_id"], accepted["outcome"]),
                             ("w1", "ACCEPTED"))
            delivered = ws_recv("DM_OUTCOME")
            self.assertEqual((delivered["msg_id"], delivered["outcome"]),
                             ("w1", "DELIVERED"))
            tsock.sendall(encode_frame(make_ack_read_request("w1")))
            read = ws_recv("DM_OUTCOME")
            self.assertEqual((read["msg_id"], read["outcome"]),
                             ("w1", "READ"))

            # TCP -> WebSocket proves the shared router works both ways.
            tsock.sendall(encode_frame({"type": "DM", "id": "t1",
                                        "to": wid,
                                        "body": "hi from terminal",
                                        "reply_to": None}))
            dm = ws_recv("DM")
            self.assertEqual((dm["body"], dm["from"]),
                             ("hi from terminal", aid))
            accepted = tcp_recv("DM_OUTCOME")
            self.assertEqual((accepted["msg_id"], accepted["outcome"]),
                             ("t1", "ACCEPTED"))
            delivered = tcp_recv("DM_OUTCOME")
            self.assertEqual((delivered["msg_id"], delivered["outcome"]),
                             ("t1", "DELIVERED"))
            ws.send(json.dumps(make_ack_read_request("t1")))
            read = tcp_recv("DM_OUTCOME")
            self.assertEqual((read["msg_id"], read["outcome"]),
                             ("t1", "READ"))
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
                recipient.send(make_ack_read_request(message_id))

            for sender_index, client in enumerate(clients):
                message_id = f"group-ring-{sender_index}"
                for expected_outcome in ("ACCEPTED", "DELIVERED", "READ"):
                    client.receive_matching(
                        lambda message, expected=message_id,
                               outcome=expected_outcome: (
                            message["type"] == "DM_OUTCOME"
                            and message["msg_id"] == expected
                            and message["outcome"] == outcome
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
            self.assertEqual(validate_server_message(response), response)
            self.assertEqual(response["server_seq"], 1)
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
            self.assertEqual(validate_server_message(response), response)
            self.assertEqual(response["server_seq"], 1)
            self.assertEqual(response["type"], "ERROR")
            self.assertEqual(response["code"], "PROTOCOL")
        finally:
            ws.close()

    def test_non_string_message_types_receive_stamped_protocol_errors(self):
        ws = ws_connect(f"ws://127.0.0.1:{self.ws_ready.port}")
        try:
            for sequence, message_type in enumerate(([], {}, None, True), 1):
                with self.subTest(message_type=message_type):
                    ws.send(json.dumps({"type": message_type}))
                    response = json.loads(ws.recv(timeout=5))
                    self.assertEqual(validate_server_message(response), response)
                    self.assertEqual(response["type"], "ERROR")
                    self.assertEqual(response["code"], "PROTOCOL")
                    self.assertIsNone(response["request_type"])
                    self.assertIsNone(response["request_id"])
                    self.assertFalse(response["fatal"])
                    self.assertEqual(response["server_seq"], sequence)

            ws.send(json.dumps(auth_message("Recovered")))
            success = json.loads(ws.recv(timeout=5))
            self.assertEqual(success["type"], "AUTH_SUCCESS")
            self.assertEqual(success["server_seq"], 5)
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


@unittest.skipUnless(HAVE_WS, "pip install websockets")
class TestOriginAllowlist(unittest.TestCase):
    """Cross-Site WebSocket Hijacking defence, previously untested.

    server.py passes an explicit Origin allowlist to serve_ws. Nothing
    exercised it, so the one control standing between a hostile page and an
    authenticated relay session rested on a library default nobody had checked.
    """

    ALLOWED = ["http://localhost:8080", "http://127.0.0.1:8080"]

    def start(self, origins):
        router = Router(ClientRegistry(), MessageStore(), AllowAllAuthenticator())
        ready, stop = threading.Event(), threading.Event()
        thread = threading.Thread(
            target=serve_ws, args=("127.0.0.1", 0, router),
            kwargs={"ready": ready, "stop": stop, "origins": origins},
            daemon=True,
        )
        thread.start()
        self.assertTrue(ready.wait(5))
        self.addCleanup(thread.join, 5)
        self.addCleanup(stop.set)
        return ready.port

    def connect(self, port, origin):
        return ws_connect(
            f"ws://127.0.0.1:{port}",
            additional_headers={"Origin": origin} if origin else None,
        )

    def test_an_allowed_origin_connects(self):
        port = self.start(self.ALLOWED)

        for origin in self.ALLOWED:
            with self.subTest(origin=origin):
                client = self.connect(port, origin)
                client.send(json.dumps(auth_message("Alice")))
                self.assertEqual(
                    json.loads(client.recv(timeout=5))["type"], "AUTH_SUCCESS"
                )
                client.close()

    def test_a_hostile_origin_is_refused(self):
        port = self.start(self.ALLOWED)

        for origin in ("http://evil.example", "https://localhost:8080",
                       "http://localhost:9999", "null"):
            with self.subTest(origin=origin):
                # Refused at the HTTP handshake, before any Relay message
                # exists. Verified non-vacuous: with origins=None every one of
                # these connects, so the allowlist is what rejects them.
                with self.assertRaises(InvalidStatus):
                    self.connect(port, origin)

    def test_a_missing_origin_is_refused_when_an_allowlist_is_set(self):
        # A non-browser client sends no Origin. With an allowlist configured,
        # that must not be a way around it.
        port = self.start(self.ALLOWED)

        with self.assertRaises(InvalidStatus):
            self.connect(port, None)

    def test_the_production_default_allowlist_is_not_wildcard(self):
        # The value server.py actually passes when --ws-origin is not given.
        import server

        source = inspect.getsource(server.main)
        self.assertIn('"http://localhost:8080"', source)
        self.assertIn('"http://127.0.0.1:8080"', source)
        self.assertNotIn('origins = ["*"]', source)
        self.assertNotIn("origins=None", source)
