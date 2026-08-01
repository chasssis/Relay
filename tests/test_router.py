import threading
import time
import unittest
from relay.auth import AuthDecision
from relay.heartbeat import make_heartbeat_factory
from relay.protocol import (
    make_ack_read_request,
    make_client_list,
    make_ping,
    make_pong_response,
)
from relay.registry import ClientRegistry, ClientSession
from relay.router import ROSTER_FAILED, ROSTER_SENT, ROSTER_SKIPPED, Router
from relay.store import MessageStatus, MessageStore
from tests.helpers import AllowAllAuthenticator, auth_message

class FakeSession(ClientSession):
    def __init__(self):
        super().__init__("tcp")
        self.sent = []
        self.closed = False
        self.close_calls = 0
    def _send_wire(self, msg):
        self.sent.append(msg)
    def _close_wire(self):
        self.close_calls += 1
        self.closed = True

class CloseFailingSession(FakeSession):
    def _close_wire(self):
        self.close_calls += 1
        raise OSError("close failed")

class DMFailingSession(FakeSession):
    def _send_wire(self, msg):
        if msg["type"] == "DM":
            raise OSError("send failed")
        super()._send_wire(msg)

class BlockingDMSession(FakeSession):
    def __init__(self):
        super().__init__()
        self.send_started = threading.Event()
        self.release_send = threading.Event()

    def _send_wire(self, msg):
        if msg["type"] == "DM":
            self.send_started.set()
            self.release_send.wait(5)
        super()._send_wire(msg)

class BlockingDMFailingSession(DMFailingSession):
    def __init__(self):
        super().__init__()
        self.send_started = threading.Event()
        self.release_send = threading.Event()

    def _send_wire(self, msg):
        if msg["type"] == "DM":
            self.send_started.set()
            self.release_send.wait(5)
        super()._send_wire(msg)

class ReadBeforeReturnSession(FakeSession):
    def __init__(self, router):
        super().__init__()
        self.router = router
        self.read_ids = set()

    def _send_wire(self, msg):
        if msg["type"] == "DM" and msg["id"] not in self.read_ids:
            self.read_ids.add(msg["id"])
            self.router.handle(self, make_ack_read_request(msg["id"]))
        super()._send_wire(msg)

class BlockingPingSession(FakeSession):
    def __init__(self):
        super().__init__()
        self.send_started = threading.Event()
        self.release_send = threading.Event()

    def _send_wire(self, msg):
        if msg["type"] == "PING":
            self.send_started.set()
            self.release_send.wait(5)
        super()._send_wire(msg)

class StallingPingSession(FakeSession):
    """A write that stalls and then hits the SO_SNDTIMEO deadline.

    Models the real wire behaviour without touching kernel buffers: sendall()
    blocks while the peer does not drain, then raises once the socket-level
    write deadline expires.
    """

    def __init__(self, stall=0.05):
        super().__init__()
        self.stall = stall
        self.ping_attempts = 0
        self.send_started = threading.Event()

    def _send_wire(self, msg):
        if msg["type"] == "PING":
            self.ping_attempts += 1
            self.send_started.set()
            time.sleep(self.stall)
            raise TimeoutError("timed out")
        super()._send_wire(msg)

class StallingRosterSession(FakeSession):
    """Roster write that expires at the deadline instead of blocking forever."""

    def __init__(self, stall=0.05):
        super().__init__()
        self.stall = stall
        self.send_started = threading.Event()

    def _send_wire(self, msg):
        if msg["type"] == "CLIENT_LIST":
            self.send_started.set()
            time.sleep(self.stall)
            raise TimeoutError("timed out")
        super()._send_wire(msg)

class IdentityFailingSession(FakeSession):
    def _send_wire(self, msg):
        if msg["type"] == "AUTH_SUCCESS":
            raise OSError("identity send failed")
        super()._send_wire(msg)

class BlockingSession(FakeSession):
    def __init__(self):
        super().__init__()
        self.block_lists = False
        self.send_started = threading.Event()
        self.release_send = threading.Event()

    def _send_wire(self, msg):
        if self.block_lists and msg["type"] == "CLIENT_LIST":
            self.send_started.set()
            self.release_send.wait(5)
        super()._send_wire(msg)

class FakeClock:
    def __init__(self):
        self.now = 100.0

    def __call__(self):
        return self.now

class SlowAuthenticator:
    def __init__(self, clock):
        self.clock = clock

    def authenticate(self, username, password, peer=None):
        self.clock.now += 2.0
        return AuthDecision(True, username.casefold())

class BlockingAuthenticator:
    def __init__(self):
        self.started = threading.Event()
        self.release = threading.Event()

    def authenticate(self, username, password, peer=None):
        self.started.set()
        self.release.wait(5)
        return AuthDecision(True, username.casefold())

class IdentityDelayRouter(Router):
    def __init__(self, registry, store):
        super().__init__(registry, store, AllowAllAuthenticator())
        self.delayed_session = None
        self.id_send_started = threading.Event()
        self.release_id_send = threading.Event()

    def _send(self, session, msg):
        if session is self.delayed_session and msg["type"] == "AUTH_SUCCESS":
            self.id_send_started.set()
            self.release_id_send.wait(5)
        return super()._send(session, msg)

class RosterDelayRouter(Router):
    def __init__(self, registry, store):
        super().__init__(registry, store, AllowAllAuthenticator())
        self.delayed_session = None
        self.delayed_version = None
        self.suppressed_version = None
        self.roster_send_started = threading.Event()
        self.release_roster_send = threading.Event()

    def _send_roster(self, session, listing, version):
        if (session is self.delayed_session
                and version == self.suppressed_version):
            # A dropped roster, not an unreachable session.
            return ROSTER_SKIPPED
        if (session is self.delayed_session
                and version == self.delayed_version):
            self.roster_send_started.set()
            self.release_roster_send.wait(5)
        return super()._send_roster(session, listing, version)

def join(router, name):
    s = FakeSession()
    router.handle(s, auth_message(name))
    return s

class TestJoinExit(unittest.TestCase):
    def setUp(self):
        self.router = Router(
            ClientRegistry(), MessageStore(), AllowAllAuthenticator()
        )

    def test_auth_assigns_id_and_sends_list(self):
        s = join(self.router, "Alice")
        types = [m["type"] for m in s.sent]
        self.assertEqual(types, ["AUTH_SUCCESS", "CLIENT_LIST"])
        self.assertTrue(s.id.startswith("alice#"))
        self.assertEqual(s.sent[1]["clients"], [s.id])
        self.assertEqual(s.sent[1]["roster_version"], 1)
        self.assertEqual([message["server_seq"] for message in s.sent], [1, 2])

    def test_bad_credentials_send_generic_failure_and_close(self):
        s = FakeSession()
        self.router.handle(s, {
            "type": "AUTH",
            "protocol_version": 3,
            "request_id": "auth-request",
            "username": "alice",
            "password": "wrong password",
        })
        self.assertIsNone(s.id)
        self.assertEqual(self.router.registry.ids(), [])
        self.assertTrue(s.closed)
        self.assertEqual(len(s.sent), 1)
        self.assertEqual(s.sent[0]["type"], "ERROR")
        self.assertEqual(s.sent[0]["code"], "AUTH_FAILED")
        self.assertEqual(s.sent[0]["detail"], "authentication failed")
        self.assertEqual(s.sent[0]["request_type"], "AUTH")
        self.assertEqual(s.sent[0]["request_id"], "auth-request")
        self.assertTrue(s.sent[0]["fatal"])

    def test_slow_hash_cannot_register_after_auth_deadline(self):
        clock = FakeClock()
        router = Router(
            ClientRegistry(),
            MessageStore(),
            SlowAuthenticator(clock),
            auth_timeout=1.0,
            clock=clock,
        )
        session = FakeSession()
        session.connected_at_monotonic = clock.now

        router.handle(session, auth_message("Slow"))

        self.assertIsNone(session.id)
        self.assertTrue(session.closed)
        self.assertEqual(router.registry.ids(), [])
        self.assertEqual([message["type"] for message in session.sent], ["ERROR"])
        self.assertEqual(session.sent[0]["code"], "AUTH_TIMEOUT")
        self.assertEqual(session.sent[0]["request_type"], "AUTH")
        self.assertTrue(session.sent[0]["fatal"])

    def test_closed_session_is_rechecked_after_password_hash(self):
        authenticator = BlockingAuthenticator()
        router = Router(ClientRegistry(), MessageStore(), authenticator)
        session = FakeSession()
        thread = threading.Thread(
            target=router.handle,
            args=(session, auth_message("Closed")),
        )

        thread.start()
        self.assertTrue(authenticator.started.wait(1))
        acquired = router._lock.acquire(timeout=1)
        if acquired:
            router._lock.release()
        self.assertTrue(acquired, "password hashing held Router._lock")
        session.close()
        authenticator.release.set()
        thread.join(2)

        self.assertFalse(thread.is_alive())
        self.assertIsNone(session.id)
        self.assertEqual(router.registry.ids(), [])
        self.assertEqual(session.sent, [])

    def test_full_registry_returns_error_without_ghost_session(self):
        router = Router(
            ClientRegistry(max_clients=1),
            MessageStore(),
            AllowAllAuthenticator(),
        )
        first = join(router, "First")
        rejected = FakeSession()

        router.handle(rejected, auth_message("Second"))

        self.assertIsNone(rejected.id)
        self.assertEqual(router.registry.ids(), [first.id])
        self.assertEqual(len(rejected.sent), 1)
        self.assertEqual(rejected.sent[0]["type"], "ERROR")
        self.assertEqual(rejected.sent[0]["code"], "SERVER_FULL")
        self.assertEqual(rejected.sent[0]["request_type"], "AUTH")

    def test_authenticated_client_cannot_send_server_message_types(self):
        s = join(self.router, "Alice")
        self.router.handle(s, {
            "type": "CLIENT_LIST",
            "clients": [s.id],
        })
        self.assertEqual(s.sent[-1]["type"], "ERROR")
        self.assertEqual(s.sent[-1]["code"], "PROTOCOL")

    def test_second_join_broadcasts_updated_list(self):
        a = join(self.router, "Alice")
        b = join(self.router, "Bob")
        # Alice got a fresh CLIENT_LIST when Bob joined
        lists_to_a = [m for m in a.sent if m["type"] == "CLIENT_LIST"]
        self.assertEqual(sorted(lists_to_a[-1]["clients"]),
                         sorted([a.id, b.id]))

    def test_second_auth_attempt_closes_and_removes_session(self):
        a = join(self.router, "Alice")

        self.router.handle(a, auth_message("Again"))

        self.assertIsNone(a.id)
        self.assertTrue(a.closed)
        self.assertEqual(self.router.registry.ids(), [])
        self.assertEqual(a.sent[-1]["type"], "ERROR")
        self.assertEqual(a.sent[-1]["code"], "PROTOCOL")
        self.assertTrue(a.sent[-1]["fatal"])

    def test_exit_closes_and_broadcasts(self):
        a = join(self.router, "Alice")
        b = join(self.router, "Bob")
        self.router.handle(b, {"type": "EXIT"})
        self.assertTrue(b.closed)
        lists_to_a = [m for m in a.sent if m["type"] == "CLIENT_LIST"]
        self.assertEqual(lists_to_a[-1]["clients"], [a.id])

    def test_disconnect_after_exit_does_not_close_or_broadcast_twice(self):
        a = join(self.router, "Alice")
        b = join(self.router, "Bob")
        self.router.handle(b, {"type": "EXIT"})
        list_count = len([m for m in a.sent if m["type"] == "CLIENT_LIST"])

        self.router.disconnect(b)

        self.assertEqual(b.close_calls, 1)
        self.assertEqual(len([m for m in a.sent
                              if m["type"] == "CLIENT_LIST"]),
                         list_count)

    def test_close_failure_still_broadcasts_updated_list(self):
        a = join(self.router, "Alice")
        b = CloseFailingSession()
        self.router.handle(b, auth_message("Bob"))

        self.router.handle(b, {"type": "EXIT"})

        self.assertIsNone(b.id)
        lists_to_a = [m for m in a.sent if m["type"] == "CLIENT_LIST"]
        self.assertEqual(lists_to_a[-1]["clients"], [a.id])

    def test_disconnect_without_auth_is_safe(self):
        s = FakeSession()
        self.router.disconnect(s)   # must not raise

    def test_message_before_auth_gets_error(self):
        s = FakeSession()
        self.router.handle(s, {"type": "EXIT"})
        self.assertEqual(s.sent[-1]["type"], "ERROR")
        self.assertEqual(s.sent[-1]["code"], "AUTH_REQUIRED")

    def test_blocked_session_send_does_not_freeze_unrelated_routing(self):
        slow = BlockingSession()
        self.router.handle(slow, auth_message("Blocker"))
        alice = join(self.router, "Alice")
        bob = join(self.router, "Bob")
        slow.block_lists = True

        joining = threading.Thread(
            target=self.router.handle,
            args=(FakeSession(), auth_message("Carol")),
        )
        joining.start()
        self.assertTrue(slow.send_started.wait(1), "slow send never blocked")

        routed = threading.Event()
        message = {"type": "DM", "id": "parallel-1",
                   "to": bob.id, "body": "still moving", "reply_to": None}

        def route_message():
            self.router.handle(alice, message)
            routed.set()

        delivery = threading.Thread(target=route_message)
        delivery.start()
        try:
            self.assertTrue(routed.wait(1), "blocked send held the router lock")
            self.assertTrue(any(m.get("id") == "parallel-1" for m in bob.sent))
        finally:
            slow.release_send.set()
            joining.join(2)
            delivery.join(2)
        self.assertFalse(joining.is_alive())

    def test_concurrent_broadcast_cannot_precede_id_assignment(self):
        router = IdentityDelayRouter(ClientRegistry(), MessageStore())
        delayed = FakeSession()
        router.delayed_session = delayed
        joining = threading.Thread(
            target=router.handle,
            args=(delayed, auth_message("Delayed")),
        )
        joining.start()
        self.assertTrue(router.id_send_started.wait(1))

        join(router, "Concurrent")
        self.assertEqual(delayed.sent, [])

        router.release_id_send.set()
        joining.join(2)
        self.assertFalse(joining.is_alive())
        self.assertEqual(delayed.sent[0]["type"], "AUTH_SUCCESS")
        self.assertTrue(any(msg["type"] == "CLIENT_LIST"
                            for msg in delayed.sent[1:]))

    def test_failed_id_assignment_does_not_leave_roster_ghost(self):
        observer = join(self.router, "Observer")
        failing = IdentityFailingSession()

        self.router.handle(failing, auth_message("Ghost"))

        self.assertIsNone(failing.id)
        self.assertTrue(failing.closed)
        self.assertEqual(self.router.registry.ids(), [observer.id])
        lists = [msg for msg in observer.sent if msg["type"] == "CLIENT_LIST"]
        self.assertEqual(lists[-1]["clients"], [observer.id])

    def test_delayed_join_roster_cannot_regress_concurrent_exit(self):
        router = RosterDelayRouter(ClientRegistry(), MessageStore())
        observer = join(router, "Aardvark")
        departing = join(router, "Departing")
        baseline_lists = len([msg for msg in observer.sent
                              if msg["type"] == "CLIENT_LIST"])
        router.delayed_session = observer
        router.delayed_version = router._roster_version + 1

        older = FakeSession()
        older_join = threading.Thread(
            target=router.handle,
            args=(older, auth_message("Older")),
        )
        older_join.start()
        self.assertTrue(router.roster_send_started.wait(1))

        router.suppressed_version = router.delayed_version + 1
        router.handle(departing, {"type": "EXIT"})
        latest_ids = sorted([observer.id, older.id])
        self.assertEqual(len([msg for msg in observer.sent
                              if msg["type"] == "CLIENT_LIST"]),
                         baseline_lists)

        router.release_roster_send.set()
        older_join.join(2)
        self.assertFalse(older_join.is_alive())
        resulting_lists = [msg for msg in observer.sent
                           if msg["type"] == "CLIENT_LIST"][baseline_lists:]
        self.assertEqual([msg["clients"] for msg in resulting_lists],
                         [latest_ids])

class TestDMAndOutcomes(unittest.TestCase):
    def setUp(self):
        self.store = MessageStore()
        self.router = Router(
            ClientRegistry(), self.store, AllowAllAuthenticator()
        )
        self.a = join(self.router, "Alice")
        self.b = join(self.router, "Bob")

    def dm(self, sender, recipient_id, body="hi", msg_id="m1", reply_to=None):
        self.router.handle(sender, {
            "type": "DM",
            "id": msg_id,
            "to": recipient_id,
            "body": body,
            "reply_to": reply_to,
        })

    @staticmethod
    def outcomes(session, msg_id=None):
        return [
            message for message in session.sent
            if message["type"] == "DM_OUTCOME"
            and (msg_id is None or message["msg_id"] == msg_id)
        ]

    def test_dm_routes_with_accepted_then_delivered_outcomes(self):
        self.dm(self.a, self.b.id)

        delivered = [m for m in self.b.sent if m["type"] == "DM"]
        self.assertEqual(delivered[0]["body"], "hi")
        self.assertEqual(delivered[0]["from"], self.a.id)
        outcomes = self.outcomes(self.a, "m1")
        self.assertEqual(
            [message["outcome"] for message in outcomes],
            ["ACCEPTED", "DELIVERED"],
        )
        self.assertTrue(all(message["code"] is None for message in outcomes))
        stored = self.store.get("m1")
        self.assertEqual(stored.status, MessageStatus.DELIVERED)
        self.assertEqual(stored.sender_connection_id, self.a.connection_id)
        self.assertEqual(stored.recipient_connection_id, self.b.connection_id)
        self.assertIsNotNone(stored.accepted_at)
        self.assertIsNotNone(stored.delivered_at)

    def test_capacity_pressure_preserves_blocked_success_outcome(self):
        store = MessageStore(capacity=1)
        router = Router(ClientRegistry(), store, AllowAllAuthenticator())
        sender = join(router, "Sender")
        recipient = BlockingDMSession()
        router.handle(recipient, auth_message("Recipient"))

        first = threading.Thread(target=router.handle, args=(sender, {
            "type": "DM", "id": "blocked", "to": recipient.id,
            "body": "first", "reply_to": None,
        }))
        first.start()
        self.assertTrue(recipient.send_started.wait(1))

        acquired = router._lock.acquire(timeout=1)
        if acquired:
            router._lock.release()
        try:
            router.handle(sender, {
                "type": "DM", "id": "pressure", "to": recipient.id,
                "body": "second", "reply_to": None,
            })
        finally:
            recipient.release_send.set()
            first.join(2)

        self.assertTrue(acquired, "recipient write held Router._lock")
        self.assertFalse(first.is_alive())
        self.assertEqual(
            [m["outcome"] for m in self.outcomes(sender, "blocked")],
            ["ACCEPTED", "DELIVERED"],
        )
        pressure = self.outcomes(sender, "pressure")
        self.assertEqual([m["outcome"] for m in pressure], ["FAILED"])
        self.assertEqual(pressure[0]["code"], "SERVER_FULL")
        self.assertTrue(pressure[0]["retryable"])
        self.assertEqual(store.get("blocked").status, MessageStatus.DELIVERED)
        self.assertIsNone(store.get("pressure"))

    def test_capacity_pressure_preserves_blocked_failure_outcome(self):
        store = MessageStore(capacity=1)
        router = Router(ClientRegistry(), store, AllowAllAuthenticator())
        sender = join(router, "Sender")
        recipient = BlockingDMFailingSession()
        router.handle(recipient, auth_message("Recipient"))

        first = threading.Thread(target=router.handle, args=(sender, {
            "type": "DM", "id": "blocked", "to": recipient.id,
            "body": "first", "reply_to": None,
        }))
        first.start()
        self.assertTrue(recipient.send_started.wait(1))

        acquired = router._lock.acquire(timeout=1)
        if acquired:
            router._lock.release()
        try:
            router.handle(sender, {
                "type": "DM", "id": "pressure", "to": recipient.id,
                "body": "second", "reply_to": None,
            })
        finally:
            recipient.release_send.set()
            first.join(2)

        self.assertTrue(acquired, "recipient write held Router._lock")
        self.assertFalse(first.is_alive())
        self.assertEqual(
            [m["outcome"] for m in self.outcomes(sender, "blocked")],
            ["ACCEPTED", "FAILED"],
        )
        pressure = self.outcomes(sender, "pressure")
        self.assertEqual([m["outcome"] for m in pressure], ["FAILED"])
        self.assertEqual(pressure[0]["code"], "SERVER_FULL")
        self.assertTrue(pressure[0]["retryable"])
        self.assertEqual(store.get("blocked").status, MessageStatus.FAILED)
        self.assertIsNone(store.get("pressure"))

    def test_failed_recipient_write_evicts_ghost_and_notifies_sender(self):
        failing = DMFailingSession()
        self.router.handle(failing, auth_message("Failing"))
        failing_id = failing.id

        self.dm(self.a, failing_id)

        stored = self.store.get("m1")
        self.assertEqual(stored.status, MessageStatus.FAILED)
        self.assertEqual(stored.failure_code, "DELIVERY_FAILED")
        self.assertEqual(
            stored.failure_detail, "recipient transport write failed"
        )
        self.assertIsNotNone(stored.failed_at)
        outcomes = self.outcomes(self.a, "m1")
        self.assertEqual(
            [message["outcome"] for message in outcomes],
            ["ACCEPTED", "FAILED"],
        )
        self.assertEqual(outcomes[-1]["code"], "DELIVERY_FAILED")
        self.assertTrue(outcomes[-1]["retryable"])
        self.assertNotIn(failing_id, self.router.registry.ids())
        self.assertIsNone(failing.id)
        self.assertTrue(failing.closed)
        self.assertEqual(failing.close_calls, 1)
        rosters = [m for m in self.a.sent if m["type"] == "CLIENT_LIST"]
        self.assertEqual(set(rosters[-1]["clients"]), {self.a.id, self.b.id})

        self.router.disconnect(failing)
        self.assertEqual(failing.close_calls, 1)

    def test_failed_write_does_not_remove_replacement_session(self):
        failing = BlockingDMFailingSession()
        self.router.handle(failing, auth_message("Failing"))
        failing_id = failing.id
        replacement = FakeSession()
        replacement.id = failing_id

        route = threading.Thread(
            target=self.dm,
            args=(self.a, failing_id),
        )
        route.start()
        self.assertTrue(failing.send_started.wait(1))
        acquired = self.router._lock.acquire(timeout=1)
        if acquired:
            try:
                self.router.registry.remove(failing_id)
                self.router.registry.add(replacement)
            finally:
                self.router._lock.release()
        failing.release_send.set()
        self.assertTrue(acquired, "recipient write held Router._lock")
        route.join(2)

        self.assertFalse(route.is_alive())
        self.assertIs(self.router.registry.get(failing_id), replacement)
        self.assertFalse(replacement.closed)
        self.assertIsNone(failing.id)
        self.assertTrue(failing.closed)
        self.assertEqual(self.store.get("m1").status, MessageStatus.FAILED)
        self.assertEqual(
            [m["outcome"] for m in self.outcomes(self.a, "m1")],
            ["ACCEPTED", "FAILED"],
        )

    def test_read_racing_ahead_suppresses_late_delivered_outcome(self):
        recipient = ReadBeforeReturnSession(self.router)
        self.router.handle(recipient, auth_message("Racing"))

        self.dm(self.a, recipient.id, msg_id="race-1")

        outcomes = self.outcomes(self.a, "race-1")
        self.assertEqual(
            [message["outcome"] for message in outcomes],
            ["ACCEPTED", "READ"],
        )
        self.assertNotIn("DELIVERED", {
            message["outcome"] for message in outcomes
        })
        stored = self.store.get("race-1")
        self.assertEqual(stored.status, MessageStatus.READ)
        self.assertIsNotNone(stored.delivered_at)
        self.assertIsNotNone(stored.read_at)

    def test_duplicate_id_is_correlated_failed_outcome_without_overwrite(self):
        self.dm(self.a, self.b.id, body="original")
        routed_before = len([m for m in self.b.sent if m["type"] == "DM"])

        self.dm(self.a, self.b.id, body="replacement")

        outcomes = self.outcomes(self.a, "m1")
        self.assertEqual(
            [message["outcome"] for message in outcomes],
            ["ACCEPTED", "DELIVERED", "FAILED"],
        )
        failure = outcomes[-1]
        self.assertEqual(failure["code"], "DUPLICATE_MESSAGE_ID")
        self.assertFalse(failure["retryable"])
        self.assertEqual(self.store.get("m1").status, MessageStatus.DELIVERED)
        self.assertEqual(self.store.get("m1").body, "original")
        routed_after = len([m for m in self.b.sent if m["type"] == "DM"])
        self.assertEqual(routed_after, routed_before)
        self.assertFalse(any(
            m["type"] == "ERROR" and m.get("request_id") == "m1"
            for m in self.a.sent
        ))

    def test_duplicate_after_read_rejects_attempt_without_regressing_store(self):
        self.dm(self.a, self.b.id, body="original")
        self.router.handle(self.b, make_ack_read_request("m1"))
        routed_before = len([m for m in self.b.sent if m["type"] == "DM"])

        self.dm(self.a, self.b.id, body="replacement")

        outcomes = self.outcomes(self.a, "m1")
        self.assertEqual(
            [message["outcome"] for message in outcomes],
            ["ACCEPTED", "DELIVERED", "READ", "FAILED"],
        )
        self.assertEqual(outcomes[-1]["code"], "DUPLICATE_MESSAGE_ID")
        stored = self.store.get("m1")
        self.assertEqual(stored.status, MessageStatus.READ)
        self.assertEqual(stored.body, "original")
        routed_after = len([m for m in self.b.sent if m["type"] == "DM"])
        self.assertEqual(routed_after, routed_before)

    def test_dm_spoofed_from_is_overwritten(self):
        # Direct callers cannot make a forwarded sender differ from the session.
        self.router.handle(self.a, {
            "type": "DM",
            "id": "m9",
            "from": self.b.id,
            "to": self.b.id,
            "body": "spoof",
            "reply_to": None,
        })
        delivered = [m for m in self.b.sent if m["type"] == "DM"]
        self.assertEqual(delivered[0]["from"], self.a.id)

    def test_unknown_recipient_is_nonretryable_correlated_failed_outcome(self):
        self.dm(self.a, "Ghost#0000")

        failure = self.outcomes(self.a, "m1")[-1]
        self.assertEqual(failure["outcome"], "FAILED")
        self.assertEqual(failure["code"], "UNKNOWN_RECIPIENT")
        self.assertFalse(failure["retryable"])
        self.assertIsNone(self.store.get("m1"))

    def test_ack_read_forwards_one_read_outcome(self):
        self.dm(self.a, self.b.id)
        self.router.handle(self.b, make_ack_read_request("m1"))
        self.router.handle(self.b, make_ack_read_request("m1"))

        outcomes = self.outcomes(self.a, "m1")
        self.assertEqual(
            [message["outcome"] for message in outcomes],
            ["ACCEPTED", "DELIVERED", "READ"],
        )
        self.assertEqual(self.store.get("m1").status, MessageStatus.READ)

    def test_ack_read_from_non_recipient_is_ignored(self):
        other = join(self.router, "Carol")
        self.dm(self.a, self.b.id)

        self.router.handle(other, make_ack_read_request("m1"))

        self.assertEqual(
            [message["outcome"] for message in self.outcomes(self.a, "m1")],
            ["ACCEPTED", "DELIVERED"],
        )
        self.assertEqual(
            self.store.get("m1").status,
            MessageStatus.DELIVERED,
        )

    def test_read_outcome_is_not_sent_to_reused_sender_id(self):
        sender_id = self.a.id
        self.dm(self.a, self.b.id)
        self.router.disconnect(self.a)
        replacement = FakeSession()
        replacement.id = sender_id
        self.router.registry.add(replacement)

        self.router.handle(self.b, make_ack_read_request("m1"))

        self.assertEqual(self.store.get("m1").status, MessageStatus.READ)
        self.assertEqual(self.outcomes(replacement, "m1"), [])

    def test_reused_recipient_id_cannot_acknowledge_old_message(self):
        recipient_id = self.b.id
        self.dm(self.a, recipient_id)
        self.router.disconnect(self.b)
        replacement = FakeSession()
        replacement.id = recipient_id
        self.router.registry.add(replacement)

        self.router.handle(replacement, make_ack_read_request("m1"))

        self.assertEqual(
            self.store.get("m1").status,
            MessageStatus.DELIVERED,
        )
        self.assertEqual(
            [message["outcome"] for message in self.outcomes(self.a, "m1")],
            ["ACCEPTED", "DELIVERED"],
        )

    def test_reply_to_carried_through(self):
        self.dm(self.a, self.b.id, msg_id="m1")
        self.dm(self.b, self.a.id, body="re", msg_id="m2", reply_to="m1")
        delivered = [m for m in self.a.sent if m["type"] == "DM"]
        self.assertEqual(delivered[0]["reply_to"], "m1")
        self.assertEqual(self.store.get("m2").reply_to, "m1")

    def test_reused_sender_id_cannot_reply_to_old_conversation(self):
        sender_id = self.a.id
        self.dm(self.a, self.b.id, msg_id="m1")
        delivered_before = len([m for m in self.b.sent if m["type"] == "DM"])
        self.router.disconnect(self.a)
        replacement = FakeSession()
        replacement.id = sender_id
        self.router.registry.add(replacement)

        self.dm(replacement, self.b.id, msg_id="m2", reply_to="m1")

        failure = self.outcomes(replacement, "m2")[-1]
        self.assertEqual(failure["outcome"], "FAILED")
        self.assertEqual(failure["code"], "INVALID_REPLY")
        self.assertIsNone(self.store.get("m2"))
        delivered_after = len([m for m in self.b.sent if m["type"] == "DM"])
        self.assertEqual(delivered_after, delivered_before)

    def test_reused_recipient_id_cannot_resume_old_reply_conversation(self):
        recipient_id = self.b.id
        self.dm(self.a, recipient_id, msg_id="m1")
        self.router.disconnect(self.b)
        replacement = FakeSession()
        replacement.id = recipient_id
        self.router.registry.add(replacement)

        self.dm(self.a, recipient_id, msg_id="m2", reply_to="m1")

        failure = self.outcomes(self.a, "m2")[-1]
        self.assertEqual(failure["outcome"], "FAILED")
        self.assertEqual(failure["code"], "INVALID_REPLY")
        self.assertIsNone(self.store.get("m2"))
        self.assertEqual(
            [m for m in replacement.sent if m["type"] == "DM"],
            [],
        )

    def test_nonexistent_reply_is_correlated_failed_outcome(self):
        self.dm(self.a, self.b.id, msg_id="m2", reply_to="missing")

        failure = self.outcomes(self.a, "m2")[-1]
        self.assertEqual(failure["outcome"], "FAILED")
        self.assertEqual(failure["code"], "INVALID_REPLY")
        self.assertFalse(failure["retryable"])
        self.assertIsNone(self.store.get("m2"))
        delivered = [m for m in self.b.sent
                     if m["type"] == "DM" and m["id"] == "m2"]
        self.assertEqual(delivered, [])

    def test_unrelated_reply_is_correlated_failed_outcome(self):
        other = join(self.router, "Carol")
        self.dm(self.a, self.b.id, msg_id="m1")

        self.dm(other, self.b.id, msg_id="m2", reply_to="m1")

        failure = self.outcomes(other, "m2")[-1]
        self.assertEqual(failure["outcome"], "FAILED")
        self.assertEqual(failure["code"], "INVALID_REPLY")
        self.assertFalse(failure["retryable"])
        self.assertIsNone(self.store.get("m2"))
        delivered = [m for m in self.b.sent
                     if m["type"] == "DM" and m["id"] == "m2"]
        self.assertEqual(delivered, [])

class RecordingMonitor:
    """Heartbeat double: records lifecycle without starting a worker."""

    def __init__(self, session, router):
        self.session = session
        self.router = router
        self.started = False
        self.stops = 0
        self.pongs = []

    def start(self):
        self.started = True

    def stop(self):
        self.stops += 1

    def note_pong(self, ping_id):
        self.pongs.append(ping_id)
        return True

    def snapshot(self):
        return {"connection_id": self.session.connection_id, "rtt_ms": None}

class TestHeartbeatLifecycle(unittest.TestCase):
    def setUp(self):
        self.monitors = []
        self.router = Router(
            ClientRegistry(),
            MessageStore(),
            AllowAllAuthenticator(),
            heartbeat_factory=self.factory,
        )

    def factory(self, session, router):
        monitor = RecordingMonitor(session, router)
        self.monitors.append(monitor)
        return monitor

    def test_heartbeat_starts_only_after_auth_success_is_written(self):
        session = join(self.router, "Alice")

        self.assertEqual(len(self.monitors), 1)
        self.assertTrue(self.monitors[0].started)
        self.assertIs(self.monitors[0].session, session)
        self.assertIs(
            self.router.heartbeat_snapshot(session)["connection_id"],
            session.connection_id,
        )

    def test_no_heartbeat_when_the_identity_write_fails(self):
        session = IdentityFailingSession()

        self.router.handle(session, auth_message("Alice"))

        self.assertEqual(self.monitors, [])
        self.assertIsNone(self.router.heartbeat_snapshot(session))

    def test_no_heartbeat_for_an_unauthenticated_session(self):
        session = FakeSession()

        self.router.handle(session, make_pong_response("ping-1"))

        self.assertEqual(self.monitors, [])
        self.assertEqual(session.sent[-1]["type"], "ERROR")
        self.assertEqual(session.sent[-1]["code"], "AUTH_REQUIRED")

    def test_pong_reaches_this_sessions_monitor_only(self):
        alice = join(self.router, "Alice")
        join(self.router, "Bob")

        self.router.handle(alice, make_pong_response("ping-7"))

        self.assertEqual(self.monitors[0].pongs, ["ping-7"])
        self.assertEqual(self.monitors[1].pongs, [])
        self.assertFalse(any(m["type"] == "ERROR" for m in alice.sent))

    def test_disconnect_stops_the_monitor_and_clears_the_snapshot(self):
        session = join(self.router, "Alice")

        self.router.disconnect(session)

        self.assertGreaterEqual(self.monitors[0].stops, 1)
        self.assertIsNone(self.router.heartbeat_snapshot(session))

    def test_exit_stops_the_monitor(self):
        session = join(self.router, "Alice")

        self.router.handle(session, {"type": "EXIT"})

        self.assertGreaterEqual(self.monitors[0].stops, 1)

    def test_heartbeat_timeout_evicts_and_rebroadcasts_the_roster(self):
        alice = join(self.router, "Alice")
        bob = join(self.router, "Bob")
        rosters_before = len([m for m in alice.sent if m["type"] == "CLIENT_LIST"])

        self.router.heartbeat_timeout(bob, ping_id="ping-9")

        error = bob.sent[-1]
        self.assertEqual(error["type"], "ERROR")
        self.assertEqual(error["code"], "HEARTBEAT_TIMEOUT")
        self.assertEqual(error["request_type"], "PING")
        self.assertEqual(error["request_id"], "ping-9")
        self.assertTrue(error["fatal"])
        self.assertTrue(bob.closed)
        self.assertEqual(self.router.registry.ids(), [alice.id])
        rosters_after = [m for m in alice.sent if m["type"] == "CLIENT_LIST"]
        self.assertEqual(len(rosters_after), rosters_before + 1)
        self.assertEqual(rosters_after[-1]["clients"], [alice.id])

    def test_heartbeat_timeout_is_idempotent(self):
        session = join(self.router, "Alice")

        self.router.heartbeat_timeout(session, ping_id="ping-1")
        self.router.heartbeat_timeout(session, ping_id="ping-1")

        self.assertEqual(session.close_calls, 1)
        self.assertEqual(self.router.registry.ids(), [])

    def test_blocked_heartbeat_write_does_not_stall_unrelated_dm_routing(self):
        # Scoped deliberately to DM routing. A blocked physical write still
        # serializes that session's own roster sends and close, because the
        # per-session I/O lock is a locked design decision (see the roster
        # freshness ordering in _send_roster) — a heartbeat is simply the first
        # writer that can block on a schedule rather than on user traffic.
        blocked = BlockingPingSession()
        self.router.handle(blocked, auth_message("Slow"))
        alice = join(self.router, "Alice")
        bob = join(self.router, "Bob")

        worker = threading.Thread(
            target=self.router.send_heartbeat,
            args=(blocked, make_ping("ping-block")),
            daemon=True,
        )
        worker.start()
        self.assertTrue(blocked.send_started.wait(5))
        try:
            self.router.handle(alice, {
                "type": "DM", "id": "while-blocked", "to": bob.id,
                "body": "still routing", "reply_to": None,
            })
            outcomes = [m["outcome"] for m in alice.sent
                        if m["type"] == "DM_OUTCOME" and m["msg_id"] == "while-blocked"]
            self.assertEqual(outcomes, ["ACCEPTED", "DELIVERED"])
        finally:
            blocked.release_send.set()
            worker.join(5)
        self.assertFalse(worker.is_alive())

class TestBoundedWriteDeadline(unittest.TestCase):
    """A stalled write must not outlive the heartbeat that should reap it."""

    def build_router(self):
        return Router(
            ClientRegistry(),
            MessageStore(),
            AllowAllAuthenticator(),
            heartbeat_factory=make_heartbeat_factory(
                interval=0.05, pong_deadline=0.2, resolution=0.02
            ),
        )

    def wait_for(self, predicate, timeout=5):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if predicate():
                return True
            time.sleep(0.005)
        return predicate()

    def test_expired_heartbeat_write_evicts_the_session_it_blocked_on(self):
        router = self.build_router()
        stalled = StallingPingSession()

        router.handle(stalled, auth_message("Stalled"))
        self.assertTrue(stalled.send_started.wait(5), "no PING was attempted")

        # Without a write deadline the monitor parks inside _send_ping() and
        # never reaches its PONG deadline, so this never becomes true.
        self.assertTrue(
            self.wait_for(lambda: router.registry.ids() == []),
            f"stalled session was never evicted: {router.registry.ids()}",
        )
        self.assertTrue(stalled.closed_event.is_set())
        self.assertIsNone(stalled.id)
        self.assertIsNone(router.heartbeat_snapshot(stalled))
        # The write failed, so no error frame is invented for a dead transport.
        self.assertEqual(
            [m["type"] for m in stalled.sent if m["type"] == "ERROR"], []
        )

    def test_broadcast_completes_and_evicts_while_one_peer_stalls(self):
        router = self.build_router()
        stalled = StallingPingSession(stall=0.1)
        router.handle(stalled, auth_message("Stalled"))
        self.assertTrue(stalled.send_started.wait(5))

        healthy = FakeSession()
        joined = threading.Event()
        threading.Thread(
            target=lambda: (router.handle(healthy, auth_message("Healthy")),
                            joined.set()),
            daemon=True,
        ).start()

        self.assertTrue(joined.wait(5), "join blocked behind the stalled write")
        self.assertTrue(
            self.wait_for(lambda: router.registry.ids() == [healthy.id]),
            f"roster still contains a ghost: {router.registry.ids()}",
        )

        # The eviction broadcast is sent after the registry is updated, so wait
        # for it to land rather than sampling the moment the registry settles.
        def roster_delivered():
            rosters = [m for m in healthy.sent if m["type"] == "CLIENT_LIST"]
            return bool(rosters) and rosters[-1]["clients"] == [healthy.id]

        self.assertTrue(
            self.wait_for(roster_delivered),
            f"healthy peer never saw the eviction: {healthy.sent}",
        )

    def test_expired_roster_write_evicts_instead_of_leaving_a_ghost(self):
        router = Router(ClientRegistry(), MessageStore(), AllowAllAuthenticator())
        stalled = StallingRosterSession()
        router.handle(stalled, auth_message("Stalled"))

        # The identity write succeeded, so the session is registered; its first
        # roster write is the one that expires.
        self.assertTrue(stalled.send_started.is_set())
        self.assertEqual(router.registry.ids(), [])
        self.assertTrue(stalled.closed_event.is_set())

    def test_roster_skip_is_not_treated_as_an_unreachable_session(self):
        router = Router(ClientRegistry(), MessageStore(), AllowAllAuthenticator())
        alice = join(router, "Alice")
        listing = make_client_list([alice.id], 1)

        # Same version twice: the second is a deliberate skip, not a failure.
        self.assertEqual(router._send_roster(alice, listing, 99), ROSTER_SENT)
        self.assertEqual(router._send_roster(alice, listing, 99), ROSTER_SKIPPED)
        self.assertEqual(router.registry.ids(), [alice.id])
        self.assertFalse(alice.closed)

        unknown = FakeSession()
        self.assertEqual(
            router._send_roster(unknown, listing, 1), ROSTER_SKIPPED
        )

    def test_failed_roster_write_is_reported_as_failure(self):
        router = Router(ClientRegistry(), MessageStore(), AllowAllAuthenticator())
        alice = join(router, "Alice")
        alice.closed_event.set()

        result = router._send_roster(alice, make_client_list([alice.id], 5), 5)

        self.assertEqual(result, ROSTER_FAILED)

if __name__ == "__main__":
    unittest.main()
