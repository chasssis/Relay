import threading
import unittest
from relay.registry import ClientRegistry, ClientSession
from relay.router import Router
from relay.store import MessageStore
from tests.helpers import AllowAllAuthenticator, auth_message

class FakeSession(ClientSession):
    def __init__(self):
        super().__init__()
        self.sent = []
        self.closed = False
        self.close_calls = 0
    def send(self, msg):
        self.sent.append(msg)
    def close(self):
        self.close_calls += 1
        self.closed = True

class CloseFailingSession(FakeSession):
    def close(self):
        self.close_calls += 1
        raise OSError("close failed")

class DMFailingSession(FakeSession):
    def send(self, msg):
        if msg["type"] == "DM":
            raise OSError("send failed")
        super().send(msg)

class IdentityFailingSession(FakeSession):
    def send(self, msg):
        if msg["type"] == "AUTH_SUCCESS":
            raise OSError("identity send failed")
        super().send(msg)

class BlockingSession(FakeSession):
    def __init__(self):
        super().__init__()
        self.block_lists = False
        self.send_started = threading.Event()
        self.release_send = threading.Event()

    def send(self, msg):
        if self.block_lists and msg["type"] == "CLIENT_LIST":
            self.send_started.set()
            self.release_send.wait(5)
        super().send(msg)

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
            return False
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

    def test_bad_credentials_do_not_create_a_session(self):
        s = FakeSession()
        self.router.handle(s, {
            "type": "AUTH",
            "username": "alice",
            "password": "wrong password",
        })
        self.assertIsNone(s.id)
        self.assertEqual(self.router.registry.ids(), [])
        self.assertEqual(s.sent, [{
            "type": "AUTH_FAILED",
            "code": "AUTH_FAILED",
            "detail": "authentication failed",
        }])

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
        self.assertEqual(rejected.sent, [{
            "type": "ERROR",
            "code": "SERVER_FULL",
            "detail": "server client capacity reached",
        }])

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

    def test_repeated_auth_rejected_without_ghost_id(self):
        a = join(self.router, "Alice")
        original_id = a.id
        original_lists = len([m for m in a.sent
                              if m["type"] == "CLIENT_LIST"])

        self.router.handle(a, auth_message("Again"))

        self.assertEqual(a.id, original_id)
        self.assertEqual(self.router.registry.ids(), [original_id])
        self.assertEqual(a.sent[-1]["type"], "ERROR")
        self.assertEqual(a.sent[-1]["code"], "PROTOCOL")
        self.assertEqual(len([m for m in a.sent
                              if m["type"] == "CLIENT_LIST"]),
                         original_lists)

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
        message = {"type": "DM", "id": "parallel-1", "from": alice.id,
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

class TestDMAndReceipts(unittest.TestCase):
    def setUp(self):
        self.store = MessageStore()
        self.router = Router(
            ClientRegistry(), self.store, AllowAllAuthenticator()
        )
        self.a = join(self.router, "Alice")
        self.b = join(self.router, "Bob")

    def dm(self, frm, to_id, body="hi", msg_id="m1", reply_to=None):
        self.router.handle(frm, {"type": "DM", "id": msg_id, "from": frm.id,
                                 "to": to_id, "body": body,
                                 "reply_to": reply_to})

    def test_dm_routed_and_ack_delivered(self):
        self.dm(self.a, self.b.id)
        got = [m for m in self.b.sent if m["type"] == "DM"]
        self.assertEqual(got[0]["body"], "hi")
        self.assertEqual(got[0]["from"], self.a.id)
        acks = [m for m in self.a.sent if m["type"] == "ACK_DELIVERED"]
        self.assertEqual(acks[0]["msg_id"], "m1")
        self.assertTrue(self.store.get("m1").delivered)

    def test_failed_recipient_send_is_not_delivered_or_acknowledged(self):
        failing = DMFailingSession()
        self.router.handle(failing, auth_message("Failing"))

        self.dm(self.a, failing.id)

        self.assertFalse(self.store.get("m1").delivered)
        acks = [m for m in self.a.sent if m["type"] == "ACK_DELIVERED"]
        self.assertEqual(acks, [])

    def test_duplicate_message_id_is_rejected_without_overwrite_or_routing(self):
        self.dm(self.a, self.b.id, body="original")
        routed_before = len([m for m in self.b.sent if m["type"] == "DM"])

        self.dm(self.a, self.b.id, body="replacement")

        errors = [m for m in self.a.sent if m["type"] == "ERROR"]
        self.assertEqual(errors[-1]["code"], "DUPLICATE_MESSAGE_ID")
        self.assertEqual(self.store.get("m1").body, "original")
        routed_after = len([m for m in self.b.sent if m["type"] == "DM"])
        self.assertEqual(routed_after, routed_before)

    def test_dm_spoofed_from_is_overwritten(self):
        # Sender field must come from the session, not client input.
        self.router.handle(self.a, {"type": "DM", "id": "m9",
                                    "from": self.b.id, "to": self.b.id,
                                    "body": "spoof", "reply_to": None})
        got = [m for m in self.b.sent if m["type"] == "DM"]
        self.assertEqual(got[0]["from"], self.a.id)

    def test_dm_unknown_recipient_errors(self):
        self.dm(self.a, "Ghost#0000")
        errs = [m for m in self.a.sent if m["type"] == "ERROR"]
        self.assertEqual(errs[0]["code"], "UNKNOWN_RECIPIENT")

    def test_ack_read_forwarded_to_sender(self):
        self.dm(self.a, self.b.id)
        self.router.handle(self.b, {"type": "ACK_READ", "msg_id": "m1"})
        reads = [m for m in self.a.sent if m["type"] == "ACK_READ"]
        self.assertEqual(reads[0]["msg_id"], "m1")
        self.assertTrue(self.store.get("m1").read)

    def test_ack_read_from_non_recipient_is_ignored(self):
        c = join(self.router, "Carol")
        self.dm(self.a, self.b.id)

        self.router.handle(c, {"type": "ACK_READ", "msg_id": "m1"})

        reads = [m for m in self.a.sent if m["type"] == "ACK_READ"]
        self.assertEqual(reads, [])
        self.assertFalse(self.store.get("m1").read)

    def test_repeated_ack_read_is_forwarded_only_once(self):
        self.dm(self.a, self.b.id)

        self.router.handle(self.b, {"type": "ACK_READ", "msg_id": "m1"})
        self.router.handle(self.b, {"type": "ACK_READ", "msg_id": "m1"})

        reads = [m for m in self.a.sent if m["type"] == "ACK_READ"]
        self.assertEqual(reads, [{"type": "ACK_READ", "msg_id": "m1"}])

    def test_reply_to_carried_through(self):
        self.dm(self.a, self.b.id, msg_id="m1")
        self.dm(self.b, self.a.id, body="re", msg_id="m2", reply_to="m1")
        got = [m for m in self.a.sent if m["type"] == "DM"]
        self.assertEqual(got[0]["reply_to"], "m1")
        self.assertEqual(self.store.get("m2").reply_to, "m1")

    def test_reply_to_nonexistent_message_is_rejected(self):
        self.dm(self.a, self.b.id, msg_id="m2", reply_to="missing")

        errors = [m for m in self.a.sent if m["type"] == "ERROR"]
        self.assertEqual(errors[-1]["code"], "INVALID_REPLY")
        self.assertIsNone(self.store.get("m2"))
        routed = [m for m in self.b.sent
                  if m["type"] == "DM" and m["id"] == "m2"]
        self.assertEqual(routed, [])

    def test_reply_to_unrelated_conversation_is_rejected(self):
        c = join(self.router, "Carol")
        self.dm(self.a, self.b.id, msg_id="m1")

        self.dm(c, self.b.id, msg_id="m2", reply_to="m1")

        errors = [m for m in c.sent if m["type"] == "ERROR"]
        self.assertEqual(errors[-1]["code"], "INVALID_REPLY")
        self.assertIsNone(self.store.get("m2"))
        routed = [m for m in self.b.sent
                  if m["type"] == "DM" and m["id"] == "m2"]
        self.assertEqual(routed, [])

if __name__ == "__main__":
    unittest.main()
