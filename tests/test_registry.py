import threading
import time
import unittest

from relay.protocol import make_auth_success, validate_server_message
from relay.registry import ClientRegistry, ClientSession, RegistryFullError


class FakeSession(ClientSession):
    def __init__(self, *, clock=time.monotonic):
        super().__init__("tcp", clock=clock)
        self.sent = []
        self.closed = False
        self.fail_next = False
        self.write_started = threading.Event()
        self.release_write = threading.Event()
        self.block_writes = False

    def _send_wire(self, message):
        self.write_started.set()
        if self.block_writes:
            self.release_write.wait(5)
        if self.fail_next:
            self.fail_next = False
            raise OSError("send failed")
        self.sent.append(message)

    def _close_wire(self):
        self.closed = True


class TestRegistry(unittest.TestCase):
    def setUp(self):
        self.reg = ClientRegistry()

    def test_assign_id_format(self):
        client_id = self.reg.assign_id("Alice")
        name, _, digits = client_id.partition("#")
        self.assertEqual(name, "Alice")
        self.assertEqual(len(digits), 4)
        self.assertTrue(digits.isdigit())

    def test_assign_id_sanitizes_name(self):
        self.assertTrue(self.reg.assign_id("  Ali ce!<script> ").startswith("Alice"))
        self.assertTrue(self.reg.assign_id("").startswith("anon"))

    def test_assign_id_unique(self):
        self.assertEqual(
            len({self.reg.assign_id("Bob") for _ in range(50)}),
            50,
        )

    def test_add_get_remove_ids(self):
        session = FakeSession()
        session.id = self.reg.assign_id("Cara")
        self.reg.add(session)
        self.assertIs(self.reg.get(session.id), session)
        self.assertEqual(self.reg.ids(), [session.id])
        self.reg.remove(session.id)
        self.assertIsNone(self.reg.get(session.id))
        self.assertEqual(self.reg.ids(), [])

    def test_add_without_id_raises(self):
        with self.assertRaises(ValueError):
            self.reg.add(FakeSession())

    def test_assign_id_suffix_exhaustion_raises(self):
        with self.reg._lock:
            for suffix in range(10000):
                self.reg._sessions[f"Full#{suffix:04d}"] = None
        with self.assertRaises(RuntimeError):
            self.reg.assign_id("Full")

    def test_protocol_roster_capacity_is_enforced(self):
        registry = ClientRegistry(max_clients=1)
        first = FakeSession()
        first.id = registry.assign_id("First")
        registry.add(first)
        with self.assertRaises(RegistryFullError):
            registry.assign_id("Second")


class TestClientSession(unittest.TestCase):
    def test_tracks_connection_authentication_inbound_and_close_lifecycle(self):
        ticks = iter((10.0, 11.0, 12.0, 13.0))
        session = FakeSession(clock=lambda: next(ticks))
        self.assertEqual(session.connected_at_monotonic, 10.0)
        self.assertTrue(session.connected_event.is_set())
        self.assertEqual(session.last_inbound_monotonic, 10.0)

        session.note_inbound()
        session.mark_authenticated()
        session.close()
        session.close()

        self.assertEqual(session.last_inbound_monotonic, 11.0)
        self.assertEqual(session.authenticated_at_monotonic, 12.0)
        self.assertEqual(session.closed_at_monotonic, 13.0)
        self.assertTrue(session.authenticated_event.is_set())
        self.assertTrue(session.closed_event.is_set())
        self.assertTrue(session.closed)
        self.assertEqual(session.transport, "tcp")
        self.assertTrue(session.connection_id)

    def test_send_server_stamps_and_advances_after_success_only(self):
        session = FakeSession()
        first = session.send_server(make_auth_success("Alice#0001"))
        self.assertEqual(first["server_seq"], 1)
        self.assertEqual(session.next_outbound_sequence, 2)
        self.assertEqual(validate_server_message(first), first)

        session.fail_next = True
        with self.assertRaises(OSError):
            session.send_server(make_auth_success("Alice#0001"))
        self.assertEqual(session.next_outbound_sequence, 2)

        second = session.send_server(make_auth_success("Alice#0001"))
        self.assertEqual(second["server_seq"], 2)
        self.assertEqual([message["server_seq"] for message in session.sent], [1, 2])

    def test_simultaneous_sends_match_successful_physical_wire_order(self):
        session = FakeSession()
        barrier = threading.Barrier(12)
        errors = []

        def send(index):
            try:
                barrier.wait(5)
                session.send_server(make_auth_success(f"Client{index}#0001"))
            except BaseException as exc:
                errors.append(exc)

        threads = [threading.Thread(target=send, args=(index,)) for index in range(12)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(5)

        self.assertEqual(errors, [])
        self.assertTrue(all(not thread.is_alive() for thread in threads))
        self.assertEqual(
            [message["server_seq"] for message in session.sent],
            list(range(1, 13)),
        )

    def test_close_serializes_after_an_in_progress_write(self):
        session = FakeSession()
        session.block_writes = True
        sender = threading.Thread(
            target=session.send_server,
            args=(make_auth_success("Alice#0001"),),
        )
        closer = threading.Thread(target=session.close)
        sender.start()
        self.assertTrue(session.write_started.wait(1))
        closer.start()
        self.assertFalse(session.closed_event.wait(0.05))

        session.release_write.set()
        sender.join(2)
        closer.join(2)
        self.assertFalse(sender.is_alive())
        self.assertFalse(closer.is_alive())
        self.assertTrue(session.closed_event.is_set())
        self.assertEqual(session.sent[0]["server_seq"], 1)

    def test_send_after_close_fails_without_consuming_sequence(self):
        session = FakeSession()
        session.close()
        with self.assertRaises(OSError):
            session.send_server(make_auth_success("Alice#0001"))
        self.assertEqual(session.next_outbound_sequence, 1)


if __name__ == "__main__":
    unittest.main()
