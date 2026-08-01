"""One-shot delivery-failure injection: what it counts, and that it is real."""
import json
import threading
import time
import unittest

from relay.faults import NoFaultInjector, OneShotDeliveryFailure
from relay.observability import ObservabilityHub
from relay.protocol import make_ack_read_request
from relay.registry import ClientRegistry, ClientSession
from relay.router import Router
from relay.store import MessageStore
from tests.helpers import AllowAllAuthenticator, auth_message


class FakeSession(ClientSession):
    def __init__(self):
        super().__init__("tcp")
        self.sent = []
        self.closed = False

    def _send_wire(self, msg):
        if self.closed:
            # A closed transport is what the injector actually produces; the
            # router must reach its ordinary send-failure path, not a fake one.
            raise OSError("socket closed")
        self.sent.append(msg)

    def _close_wire(self):
        self.closed = True


class DeadPeerSession(FakeSession):
    """A genuinely broken peer, for comparing against the injected failure."""

    def _send_wire(self, msg):
        if msg["type"] == "DM":
            raise OSError("connection reset by peer")
        super()._send_wire(msg)


class TestOneShotInjector(unittest.TestCase):
    def test_fires_exactly_on_the_requested_delivery(self):
        injector = OneShotDeliveryFailure(3)

        results = [injector.should_fail(f"c-{n}") for n in range(5)]

        self.assertEqual(results, [False, False, True, False, False])
        self.assertEqual(injector.fired_on, "c-2")
        self.assertFalse(injector.armed)

    def test_disarms_before_the_caller_acts(self):
        injector = OneShotDeliveryFailure(1)

        self.assertTrue(injector.should_fail("c-1"))

        # Already disarmed by the time should_fail returned, so a re-entrant
        # path cannot fire it a second time.
        self.assertFalse(injector.armed)
        self.assertFalse(injector.should_fail("c-1"))

    def test_concurrent_deliveries_fire_it_only_once(self):
        # Two deliveries arriving at count N-1 must not both observe the
        # trigger; the decision and the disarm are one critical section.
        for _ in range(50):
            injector = OneShotDeliveryFailure(8)
            fired = []
            barrier = threading.Barrier(16)

            def deliver(index):
                barrier.wait()
                if injector.should_fail(f"c-{index}"):
                    fired.append(index)

            threads = [threading.Thread(target=deliver, args=(i,))
                       for i in range(16)]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join()

            self.assertEqual(len(fired), 1, f"fired {len(fired)} times")

    def test_the_default_injector_does_nothing(self):
        injector = NoFaultInjector()

        self.assertFalse(injector.enabled)
        self.assertFalse(injector.should_fail("c-1"))

    def test_invalid_trigger_values_are_rejected(self):
        for value in (0, -1, True, 1.5, "2", None):
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    OneShotDeliveryFailure(value)

    def test_should_fail_never_touches_the_router_lock(self):
        # The hook is called from the routing path, in a codebase whose central
        # invariant is that no foreign work happens under Router._lock.
        router = Router(ClientRegistry(), MessageStore(), AllowAllAuthenticator())
        injector = OneShotDeliveryFailure(1)
        acquired = []

        def probe():
            acquired.append(router._lock.acquire(timeout=1))
            if acquired[-1]:
                router._lock.release()

        injector.should_fail("c-1")
        thread = threading.Thread(target=probe)
        thread.start()
        thread.join(2)

        self.assertEqual(acquired, [True])


class TestInjectedDeliveryFailure(unittest.TestCase):
    """The injected failure must be indistinguishable from a real one."""

    def build(self, faults=None, hub=None):
        router = Router(
            ClientRegistry(), MessageStore(), AllowAllAuthenticator(),
            faults=faults, observability=hub,
        )
        return router

    def join(self, router, name, session=None):
        session = session or FakeSession()
        router.note_connection_opened(session)
        router.handle(session, auth_message(name))
        return session

    def dm(self, router, sender, to, msg_id, body="hello"):
        router.handle(sender, {
            "type": "DM", "id": msg_id, "to": to,
            "body": body, "reply_to": None,
        })

    def outcomes(self, session, msg_id):
        return [m for m in session.sent
                if m["type"] == "DM_OUTCOME" and m["msg_id"] == msg_id]

    def test_injected_and_genuine_failures_produce_identical_outcomes(self):
        # The completion criterion: the test must execute the real failure
        # path, not return a fake error. If the injected close escaped to a
        # different handler than a genuine peer failure, this would differ.
        injected = self.build(faults=OneShotDeliveryFailure(1))
        alice = self.join(injected, "Alice")
        bob = self.join(injected, "Bob")
        self.dm(injected, alice, bob.id, "m-1")
        injected_outcome = self.outcomes(alice, "m-1")[-1]

        genuine = self.build()
        alice2 = self.join(genuine, "Alice")
        bob2 = self.join(genuine, "Bob", session=DeadPeerSession())
        self.dm(genuine, alice2, bob2.id, "m-1")
        genuine_outcome = self.outcomes(alice2, "m-1")[-1]

        for field in ("type", "msg_id", "outcome", "code", "detail",
                      "retryable"):
            with self.subTest(field=field):
                self.assertEqual(injected_outcome[field],
                                 genuine_outcome[field])
        self.assertEqual(injected_outcome["outcome"], "FAILED")
        self.assertEqual(injected_outcome["code"], "DELIVERY_FAILED")
        self.assertTrue(injected_outcome["retryable"])

    def test_the_injected_failure_evicts_the_recipient(self):
        router = self.build(faults=OneShotDeliveryFailure(1))
        alice = self.join(router, "Alice")
        bob = self.join(router, "Bob")

        self.dm(router, alice, bob.id, "m-1")

        self.assertEqual(router.registry.ids(), [alice.id])
        self.assertTrue(bob.closed)
        # Alice sees the roster without the evicted peer.
        rosters = [m for m in alice.sent if m["type"] == "CLIENT_LIST"]
        self.assertEqual(rosters[-1]["clients"], [alice.id])

    def test_only_recipient_deliveries_are_counted(self):
        # ACCEPTED to the sender and a forwarded READ are writes to a client
        # but not deliveries. If either consumed the count, --fail-delivery-on 2
        # would fire on the wrong message in the evidence scenario.
        router = self.build(faults=OneShotDeliveryFailure(2))
        alice = self.join(router, "Alice")
        bob = self.join(router, "Bob")

        self.dm(router, alice, bob.id, "m-1")
        router.handle(bob, make_ack_read_request("m-1"))     # write to Alice
        self.assertEqual(router.faults.deliveries, 1)

        self.dm(router, alice, bob.id, "m-2")

        self.assertEqual(self.outcomes(alice, "m-1")[-1]["outcome"], "READ")
        self.assertEqual(self.outcomes(alice, "m-2")[-1]["outcome"], "FAILED")

    def test_heartbeats_and_rosters_do_not_consume_the_count(self):
        router = self.build(faults=OneShotDeliveryFailure(2))
        alice = self.join(router, "Alice")
        bob = self.join(router, "Bob")
        # Roster broadcasts already happened during the joins; add PINGs.
        from relay.protocol import make_ping
        for _ in range(5):
            router.send_heartbeat(bob, make_ping("ping-x"))

        self.assertEqual(router.faults.deliveries, 0)

        self.dm(router, alice, bob.id, "m-1")
        self.assertEqual(self.outcomes(alice, "m-1")[-1]["outcome"], "DELIVERED")

    def test_the_first_delivery_succeeds_when_triggering_on_the_second(self):
        # The evidence scenario: DM 1 is a clean baseline, DM 2 fires.
        router = self.build(faults=OneShotDeliveryFailure(2))
        alice = self.join(router, "Alice")
        bob = self.join(router, "Bob")

        self.dm(router, alice, bob.id, "m-1")
        self.assertEqual(self.outcomes(alice, "m-1")[-1]["outcome"], "DELIVERED")

        self.dm(router, alice, bob.id, "m-2")
        self.assertEqual(self.outcomes(alice, "m-2")[-1]["outcome"], "FAILED")

    def test_it_fires_only_once_across_many_deliveries(self):
        router = self.build(faults=OneShotDeliveryFailure(1))
        alice = self.join(router, "Alice")
        bob = self.join(router, "Bob")
        self.dm(router, alice, bob.id, "m-1")

        carol = self.join(router, "Carol")
        for index in range(2, 6):
            self.dm(router, alice, carol.id, f"m-{index}")

        failures = [
            m for m in alice.sent
            if m["type"] == "DM_OUTCOME" and m["outcome"] == "FAILED"
        ]
        self.assertEqual(len(failures), 1)
        self.assertFalse(router.faults.armed)

    def test_the_fault_event_goes_through_the_normal_allowlist(self):
        hub = ObservabilityHub()
        router = self.build(faults=OneShotDeliveryFailure(1), hub=hub)
        alice = self.join(router, "Alice")
        bob = self.join(router, "Bob")
        secret = "a private message body nobody should observe"

        self.dm(router, alice, bob.id, "m-1", body=secret)

        events = hub.snapshot()["events"]
        injected = next(e for e in events if e["name"] == "injected")
        self.assertEqual(injected["category"], "fault")
        self.assertEqual(injected["code"], "DELIVERY_FAILED")
        self.assertEqual(injected["msg_id"], "m-1")
        # No new field, no bypass because it is "just diagnostics".
        self.assertNotIn(secret, json.dumps(hub.snapshot()))
        self.assertEqual(hub.snapshot()["counters"]["fault.injected"], 1)

    def test_a_router_without_an_injector_never_fails_a_delivery(self):
        router = self.build()
        alice = self.join(router, "Alice")
        bob = self.join(router, "Bob")

        for index in range(5):
            self.dm(router, alice, bob.id, f"m-{index}")

        outcomes = [m["outcome"] for m in alice.sent
                    if m["type"] == "DM_OUTCOME"]
        self.assertNotIn("FAILED", outcomes)


if __name__ == "__main__":
    unittest.main()
