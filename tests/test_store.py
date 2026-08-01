import threading
import unittest
from datetime import datetime, timedelta, timezone

from relay.store import (
    MessageStatus,
    MessageStore,
    MessageStoreFullError,
    StoredMessage,
)


ACCEPTED_AT = datetime(2026, 7, 30, 12, 0, tzinfo=timezone.utc)


def make(index, **changes):
    values = {
        "id": f"m{index}",
        "sender": "A#1",
        "sender_connection_id": "sender-connection",
        "recipient": "B#2",
        "recipient_connection_id": "recipient-connection",
        "body": "hi",
        "reply_to": None,
        "accepted_at": ACCEPTED_AT,
    }
    values.update(changes)
    return StoredMessage(**values)


class MutableClock:
    def __init__(self, now):
        self.now = now

    def __call__(self):
        return self.now


class TestStore(unittest.TestCase):
    def setUp(self):
        self.clock = MutableClock(ACCEPTED_AT)
        self.store = MessageStore(clock=self.clock)

    def test_add_get_starts_accepted_with_utc_timestamp(self):
        message = make(1)
        self.assertTrue(self.store.add(message))

        stored = self.store.get("m1")
        self.assertIs(stored, message)
        self.assertEqual(stored.status, MessageStatus.ACCEPTED)
        self.assertEqual(stored.accepted_at.tzinfo, timezone.utc)
        self.assertIsNone(stored.delivered_at)
        self.assertIsNone(stored.read_at)
        self.assertIsNone(stored.failed_at)
        self.assertIsNone(stored.failure_code)
        self.assertIsNone(stored.failure_detail)
        self.assertIsNone(self.store.get("nope"))

    def test_new_message_state_and_timestamp_are_validated(self):
        with self.assertRaisesRegex(ValueError, "invalid message status"):
            make(1, status="PENDING")
        with self.assertRaisesRegex(ValueError, "start ACCEPTED"):
            make(1, status=MessageStatus.DELIVERED)
        with self.assertRaisesRegex(ValueError, "timezone-aware"):
            make(1, accepted_at=ACCEPTED_AT.replace(tzinfo=None))

    def test_duplicate_add_does_not_replace_original(self):
        original = make(1, body="original")
        self.assertTrue(self.store.add(original))
        self.assertFalse(self.store.add(make(1, body="replacement")))
        self.assertIs(self.store.get("m1"), original)

    def test_delivered_then_read_is_monotonic_and_emits_once(self):
        self.store.add(make(1))
        self.clock.now += timedelta(seconds=1)
        self.assertTrue(self.store.mark_delivered("m1"))
        delivered_at = self.store.get("m1").delivered_at

        self.clock.now += timedelta(seconds=1)
        self.assertTrue(self.store.mark_read("m1"))
        stored = self.store.get("m1")
        self.assertEqual(stored.status, MessageStatus.READ)
        self.assertLessEqual(stored.accepted_at, delivered_at)
        self.assertLessEqual(delivered_at, stored.read_at)
        self.assertFalse(self.store.mark_delivered("m1"))
        self.assertFalse(self.store.mark_read("m1"))
        self.assertEqual(self.store.get("m1").read_at, stored.read_at)

    def test_read_before_delivery_infers_delivery_and_suppresses_downgrade(self):
        self.store.add(make(1))
        self.clock.now += timedelta(seconds=1)

        self.assertTrue(self.store.mark_read("m1"))
        stored = self.store.get("m1")
        delivered_at = stored.delivered_at
        read_at = stored.read_at
        self.assertEqual(stored.status, MessageStatus.READ)
        self.assertEqual(delivered_at, read_at)

        self.clock.now += timedelta(seconds=1)
        self.assertFalse(self.store.mark_delivered("m1"))
        self.assertEqual(stored.status, MessageStatus.READ)
        self.assertEqual(stored.delivered_at, delivered_at)
        self.assertEqual(stored.read_at, read_at)

    def test_failure_is_terminal_and_preserves_correlated_data(self):
        self.store.add(make(1))
        self.clock.now += timedelta(seconds=1)
        self.assertTrue(self.store.mark_failed(
            "m1", "DELIVERY_FAILED", "recipient transport write failed"
        ))

        stored = self.store.get("m1")
        failed_at = stored.failed_at
        self.assertEqual(stored.status, MessageStatus.FAILED)
        self.assertGreaterEqual(failed_at, stored.accepted_at)
        self.assertEqual(stored.failure_code, "DELIVERY_FAILED")
        self.assertEqual(
            stored.failure_detail, "recipient transport write failed"
        )
        self.assertFalse(self.store.mark_delivered("m1"))
        self.assertFalse(self.store.mark_read("m1"))
        self.assertFalse(self.store.mark_failed("m1", "OTHER", "changed"))
        self.assertEqual(stored.failed_at, failed_at)
        self.assertEqual(stored.failure_code, "DELIVERY_FAILED")
        self.assertEqual(
            stored.failure_detail, "recipient transport write failed"
        )

    def test_missing_message_transitions_do_not_emit(self):
        self.assertFalse(self.store.mark_delivered("ghost"))
        self.assertFalse(self.store.mark_read("ghost"))
        self.assertFalse(self.store.mark_failed("ghost", "CODE", "detail"))

    def test_concurrent_read_and_delivery_cannot_regress(self):
        self.store.add(make(1))
        barrier = threading.Barrier(3)
        emitted = []

        def transition(method):
            barrier.wait()
            emitted.append(method("m1"))

        threads = [
            threading.Thread(target=transition, args=(self.store.mark_delivered,)),
            threading.Thread(target=transition, args=(self.store.mark_read,)),
        ]
        for thread in threads:
            thread.start()
        barrier.wait()
        for thread in threads:
            thread.join(2)

        self.assertTrue(all(not thread.is_alive() for thread in threads))
        stored = self.store.get("m1")
        self.assertEqual(stored.status, MessageStatus.READ)
        self.assertIsNotNone(stored.delivered_at)
        self.assertIsNotNone(stored.read_at)
        self.assertGreaterEqual(sum(emitted), 1)
        self.assertLessEqual(sum(emitted), 2)

    def test_transition_timestamps_do_not_move_backwards(self):
        self.store.add(make(1))
        self.clock.now = ACCEPTED_AT - timedelta(days=1)
        self.assertTrue(self.store.mark_delivered("m1"))
        self.assertEqual(self.store.get("m1").delivered_at, ACCEPTED_AT)

    def test_capacity_evicts_oldest_resolved_message(self):
        small = MessageStore(capacity=3)
        for index in range(3):
            small.add(make(index))
            small.mark_delivered(f"m{index}")

        small.add(make(3))

        self.assertIsNone(small.get("m0"))
        self.assertIsNotNone(small.get("m1"))
        self.assertIsNotNone(small.get("m3"))

    def test_capacity_never_evicts_in_flight_message(self):
        small = MessageStore(capacity=1)
        original = make(1)
        small.add(original)

        with self.assertRaises(MessageStoreFullError):
            small.add(make(2))

        self.assertIs(small.get("m1"), original)
        self.assertIsNone(small.get("m2"))

    def test_capacity_must_retain_at_least_one_message(self):
        for invalid in (0, -1, True, 1.5):
            with self.subTest(invalid=invalid):
                with self.assertRaises(ValueError):
                    MessageStore(capacity=invalid)


if __name__ == "__main__":
    unittest.main()
