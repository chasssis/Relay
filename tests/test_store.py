import unittest
from relay.store import MessageStore, StoredMessage

def make(i):
    return StoredMessage(id=f"m{i}", sender="A#1", recipient="B#2",
                         body="hi", reply_to=None)

class TestStore(unittest.TestCase):
    def setUp(self):
        self.store = MessageStore()

    def test_add_get(self):
        m = make(1)
        self.store.add(m)
        self.assertIs(self.store.get("m1"), m)
        self.assertIsNone(self.store.get("nope"))

    def test_mark_delivered_and_read(self):
        self.store.add(make(1))
        self.assertTrue(self.store.mark_delivered("m1"))
        self.assertTrue(self.store.mark_read("m1"))
        m = self.store.get("m1")
        self.assertTrue(m.delivered and m.read)
        self.assertFalse(self.store.mark_read("ghost"))

    def test_capacity_evicts_oldest(self):
        small = MessageStore(capacity=3)
        for i in range(5):
            small.add(make(i))
        self.assertIsNone(small.get("m0"))
        self.assertIsNone(small.get("m1"))
        self.assertIsNotNone(small.get("m4"))

    def test_capacity_must_retain_at_least_one_message(self):
        for invalid in (0, -1, True, 1.5):
            with self.subTest(invalid=invalid):
                with self.assertRaises(ValueError):
                    MessageStore(capacity=invalid)

if __name__ == "__main__":
    unittest.main()
