import unittest
from relay.registry import ClientRegistry, ClientSession, RegistryFullError

class FakeSession(ClientSession):
    def __init__(self):
        super().__init__()
        self.sent = []
    def send(self, msg):
        self.sent.append(msg)

class TestRegistry(unittest.TestCase):
    def setUp(self):
        self.reg = ClientRegistry()

    def test_assign_id_format(self):
        cid = self.reg.assign_id("Alice")
        name, _, digits = cid.partition("#")
        self.assertEqual(name, "Alice")
        self.assertEqual(len(digits), 4)
        self.assertTrue(digits.isdigit())

    def test_assign_id_sanitizes_name(self):
        cid = self.reg.assign_id("  Ali ce!<script> ")
        self.assertTrue(cid.startswith("Alice"))     # spaces/symbols stripped
        cid2 = self.reg.assign_id("")
        self.assertTrue(cid2.startswith("anon"))     # empty -> fallback

    def test_assign_id_unique(self):
        ids = {self.reg.assign_id("Bob") for _ in range(50)}
        self.assertEqual(len(ids), 50)

    def test_add_get_remove_ids(self):
        s = FakeSession()
        s.id = self.reg.assign_id("Cara")
        self.reg.add(s)
        self.assertIs(self.reg.get(s.id), s)
        self.assertEqual(self.reg.ids(), [s.id])
        self.reg.remove(s.id)
        self.assertIsNone(self.reg.get(s.id))
        self.assertEqual(self.reg.ids(), [])

    def test_add_without_id_raises(self):
        with self.assertRaises(ValueError):
            self.reg.add(FakeSession())

    def test_assign_id_suffix_exhaustion_raises(self):
        # Fill every 4-digit suffix for one name, then expect a clean error
        # instead of an infinite loop.
        reg = ClientRegistry()
        with reg._lock:
            for n in range(10000):
                reg._sessions[f"Full#{n:04d}"] = None
        with self.assertRaises(RuntimeError):
            reg.assign_id("Full")

    def test_protocol_roster_capacity_is_enforced(self):
        reg = ClientRegistry(max_clients=1)
        first = FakeSession()
        first.id = reg.assign_id("First")
        reg.add(first)

        with self.assertRaises(RegistryFullError):
            reg.assign_id("Second")

if __name__ == "__main__":
    unittest.main()
