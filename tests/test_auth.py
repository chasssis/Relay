import json
import re
import tempfile
import threading
import unittest
from pathlib import Path

from relay.auth import (
    AUDIT_EVENTS,
    Authenticator,
    JsonAuditLog,
    PasswordStore,
    create_password_record,
    normalize_username,
)


class FakeClock:
    def __init__(self):
        self.now = 100.0

    def __call__(self):
        return self.now


class TestPasswordStore(unittest.TestCase):
    def test_correct_password_succeeds_and_other_values_fail(self):
        store = PasswordStore.from_passwords({
            "Alice": "correct horse battery staple",
        })
        self.assertTrue(store.verify("alice", "correct horse battery staple"))
        self.assertTrue(store.verify("ALICE", "correct horse battery staple"))
        self.assertFalse(store.verify("alice", "wrong password"))
        self.assertFalse(store.verify("unknown", "correct horse battery staple"))

    def test_record_contains_a_salt_and_hash_but_not_plaintext(self):
        password = "correct horse battery staple"
        record = create_password_record(password)
        serialized = json.dumps(record)
        self.assertEqual(record["algorithm"], "scrypt")
        self.assertNotIn(password, serialized)
        self.assertNotEqual(record["salt"], record["digest"])

    def test_file_loading_validates_structure(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "users.json"
            path.write_text(json.dumps({
                "version": 1,
                "users": {
                    "alice": create_password_record(
                        "correct horse battery staple"
                    )
                },
            }), encoding="utf-8")
            store = PasswordStore.from_file(path)
            self.assertTrue(
                store.verify("alice", "correct horse battery staple")
            )

    def test_username_policy_is_explicit(self):
        self.assertEqual(normalize_username("Alice_1"), "alice_1")
        for invalid in ("", "has space", "../alice", "x" * 33):
            with self.subTest(invalid=invalid):
                with self.assertRaises(ValueError):
                    normalize_username(invalid)

    def test_duplicate_casefolded_usernames_are_rejected(self):
        record = create_password_record("correct horse battery staple")
        with self.assertRaisesRegex(ValueError, "duplicate canonical"):
            PasswordStore({"Alice": record, "alice": record})
        with self.assertRaisesRegex(ValueError, "duplicate canonical"):
            PasswordStore.from_passwords({
                "Alice": "correct horse battery staple",
                "alice": "another correct password",
            })


class TestAuthenticator(unittest.TestCase):
    def setUp(self):
        self.clock = FakeClock()
        self.events = []
        self.authenticator = Authenticator(
            PasswordStore.from_passwords({
                "alice": "correct horse battery staple",
            }),
            max_failures=3,
            lockout_seconds=10,
            clock=self.clock,
            audit=lambda event, username, peer: self.events.append(
                (event, username, peer)
            ),
        )

    def test_success_is_canonical_and_audited_without_password(self):
        decision = self.authenticator.authenticate(
            "ALICE", "correct horse battery staple", "127.0.0.1:5000"
        )
        self.assertTrue(decision.ok)
        self.assertEqual(decision.username, "alice")
        self.assertEqual(
            self.events[-1],
            ("auth_success", "alice", "127.0.0.1:5000"),
        )
        self.assertNotIn("correct horse", repr(self.events))

    def test_repeated_failures_lock_then_expire(self):
        for _ in range(3):
            self.assertFalse(
                self.authenticator.authenticate("alice", "wrong password").ok
            )
        self.assertEqual(self.events[-1][0], "auth_lockout")
        self.assertFalse(
            self.authenticator.authenticate(
                "alice", "correct horse battery staple"
            ).ok
        )
        self.assertEqual(self.events[-1][0], "auth_locked")

        self.clock.now += 11
        self.assertTrue(
            self.authenticator.authenticate(
                "alice", "correct horse battery staple"
            ).ok
        )

    def test_unknown_and_invalid_users_receive_the_same_decision(self):
        unknown = self.authenticator.authenticate("bob", "wrong password")
        invalid = self.authenticator.authenticate("../bob", "wrong password")
        self.assertEqual(unknown.ok, invalid.ok)
        self.assertIsNone(unknown.username)
        self.assertIsNone(invalid.username)

    def test_concurrent_failures_do_not_lose_lockout_counts(self):
        barrier = threading.Barrier(3)

        def fail_login():
            barrier.wait()
            self.authenticator.authenticate("alice", "wrong password")

        threads = [threading.Thread(target=fail_login) for _ in range(3)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()

        decision = self.authenticator.authenticate(
            "alice", "correct horse battery staple"
        )
        self.assertFalse(decision.ok)
        self.assertEqual(self.events[-1][0], "auth_locked")

    def test_audit_callbacks_run_outside_authenticator_lock(self):
        holder = {}
        events = []

        def audit(event, username, peer):
            lock = holder["authenticator"]._lock
            acquired = lock.acquire(blocking=False)
            self.assertTrue(acquired, f"audit for {event} ran under auth lock")
            lock.release()
            events.append(event)

        authenticator = Authenticator(
            PasswordStore.from_passwords({
                "alice": "correct horse battery staple",
            }),
            max_failures=1,
            lockout_seconds=10,
            clock=self.clock,
            audit=audit,
        )
        holder["authenticator"] = authenticator

        authenticator.authenticate("alice", "wrong password")
        authenticator.authenticate("alice", "correct horse battery staple")
        self.clock.now += 11
        authenticator.authenticate("alice", "correct horse battery staple")

        self.assertEqual(events, ["auth_lockout", "auth_locked", "auth_success"])


class TestAuditEventCatalog(unittest.TestCase):
    """The catalog constant, the code, and the documentation must agree.

    A catalog nobody enforces is a comment. The first test pins the constant
    to what the Authenticator actually emits — each member is produced by a
    real authentication outcome, and nothing outside the catalog is ever
    emitted. The parity test is two-sided on purpose: one-sided parity (every
    code appears in the doc) is the vacuous-test shape this project has
    already caught, because a stale documented name can never fail it.
    """

    def test_the_authenticator_emits_exactly_the_catalogued_events(self):
        clock = FakeClock()
        events = []
        authenticator = Authenticator(
            PasswordStore.from_passwords({
                "alice": "correct horse battery staple",
            }),
            max_failures=2,
            lockout_seconds=10,
            clock=clock,
            audit=lambda event, username, peer: events.append(event),
        )

        authenticator.authenticate("alice", "correct horse battery staple")
        authenticator.authenticate("alice", "wrong password")
        authenticator.authenticate("alice", "wrong password")   # locks
        authenticator.authenticate("alice", "correct horse battery staple")

        self.assertEqual(
            events,
            ["auth_success", "auth_failure", "auth_lockout", "auth_locked"],
        )
        self.assertEqual(set(events), AUDIT_EVENTS)

    def test_audit_catalog_matches_security_documentation_both_ways(self):
        documentation = (
            Path(__file__).resolve().parents[1] / "docs" / "security.md"
        ).read_text(encoding="utf-8")
        header = "## Authentication audit events"
        self.assertIn(header, documentation,
                      "docs/security.md has no audit event catalog section")
        section = documentation.split(header, 1)[1].split("\n## ", 1)[0]

        for event in AUDIT_EVENTS:
            with self.subTest(direction="code->doc", event=event):
                self.assertIn(f"`{event}`", section)

        documented = set(re.findall(r"`(auth_[a-z_]+)`", section))
        self.assertEqual(
            documented, AUDIT_EVENTS,
            "the documented catalog names an event the code cannot emit",
        )


class TestJsonAuditLog(unittest.TestCase):
    def test_log_is_structured_and_excludes_credentials(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "security.jsonl"
            log = JsonAuditLog(path)
            log("auth_failure", "alice", "127.0.0.1:5000")
            record = json.loads(path.read_text(encoding="utf-8"))
            self.assertEqual(record["event"], "auth_failure")
            self.assertEqual(record["username"], "alice")
            self.assertEqual(record["peer"], "127.0.0.1:5000")
            self.assertNotIn("password", record)


if __name__ == "__main__":
    unittest.main()
