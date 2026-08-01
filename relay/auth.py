"""Password authentication, login throttling, and security audit events."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
import secrets
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

USERNAME_RE = re.compile(r"^[A-Za-z0-9_-]{1,32}$")
MIN_PASSWORD_LENGTH = 8
MAX_PASSWORD_LENGTH = 128
_DEFAULT_N = 2**14
_DEFAULT_R = 8
_DEFAULT_P = 1
_DEFAULT_DKLEN = 32
_DUMMY_SALT = b"relay-auth-dummy"

AuditSink = Callable[[str, str, str | None], None]

# Every event name the Authenticator can hand to an audit sink. The catalog in
# docs/security.md and the observability audit mirror are validated against
# this set, and a behavioural test asserts the Authenticator can produce each
# member and nothing else.
AUDIT_EVENTS = frozenset({
    "auth_success",
    "auth_failure",
    "auth_lockout",
    "auth_locked",
})


def normalize_username(username: str) -> str:
    """Validate and canonicalize a username for lookup and display."""
    if not USERNAME_RE.fullmatch(username):
        raise ValueError(
            "username must be 1-32 letters, numbers, underscores, or hyphens"
        )
    return username.casefold()


def validate_new_password(password: str) -> None:
    """Enforce the password policy when provisioning an account."""
    if not MIN_PASSWORD_LENGTH <= len(password) <= MAX_PASSWORD_LENGTH:
        raise ValueError(
            f"password must be {MIN_PASSWORD_LENGTH}-{MAX_PASSWORD_LENGTH} characters"
        )


def create_password_record(password: str) -> dict[str, int | str]:
    """Create a JSON-safe salted scrypt record; never store plaintext."""
    validate_new_password(password)
    salt = secrets.token_bytes(16)
    digest = hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=_DEFAULT_N,
        r=_DEFAULT_R,
        p=_DEFAULT_P,
        dklen=_DEFAULT_DKLEN,
    )
    return {
        "algorithm": "scrypt",
        "salt": base64.b64encode(salt).decode("ascii"),
        "digest": base64.b64encode(digest).decode("ascii"),
        "n": _DEFAULT_N,
        "r": _DEFAULT_R,
        "p": _DEFAULT_P,
        "dklen": _DEFAULT_DKLEN,
    }


def _derive(password: str, record: dict[str, object]) -> bytes:
    if record.get("algorithm") != "scrypt":
        raise ValueError("unsupported password algorithm")
    try:
        salt = base64.b64decode(str(record["salt"]), validate=True)
        n = int(record["n"])
        r = int(record["r"])
        p = int(record["p"])
        dklen = int(record["dklen"])
    except (KeyError, TypeError, ValueError) as exc:
        raise ValueError("invalid password record") from exc
    if (
        n < 2**14
        or n > 2**20
        or n & (n - 1)
        or not 1 <= r <= 16
        or not 1 <= p <= 8
        or not 32 <= dklen <= 64
        or not 8 <= len(salt) <= 64
    ):
        raise ValueError("unsafe password record parameters")
    return hashlib.scrypt(
        password.encode("utf-8"), salt=salt, n=n, r=r, p=p, dklen=dklen
    )


class PasswordStore:
    """Immutable username-to-password-hash records loaded from JSON."""

    def __init__(self, records: dict[str, dict[str, object]]) -> None:
        self._records: dict[str, dict[str, object]] = {}
        for username, record in records.items():
            canonical = normalize_username(username)
            if canonical in self._records:
                raise ValueError(
                    f"duplicate canonical credential username: {canonical}"
                )
            self._records[canonical] = dict(record)
        self._dummy_record: dict[str, object] = {
            "algorithm": "scrypt",
            "salt": base64.b64encode(_DUMMY_SALT).decode("ascii"),
            "digest": base64.b64encode(b"\0" * _DEFAULT_DKLEN).decode("ascii"),
            "n": _DEFAULT_N,
            "r": _DEFAULT_R,
            "p": _DEFAULT_P,
            "dklen": _DEFAULT_DKLEN,
        }

    @classmethod
    def from_file(cls, path: str | Path) -> PasswordStore:
        source = Path(path)
        try:
            document = json.loads(source.read_text(encoding="utf-8"))
        except FileNotFoundError as exc:
            raise ValueError(f"credential file not found: {source}") from exc
        except (OSError, json.JSONDecodeError) as exc:
            raise ValueError(f"cannot read credential file {source}: {exc}") from exc
        if not isinstance(document, dict) or document.get("version") != 1:
            raise ValueError("credential file must have version 1")
        users = document.get("users")
        if not isinstance(users, dict) or not users:
            raise ValueError("credential file must contain at least one user")
        if not all(
            isinstance(username, str) and isinstance(record, dict)
            for username, record in users.items()
        ):
            raise ValueError("credential users must map usernames to records")
        store = cls(users)
        for record in store._records.values():
            _derive("credential-file-validation", record)
            try:
                digest = base64.b64decode(str(record["digest"]), validate=True)
                dklen = int(record["dklen"])
            except (KeyError, TypeError, ValueError) as exc:
                raise ValueError("invalid password digest") from exc
            if len(digest) != dklen:
                raise ValueError("password digest length does not match dklen")
        return store

    @classmethod
    def from_passwords(cls, passwords: dict[str, str]) -> PasswordStore:
        """Build an in-memory store for tests and controlled tooling."""
        return cls(
            {
                username: create_password_record(password)
                for username, password in passwords.items()
            }
        )

    def verify(self, username: str, password: str) -> bool:
        """Verify in constant time after a real or dummy scrypt derivation."""
        try:
            canonical = normalize_username(username)
        except ValueError:
            canonical = ""
        record = self._records.get(canonical, self._dummy_record)
        if not isinstance(password, str) or not 1 <= len(password) <= MAX_PASSWORD_LENGTH:
            password = "\0"
        try:
            actual = _derive(password, record)
            expected = base64.b64decode(str(record["digest"]), validate=True)
        except (ValueError, TypeError):
            return False
        return canonical in self._records and hmac.compare_digest(actual, expected)


@dataclass(frozen=True)
class AuthDecision:
    ok: bool
    username: str | None = None


class Authenticator:
    """Authenticate users and temporarily lock repeatedly failing accounts."""

    def __init__(
        self,
        store: PasswordStore,
        *,
        max_failures: int = 5,
        lockout_seconds: float = 30.0,
        clock: Callable[[], float] = time.monotonic,
        audit: AuditSink | None = None,
    ) -> None:
        if max_failures < 1 or lockout_seconds <= 0:
            raise ValueError("lockout policy must be positive")
        self._store = store
        self._max_failures = max_failures
        self._lockout_seconds = lockout_seconds
        self._clock = clock
        self._audit = audit or (lambda event, username, peer: None)
        self._failures: dict[str, tuple[int, float]] = {}
        self._lock = threading.Lock()

    def authenticate(
        self, username: str, password: str, peer: str | None = None
    ) -> AuthDecision:
        try:
            canonical = normalize_username(username)
        except ValueError:
            canonical = username.casefold()[:32]
        now = self._clock()
        with self._lock:
            _, locked_until = self._failures.get(canonical, (0, 0.0))
            locked = locked_until > now
            if locked_until and not locked:
                self._failures.pop(canonical, None)
        if locked:
            self._audit("auth_locked", canonical, peer)
            return AuthDecision(False)

        verified = self._store.verify(username, password)
        with self._lock:
            if verified:
                self._failures.pop(canonical, None)
                event = "auth_success"
                decision = AuthDecision(True, canonical)
            else:
                # Re-read after the expensive hash because other threads may
                # have updated this account while verification ran.
                count, current_lock = self._failures.get(canonical, (0, 0.0))
                now = self._clock()
                if current_lock > now:
                    event = "auth_locked"
                else:
                    count += 1
                    locked_until = (
                        now + self._lockout_seconds
                        if count >= self._max_failures
                        else 0.0
                    )
                    self._failures[canonical] = (count, locked_until)
                    event = "auth_lockout" if locked_until else "auth_failure"
                decision = AuthDecision(False)

        self._audit(event, canonical, peer)
        return decision


class JsonAuditLog:
    """Append authentication events without credentials or message bodies."""

    def __init__(self, path: str | Path) -> None:
        self._path = Path(path)
        self._lock = threading.Lock()

    def __call__(self, event: str, username: str, peer: str | None) -> None:
        record = {
            "timestamp_utc": datetime.now(timezone.utc).isoformat(),
            "event": event,
            "username": username,
            "peer": peer,
        }
        line = json.dumps(record, separators=(",", ":"))
        with self._lock:
            self._path.parent.mkdir(parents=True, exist_ok=True)
            with self._path.open("a", encoding="utf-8") as stream:
                stream.write(line + "\n")
