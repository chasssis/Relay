"""Thread-safe, bounded in-memory message history and outcome state."""
from __future__ import annotations

import threading
from collections import OrderedDict
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum


class MessageStatus(str, Enum):
    ACCEPTED = "ACCEPTED"
    DELIVERED = "DELIVERED"
    READ = "READ"
    FAILED = "FAILED"


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _as_utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        raise ValueError("message timestamps must be timezone-aware")
    return value.astimezone(timezone.utc)


@dataclass
class StoredMessage:
    id: str
    sender: str
    sender_connection_id: str
    recipient: str
    recipient_connection_id: str
    body: str
    reply_to: str | None
    status: MessageStatus = MessageStatus.ACCEPTED
    accepted_at: datetime = field(default_factory=_utc_now)
    delivered_at: datetime | None = None
    read_at: datetime | None = None
    failed_at: datetime | None = None
    failure_code: str | None = None
    failure_detail: str | None = None

    def __post_init__(self) -> None:
        try:
            self.status = MessageStatus(self.status)
        except ValueError as exc:
            raise ValueError("invalid message status") from exc
        self.accepted_at = _as_utc(self.accepted_at)
        if self.status is not MessageStatus.ACCEPTED or any((
            self.delivered_at,
            self.read_at,
            self.failed_at,
            self.failure_code,
            self.failure_detail,
        )):
            raise ValueError("new stored messages must start ACCEPTED")


class MessageStoreFullError(RuntimeError):
    """No resolved message can be evicted to admit another DM."""


class MessageStore:
    """Thread-safe bounded store with monotonic message outcomes."""

    def __init__(
        self,
        capacity: int = 10_000,
        *,
        clock: Callable[[], datetime] = _utc_now,
    ) -> None:
        if not isinstance(capacity, int) or isinstance(capacity, bool) or capacity < 1:
            raise ValueError("message store capacity must be a positive integer")
        self._messages: OrderedDict[str, StoredMessage] = OrderedDict()
        self._capacity = capacity
        self._clock = clock
        self._lock = threading.Lock()

    def add(self, message: StoredMessage) -> bool:
        """Retain a new accepted message without evicting an in-flight DM."""
        with self._lock:
            if message.id in self._messages:
                return False
            if len(self._messages) >= self._capacity:
                resolved_id = next((
                    msg_id for msg_id, stored in self._messages.items()
                    if stored.status is not MessageStatus.ACCEPTED
                ), None)
                if resolved_id is None:
                    raise MessageStoreFullError(
                        "message history is full of in-flight DMs"
                    )
                del self._messages[resolved_id]
            self._messages[message.id] = message
            return True

    def get(self, msg_id: str) -> StoredMessage | None:
        with self._lock:
            return self._messages.get(msg_id)

    def mark_delivered(self, msg_id: str) -> bool:
        """Record delivery and return whether DELIVERED should be emitted."""
        with self._lock:
            message = self._messages.get(msg_id)
            if message is None or message.status is not MessageStatus.ACCEPTED:
                return False
            message.delivered_at = self._transition_time(message.accepted_at)
            message.status = MessageStatus.DELIVERED
            return True

    def mark_read(self, msg_id: str) -> bool:
        """Record read once, inferring delivery if READ wins the race."""
        with self._lock:
            message = self._messages.get(msg_id)
            if message is None or message.status not in (
                MessageStatus.ACCEPTED,
                MessageStatus.DELIVERED,
            ):
                return False
            occurred_at = self._transition_time(
                message.accepted_at,
                message.delivered_at,
            )
            if message.delivered_at is None:
                message.delivered_at = occurred_at
            message.read_at = occurred_at
            message.status = MessageStatus.READ
            return True

    def mark_failed(self, msg_id: str, code: str, detail: str) -> bool:
        """Record a terminal failure only while the message is ACCEPTED."""
        with self._lock:
            message = self._messages.get(msg_id)
            if message is None or message.status is not MessageStatus.ACCEPTED:
                return False
            message.failed_at = self._transition_time(message.accepted_at)
            message.failure_code = code
            message.failure_detail = detail
            message.status = MessageStatus.FAILED
            return True

    def _transition_time(self, *previous: datetime | None) -> datetime:
        now = self._clock()
        if now.tzinfo is None:
            raise ValueError("message store clock must return timezone-aware values")
        now = now.astimezone(timezone.utc)
        earlier = [value.astimezone(timezone.utc) for value in previous if value]
        return max([now, *earlier])
