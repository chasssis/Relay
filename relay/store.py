"""In-memory message history.

Needed for two features: receipt correlation (ACKs reference a message
id) and replies (a reply quotes the original body). Bounded so a
long-running server can't grow without limit.
"""
import threading
from collections import OrderedDict
from dataclasses import dataclass


@dataclass
class StoredMessage:
    id: str
    sender: str
    recipient: str
    body: str
    reply_to: str | None
    delivered: bool = False
    read: bool = False


class MessageStore:
    """Thread-safe bounded store, evicts oldest at capacity."""

    def __init__(self, capacity: int = 10_000) -> None:
        if not isinstance(capacity, int) or isinstance(capacity, bool) or capacity < 1:
            raise ValueError("message store capacity must be a positive integer")
        self._messages: OrderedDict[str, StoredMessage] = OrderedDict()
        self._capacity = capacity
        self._lock = threading.Lock()

    def add(self, m: StoredMessage) -> None:
        with self._lock:
            self._messages[m.id] = m
            while len(self._messages) > self._capacity:
                self._messages.popitem(last=False)   # drop oldest

    def get(self, msg_id: str) -> StoredMessage | None:
        with self._lock:
            return self._messages.get(msg_id)

    def mark_delivered(self, msg_id: str) -> bool:
        return self._mark(msg_id, "delivered")

    def mark_read(self, msg_id: str) -> bool:
        return self._mark(msg_id, "read")

    def _mark(self, msg_id: str, attr: str) -> bool:
        with self._lock:
            m = self._messages.get(msg_id)
            if m is None:
                return False
            setattr(m, attr, True)
            return True
