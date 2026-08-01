"""Deterministic, loopback-only, one-shot fault injection.

This exists to demonstrate the *real* recipient-failure path, not to simulate
it. The injector never fabricates an error: it closes the recipient's transport
immediately before the delivery write, so the ordinary send-failure path in the
router produces the cleanup and the ``DM_OUTCOME/FAILED: DELIVERY_FAILED`` that
a genuine peer failure would.

Three properties are load-bearing.

**What counts.** Only the write that delivers a DM *to its recipient session*
counts. Not ``DM_OUTCOME/ACCEPTED`` back to the sender, not a forwarded
``DM_OUTCOME/READ``, not a heartbeat ``PING``, not a roster broadcast — all of
which are also writes to a client. Counting any of those makes the trigger fire
on something invisible, which would make the one deterministic demonstration
nondeterministic in the phase whose entire purpose is determinism. Bob's
ACK_READ of message 1 produces a write to Alice; if that consumed the count,
``--fail-delivery-on 2`` would fire on the wrong message.

**Check-and-disarm is atomic.** Two concurrent deliveries arriving at count
N-1 must not both observe the trigger. The decision and the disarm happen
together under this module's own lock, so the one-shot fires exactly once even
under concurrency, and a re-entrant path cannot fire it again.

**This lock is never held while ``Router._lock`` is.** The router's central
invariant is that no blocking or foreign work happens under the global lock,
and this hook is called from the routing path. ``should_fail()`` takes only
this lock, does no I/O, and returns immediately.
"""
from __future__ import annotations

import threading


class NoFaultInjector:
    """The default. Costs one predictable branch and does nothing else."""

    enabled = False

    def should_fail(self, connection_id: str) -> bool:
        return False

    def describe(self) -> str:
        return "disabled"


class OneShotDeliveryFailure:
    """Fail the ``trigger_on``-th otherwise-valid recipient delivery, once."""

    enabled = True

    def __init__(self, trigger_on: int) -> None:
        if not isinstance(trigger_on, int) or isinstance(trigger_on, bool):
            raise ValueError("trigger_on must be an integer")
        if trigger_on < 1:
            raise ValueError("trigger_on must be 1 or greater")
        self._trigger_on = trigger_on
        self._lock = threading.Lock()
        self._deliveries = 0
        self._armed = True
        self._fired_on: str | None = None

    @property
    def armed(self) -> bool:
        with self._lock:
            return self._armed

    @property
    def deliveries(self) -> int:
        with self._lock:
            return self._deliveries

    @property
    def fired_on(self) -> str | None:
        with self._lock:
            return self._fired_on

    def should_fail(self, connection_id: str) -> bool:
        """Count one valid delivery; report whether this one is the victim.

        Disarms in the same critical section that decides, so concurrent
        deliveries cannot both fire it and a re-entrant call cannot fire it
        twice. Performs no I/O and never blocks on anything but this lock.
        """
        with self._lock:
            if not self._armed:
                return False
            self._deliveries += 1
            if self._deliveries < self._trigger_on:
                return False
            self._armed = False          # disarm before the caller acts
            self._fired_on = connection_id
            return True

    def describe(self) -> str:
        with self._lock:
            state = "armed" if self._armed else "fired"
            return f"one-shot delivery failure on #{self._trigger_on} ({state})"
