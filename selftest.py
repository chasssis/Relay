"""Offline test runner with a thread-leak guard and an explicit skip count.

Two things this runner does that a bare ``unittest`` invocation does not.

**It fails the test that leaked a thread**, instead of letting the interpreter
die later with no attribution. A test that leaves a real thread running fails no
assertion and prints ``OK``; if that thread is parked in ``input()`` on stdin,
Python then aborts at shutdown with ``_enter_buffered_busy: could not acquire
lock for <_io.BufferedReader name='<stdin>'>`` and the process exits 139 while
the summary still says every test passed. That actually happened here. Worse,
leaks are timing-dependent: a leaked worker can pass nine runs and crash the
tenth, which reads as flake rather than as the defect it is. A leaked thread is
invisible to every other mechanism the suite has, so it gets its own.

**It reports skips as a first-class number.** A skipped test is a test that
cannot fail, which puts it in the same bucket as a vacuous assertion. Browser
tests silently skipped on CI for lack of Node while still contributing to a
green build; the fix for that is to make the count impossible to overlook.
"""
import sys
import threading
import time
import unittest

# A thread that is still unwinding is not a leak; a thread parked forever is.
# The only way to tell them apart is to wait, and this budget is spent solely
# when something is actually still alive - the common case returns on the first
# check - so it is set generously rather than tightly.
LEAK_SETTLE_SECONDS = 5.0


class ThreadLeakResult(unittest.TextTestResult):
    """Attribute a leaked thread to the test that leaked it."""

    def startTest(self, test):
        self._baseline = {t.ident for t in threading.enumerate()}
        super().startTest(test)

    def stopTest(self, test):
        super().stopTest(test)
        leaked = self._settle()
        if leaked:
            names = ", ".join(sorted(
                f"{t.name}{' (daemon)' if t.daemon else ''}" for t in leaked
            ))
            self.addFailure(test, (
                AssertionError,
                AssertionError(
                    f"test leaked {len(leaked)} thread(s): {names}. "
                    "A leaked thread fails no assertion and can abort the "
                    "interpreter at shutdown; join or stop it in the test."
                ),
                None,
            ))

    def _settle(self):
        """Return threads still alive after giving cleanup a chance to finish."""
        deadline = time.monotonic() + LEAK_SETTLE_SECONDS
        while True:
            leaked = [
                t for t in threading.enumerate()
                if t.ident not in self._baseline and t.is_alive()
            ]
            if not leaked or time.monotonic() >= deadline:
                return leaked
            time.sleep(0.02)


if __name__ == "__main__":
    suite = unittest.defaultTestLoader.discover("tests")
    result = unittest.TextTestRunner(
        verbosity=2, resultclass=ThreadLeakResult
    ).run(suite)
    print(
        f"\nsummary: {result.testsRun} run, {len(result.skipped)} skipped, "
        f"{len(result.failures)} failed, {len(result.errors)} errors"
    )
    for test, reason in result.skipped:
        print(f"  SKIPPED {test.id()}: {reason}")
    sys.exit(0 if result.wasSuccessful() else 1)
