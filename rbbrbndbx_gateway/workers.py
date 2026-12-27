"""Concurrency for the gateway: one state lock that is let go while a downstream call runs, and one
FIFO worker per downstream server. See "Concurrency" in docs/gateway-poc.md."""

from __future__ import annotations

import sys
import threading
from collections import deque
from contextlib import contextmanager
from typing import Callable, Iterator


class StateLock:
    """A re-entrant lock its holder can let go of completely around slow work."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._owner: int | None = None
        self._depth = 0

    def __enter__(self) -> StateLock:
        self._lock.acquire()
        self._owner, self._depth = threading.get_ident(), self._depth + 1
        return self

    def __exit__(self, *exc: object) -> None:
        self._depth -= 1
        if not self._depth:
            self._owner = None
        self._lock.release()

    @contextmanager
    def released(self) -> Iterator[None]:
        """Let go at any depth, then take it back. A thread that does not hold it is unaffected."""
        me = threading.get_ident()
        if self._owner != me:  # only this thread could have written its own id here
            yield
            return
        depth, self._depth, self._owner = self._depth, 0, None
        for _ in range(depth):
            self._lock.release()
        try:
            yield
        finally:
            for _ in range(depth):
                self._lock.acquire()
            self._depth, self._owner = depth, me


class UnlockedAdapter:
    """Runs a door adapter without the state lock. The door has already checked and consumed the
    authorization in its own transaction, and stores the result after the lock is back."""

    def __init__(self, inner, lock: StateLock) -> None:
        self.inner, self._lock = inner, lock

    def execute(self, *args, **kwargs):
        with self._lock.released():
            return self.inner.execute(*args, **kwargs)


class Worker:
    """Runs jobs one at a time, in the order they were submitted."""

    def __init__(self, name: str) -> None:
        self._jobs: deque[tuple[str | None, Callable[[], None]]] = deque()
        self._wake = threading.Condition()
        self._closing = False
        self._thread = threading.Thread(target=self._run, name=f"gateway-{name}", daemon=True)
        self._thread.start()

    def submit(self, job: Callable[[], None], key: str | None = None, limit: int | None = None) -> bool:
        """Queue a job. False when `limit` jobs are already waiting."""
        with self._wake:
            if limit is not None and len(self._jobs) >= limit:
                return False
            self._jobs.append((key, job))
            self._wake.notify()
            return True

    def cancel(self, key: str) -> bool:
        """Drop a job that has not started."""
        with self._wake:
            for item in self._jobs:
                if item[0] == key:
                    self._jobs.remove(item)
                    return True
        return False

    def close(self) -> None:
        """Finish everything already queued, then stop."""
        with self._wake:
            self._closing = True
            self._wake.notify()
        self._thread.join()

    def _run(self) -> None:
        while True:
            with self._wake:
                while not self._jobs and not self._closing:
                    self._wake.wait()
                if not self._jobs:
                    return
                _, job = self._jobs.popleft()
            try:
                job()
            except Exception as exc:  # one bad job must not take the worker down
                print(f"gateway: job failed: {exc!r}", file=sys.stderr)
