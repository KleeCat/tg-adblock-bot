"""Small concurrency helpers: per-key locks and per-key FIFO execution on a shared thread pool."""
from __future__ import annotations

from collections import deque
from collections.abc import Callable, Hashable, Iterator
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import logging
import threading
import time
from typing import Any

LOG = logging.getLogger("tg-adblock")


class KeyedLocks:
    """One mutex per key. Entries are reference counted, so a lock is dropped only when nobody holds or awaits it."""

    def __init__(self) -> None:
        self._guard = threading.Lock()
        self._entries: dict[Hashable, list[Any]] = {}  # key -> [lock, refcount]

    @contextmanager
    def hold(self, key: Hashable) -> Iterator[None]:
        with self._guard:
            entry = self._entries.get(key)
            if entry is None:
                entry = [threading.Lock(), 0]
                self._entries[key] = entry
            entry[1] += 1
        try:
            with entry[0]:
                yield
        finally:
            with self._guard:
                entry[1] -= 1
                if entry[1] <= 0:
                    self._entries.pop(key, None)

    def is_busy(self, key: Hashable) -> bool:
        with self._guard:
            return key in self._entries

    def __len__(self) -> int:
        with self._guard:
            return len(self._entries)


class RecentValues:
    """Bounded key -> value memory. The oldest key is dropped first."""

    def __init__(self, max_entries: int) -> None:
        self._max_entries = max_entries
        self._guard = threading.Lock()
        self._values: dict[Hashable, Any] = {}

    def matches(self, key: Hashable, value: Any) -> bool:
        with self._guard:
            return key in self._values and self._values[key] == value

    def remember(self, key: Hashable, value: Any) -> None:
        with self._guard:
            self._values.pop(key, None)
            self._values[key] = value
            while len(self._values) > self._max_entries:
                self._values.pop(next(iter(self._values)))

    def forget(self, key: Hashable) -> None:
        with self._guard:
            self._values.pop(key, None)

    def get(self, key: Hashable) -> Any:
        with self._guard:
            return self._values.get(key)


class KeyedSerialExecutor:
    """Runs tasks of one key strictly in submission order, and different keys in parallel."""

    def __init__(self, max_workers: int, thread_name_prefix: str = "") -> None:
        self._pool = ThreadPoolExecutor(max_workers=max_workers, thread_name_prefix=thread_name_prefix)
        self._cond = threading.Condition()
        self._queues: dict[Hashable, deque[tuple[Callable[..., Any], tuple[Any, ...]]]] = {}
        self._closed = False

    def submit(self, key: Hashable, fn: Callable[..., Any], *args: Any) -> None:
        with self._cond:
            if self._closed:
                raise RuntimeError("executor is shut down")
            queue = self._queues.get(key)
            if queue is not None:
                queue.append((fn, args))
                return
            self._queues[key] = deque([(fn, args)])
            try:
                self._pool.submit(self._run_next, key)
            except BaseException:
                self._queues.pop(key, None)
                raise

    def _run_next(self, key: Hashable) -> None:
        # The queue stays registered while a task runs, so a later submit() of the same key only appends.
        while True:
            with self._cond:
                fn, args = self._queues[key].popleft()
            try:
                fn(*args)
            except Exception:
                LOG.exception("Unhandled error in queued task")
            with self._cond:
                if not self._queues[key]:
                    self._queues.pop(key, None)
                    self._cond.notify_all()
                    return
                if not self._closed:
                    # Yield the worker between tasks so one busy key cannot starve the others.
                    self._pool.submit(self._run_next, key)
                    return

    def has_pending(self, key: Hashable) -> bool:
        with self._cond:
            return key in self._queues

    def pending(self) -> int:
        """Number of keys that still have running or queued work."""
        with self._cond:
            return len(self._queues)

    def shutdown(self, timeout: float | None = None) -> bool:
        """Refuse new work and wait for accepted work. Returns False when the timeout expired first."""
        with self._cond:
            self._closed = True
            deadline = None if timeout is None else time.monotonic() + max(0.0, timeout)
            while self._queues:
                remaining = None if deadline is None else deadline - time.monotonic()
                if remaining is not None and remaining <= 0:
                    break
                self._cond.wait(remaining)
            drained = not self._queues
        self._pool.shutdown(wait=drained)
        return drained
