"""A tiny thread-safe rate limiter shared by worker threads."""

from __future__ import annotations

import threading
import time


class RateLimiter:
    """Allow at most ``rate`` acquisitions per second across all threads.

    ``rate`` of 0 or less disables limiting.
    """

    def __init__(self, rate: float, clock=time.monotonic, sleep=time.sleep):
        self.interval = 1.0 / rate if rate and rate > 0 else 0.0
        self._clock = clock
        self._sleep = sleep
        self._lock = threading.Lock()
        self._next = 0.0

    def acquire(self) -> None:
        if not self.interval:
            return
        with self._lock:
            now = self._clock()
            start = max(now, self._next)
            self._next = start + self.interval
        wait = start - now
        if wait > 0:
            self._sleep(wait)
