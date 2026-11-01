#!/usr/bin/env python3
"""cnapp_ratelimit.py — a token bucket for a provider's API quota (F11 of
docs/MULTICLOUD_ROADMAP.md).

A cloud's read quota is shared by everything holding that identity. Azure Resource
Graph allows about 15 queries per 5 seconds per user; spending it in a burst earns a 429,
and a scan that answers 429s with immediate retries spends the next window too. So each
client takes a token before each call, and waits for one when there is none.

Pacing is not the whole answer. A call that is throttled anyway is the collector's to
handle, and its rule is the charter's: a throttled read becomes a coverage gap, never a
PASS, and never a denied connection.

Pure: the clock and the sleep are injected, so a test drives it in fake time.
"""
from __future__ import annotations

import time
from typing import Callable


class TokenBucket:
    """``capacity`` tokens, refilled at ``rate`` per second. ``acquire`` takes one,
    sleeping until one is available. Thread-unsafe by design: one bucket per client,
    and a client is used by one collector at a time."""

    def __init__(self, capacity: float, rate: float, *,
                 clock: Callable[[], float] = time.monotonic,
                 sleep: Callable[[float], None] = time.sleep):
        if capacity < 1 or rate <= 0:
            raise ValueError("a bucket needs capacity >= 1 and a positive refill rate")
        self.capacity, self.rate = float(capacity), float(rate)
        self._clock, self._sleep = clock, sleep
        self._tokens, self._stamp = float(capacity), clock()

    def _refill(self) -> None:
        now = self._clock()
        self._tokens = min(self.capacity, self._tokens + (now - self._stamp) * self.rate)
        self._stamp = now

    def acquire(self) -> float:
        """Take one token; returns how long it waited (0 when one was ready)."""
        self._refill()
        waited = 0.0
        if self._tokens < 1:
            waited = (1 - self._tokens) / self.rate
            self._sleep(waited)
            self._refill()
        self._tokens -= 1
        return waited
