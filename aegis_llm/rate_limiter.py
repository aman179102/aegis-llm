"""Thread-safe per-tenant sliding-window RPM rate limiter."""

from __future__ import annotations

import math
import threading
import time
from collections import defaultdict, deque
from collections.abc import Callable
from dataclasses import dataclass


@dataclass(frozen=True)
class RateLimitDecision:
    """Result of evaluating a tenant request against the sliding-window limit."""

    allowed: bool
    limit: int
    remaining: int
    retry_after_s: int


class SlidingWindowRateLimiter:
    """In-memory per-tenant sliding-window requests-per-minute (RPM) limiter."""

    def __init__(
        self,
        rpm_limit: int = 60,
        window_seconds: float = 60.0,
        time_fn: Callable[[], float] = time.monotonic,
    ) -> None:
        self.rpm_limit = rpm_limit
        self.window_seconds = window_seconds
        self._time_fn = time_fn
        self._lock = threading.Lock()
        self._windows: dict[str, deque[float]] = defaultdict(deque)

    def check_and_record(self, tenant: str) -> RateLimitDecision:
        """Check whether `tenant` is within its RPM quota and record the attempt if allowed."""
        if self.rpm_limit <= 0:
            return RateLimitDecision(allowed=True, limit=0, remaining=0, retry_after_s=0)

        now = self._time_fn()
        cutoff = now - self.window_seconds

        with self._lock:
            timestamps = self._windows[tenant]
            while timestamps and timestamps[0] <= cutoff:
                timestamps.popleft()

            if len(timestamps) >= self.rpm_limit:
                oldest = timestamps[0]
                retry_after_s = max(1, math.ceil(self.window_seconds - (now - oldest)))
                return RateLimitDecision(
                    allowed=False,
                    limit=self.rpm_limit,
                    remaining=0,
                    retry_after_s=retry_after_s,
                )

            timestamps.append(now)
            remaining = max(0, self.rpm_limit - len(timestamps))
            return RateLimitDecision(
                allowed=True,
                limit=self.rpm_limit,
                remaining=remaining,
                retry_after_s=0,
            )
