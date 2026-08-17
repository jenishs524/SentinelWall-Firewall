"""
SentinelWall - Token Bucket Rate Limiter
Protects against connection floods and basic DDoS patterns per source IP.
"""
import time
import threading
from collections import defaultdict
from core import alerting


class TokenBucket:
    __slots__ = ("capacity", "tokens", "refill_rate", "last_refill")

    def __init__(self, capacity: int, refill_rate: float):
        self.capacity = capacity
        self.tokens = capacity
        self.refill_rate = refill_rate  # tokens per second
        self.last_refill = time.monotonic()

    def consume(self, amount: int = 1) -> bool:
        now = time.monotonic()
        elapsed = now - self.last_refill
        self.tokens = min(self.capacity, self.tokens + elapsed * self.refill_rate)
        self.last_refill = now
        if self.tokens >= amount:
            self.tokens -= amount
            return True
        return False


class RateLimiter:
    """
    Per-source-IP rate limiting using token buckets.
    Also tracks SYN packet rate for basic SYN-flood detection.
    """

    def __init__(self, max_connections_per_window: int, window_seconds: int,
                 syn_flood_threshold: int):
        self.max_conn = max_connections_per_window
        self.window = window_seconds
        self.syn_threshold = syn_flood_threshold

        self._buckets: dict[str, TokenBucket] = {}
        self._syn_counts: dict[str, list[float]] = defaultdict(list)
        self._lock = threading.Lock()

    def _get_bucket(self, ip: str) -> TokenBucket:
        if ip not in self._buckets:
            refill_rate = self.max_conn / self.window
            self._buckets[ip] = TokenBucket(self.max_conn, refill_rate)
        return self._buckets[ip]

    def allow_connection(self, ip: str) -> bool:
        with self._lock:
            bucket = self._get_bucket(ip)
            return bucket.consume(1)

    def record_syn(self, ip: str) -> bool:
        """Returns True if this IP is now flooding SYN packets (should be blocked)."""
        now = time.monotonic()
        with self._lock:
            timestamps = self._syn_counts[ip]
            timestamps.append(now)
            # Keep only timestamps within the last 1 second
            cutoff = now - 1.0
            self._syn_counts[ip] = [t for t in timestamps if t >= cutoff]
            triggered = len(self._syn_counts[ip]) > self.syn_threshold
            if triggered:
                try:
                    alerting.notify_security_event("syn_flood", ip, "high",
                                                   f"SYN packets/s: {len(self._syn_counts[ip])}")
                except Exception:
                    pass
            return triggered

    def cleanup(self, max_age_seconds: int = 300):
        """Periodically evict stale entries to bound memory usage."""
        now = time.monotonic()
        with self._lock:
            stale = [ip for ip, b in self._buckets.items()
                     if now - b.last_refill > max_age_seconds]
            for ip in stale:
                del self._buckets[ip]
