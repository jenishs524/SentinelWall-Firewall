"""
SentinelWall - Port Scan Detector
Flags a source IP as scanning if it touches more than N distinct
destination ports within a sliding time window.
"""
import time
import threading
from collections import defaultdict
from core import alerting


class PortScanDetector:
    def __init__(self, distinct_ports_threshold: int, window_seconds: int):
        self.threshold = distinct_ports_threshold
        self.window = window_seconds
        # ip -> list of (timestamp, port)
        self._activity: dict[str, list[tuple[float, int]]] = defaultdict(list)
        self._lock = threading.Lock()

    def record_and_check(self, src_ip: str, dst_port: int) -> bool:
        """
        Record a (src_ip -> dst_port) touch. Returns True if this IP
        has now crossed the port-scan threshold within the window.
        """
        now = time.monotonic()
        with self._lock:
            entries = self._activity[src_ip]
            entries.append((now, dst_port))
            cutoff = now - self.window
            entries = [(t, p) for (t, p) in entries if t >= cutoff]
            self._activity[src_ip] = entries

            distinct_ports = {p for (_, p) in entries}
            triggered = len(distinct_ports) > self.threshold
            if triggered:
                try:
                    alerting.notify_security_event("port_scan", src_ip, "high",
                                                   f"Detected {len(distinct_ports)} distinct ports within {self.window}s")
                except Exception:
                    pass
            return triggered

    def cleanup(self, max_age_seconds: int = 600):
        now = time.monotonic()
        with self._lock:
            stale = [ip for ip, entries in self._activity.items()
                     if not entries or now - entries[-1][0] > max_age_seconds]
            for ip in stale:
                del self._activity[ip]
