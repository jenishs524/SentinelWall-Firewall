"""
SentinelWall - Stateful Connection Tracker
Mimics conntrack: tracks TCP/UDP flows so ESTABLISHED/RELATED traffic
can be fast-pathed through the rule engine.
"""
import time
import threading

NEW = "NEW"
ESTABLISHED = "ESTABLISHED"
RELATED = "RELATED"
CLOSED = "CLOSED"

TCP_TIMEOUT = 3600          # seconds for an established TCP flow
UDP_TIMEOUT = 120           # UDP is connectionless; shorter idle timeout
DEFAULT_TIMEOUT = 60


class Connection:
    __slots__ = ("key", "state", "last_seen", "proto")

    def __init__(self, key, proto):
        self.key = key
        self.proto = proto
        self.state = NEW
        self.last_seen = time.monotonic()


class ConnectionTracker:
    """
    Flow key: (src_ip, src_port, dst_ip, dst_port, proto)
    We track both directions under a canonical (sorted) key so that
    reply traffic is recognized as ESTABLISHED, not NEW.
    """

    def __init__(self):
        self._table: dict[tuple, Connection] = {}
        self._lock = threading.Lock()

    @staticmethod
    def _canonical_key(src_ip, src_port, dst_ip, dst_port, proto):
        a = (src_ip, src_port)
        b = (dst_ip, dst_port)
        # Canonicalize so both directions map to the same flow entry
        if a > b:
            a, b = b, a
        return (a[0], a[1], b[0], b[1], proto)

    def get_state(self, src_ip, src_port, dst_ip, dst_port, proto, tcp_flags=None) -> str:
        key = self._canonical_key(src_ip, src_port, dst_ip, dst_port, proto)
        with self._lock:
            conn = self._table.get(key)
            now = time.monotonic()

            if conn is None:
                conn = Connection(key, proto)
                conn.state = NEW
                self._table[key] = conn
                return NEW

            conn.last_seen = now

            if proto == "tcp" and tcp_flags:
                if "F" in tcp_flags or "R" in tcp_flags:
                    conn.state = CLOSED
                elif conn.state == NEW and "A" in tcp_flags:
                    conn.state = ESTABLISHED
            elif conn.state == NEW:
                conn.state = ESTABLISHED

            return conn.state

    def cleanup(self):
        """Evict expired flows. Call periodically (e.g. every 30s) from a background thread."""
        now = time.monotonic()
        with self._lock:
            expired = []
            for key, conn in self._table.items():
                timeout = TCP_TIMEOUT if conn.proto == "tcp" else (
                    UDP_TIMEOUT if conn.proto == "udp" else DEFAULT_TIMEOUT)
                if conn.state == CLOSED or (now - conn.last_seen) > timeout:
                    expired.append(key)
            for key in expired:
                del self._table[key]

    def active_count(self) -> int:
        with self._lock:
            return len(self._table)
