"""
SentinelWall - Dynamic Block List Manager
Handles auto-blocking of IPs (from port scan / SYN flood / manual)
and expiry of temporary blocks. Backed by the BlockedIP DB table.
"""
import threading
from datetime import datetime, timedelta
from db.models import BlockedIP


def _utcnow():
    """Return a timezone-NAIVE UTC datetime.
    SQLAlchemy's DateTime column (without timezone=True) stores naive datetimes
    in SQLite. We must compare like-for-like: naive vs naive.
    """
    return datetime.utcnow()


class BlockManager:
    def __init__(self, session_factory):
        self._session_factory = session_factory
        self._cache: set[str] = set()
        self._lock = threading.Lock()
        self._load_cache()

    def _load_cache(self):
        db = self._session_factory()
        try:
            now = _utcnow()  # naive UTC — matches what SQLite stores
            rows = db.query(BlockedIP).all()
            with self._lock:
                self._cache = {
                    r.ip_address for r in rows
                    if r.expires_at is None or r.expires_at > now
                }
        finally:
            db.close()

    def is_blocked(self, ip: str) -> bool:
        with self._lock:
            return ip in self._cache

    def block_ip(self, ip: str, reason: str, duration_seconds: int | None, auto: bool = True):
        db = self._session_factory()
        try:
            expires_at = (
                _utcnow() + timedelta(seconds=duration_seconds)
                if duration_seconds else None
            )
            existing = db.query(BlockedIP).filter_by(ip_address=ip).first()
            if existing:
                existing.reason = reason
                existing.expires_at = expires_at
            else:
                db.add(BlockedIP(ip_address=ip, reason=reason,
                                  expires_at=expires_at, auto=auto))
            db.commit()
            with self._lock:
                self._cache.add(ip)
        finally:
            db.close()

    def unblock_ip(self, ip: str):
        db = self._session_factory()
        try:
            db.query(BlockedIP).filter_by(ip_address=ip).delete()
            db.commit()
            with self._lock:
                self._cache.discard(ip)
        finally:
            db.close()

    def purge_expired(self):
        db = self._session_factory()
        try:
            now = _utcnow()  # naive UTC — matches what SQLite stores
            expired = db.query(BlockedIP).filter(
                BlockedIP.expires_at.isnot(None), BlockedIP.expires_at <= now
            ).all()
            for row in expired:
                with self._lock:
                    self._cache.discard(row.ip_address)
                db.delete(row)
            db.commit()
        finally:
            db.close()
