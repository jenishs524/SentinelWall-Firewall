"""
SentinelWall - Database Models
SQLAlchemy ORM models for rules, logs, users, and blocked IPs.
"""
from sqlalchemy import (
    Column, Integer, String, Boolean, DateTime, Float, Text, ForeignKey
)
from sqlalchemy.orm import declarative_base
from datetime import datetime, timezone

Base = declarative_base()


def utcnow():
    return datetime.now(timezone.utc)


class TrafficLog(Base):
    """Every evaluated packet decision (allow/deny/log) is recorded here."""
    __tablename__ = "traffic_logs"

    id = Column(Integer, primary_key=True, autoincrement=True)
    timestamp = Column(DateTime, default=utcnow, index=True)
    src_ip = Column(String(45), index=True)
    dst_ip = Column(String(45), index=True)
    src_port = Column(Integer, nullable=True)
    dst_port = Column(Integer, nullable=True)
    protocol = Column(String(10))
    action = Column(String(20), index=True)      # allow / deny / rate_limited
    matched_rule_id = Column(Integer, nullable=True)
    matched_rule_name = Column(String(200), nullable=True)
    packet_size = Column(Integer, nullable=True)
    direction = Column(String(10), nullable=True)  # inbound / outbound


class SecurityEvent(Base):
    """IDS/IPS-style alerts: port scans, SYN floods, blocklist hits, DNS blocks."""
    __tablename__ = "security_events"

    id = Column(Integer, primary_key=True, autoincrement=True)
    timestamp = Column(DateTime, default=utcnow, index=True)
    event_type = Column(String(50), index=True)   # port_scan / syn_flood / dns_block / geoip_block
    src_ip = Column(String(45), index=True)
    severity = Column(String(20), default="medium")  # low / medium / high / critical
    description = Column(Text)
    auto_blocked = Column(Boolean, default=False)


class BlockedIP(Base):
    """Dynamically blocked IPs (from rate limiting / port scan / manual block)."""
    __tablename__ = "blocked_ips"

    id = Column(Integer, primary_key=True, autoincrement=True)
    ip_address = Column(String(45), unique=True, index=True)
    reason = Column(String(200))
    blocked_at = Column(DateTime, default=utcnow)
    expires_at = Column(DateTime, nullable=True)   # null = permanent
    auto = Column(Boolean, default=True)


class User(Base):
    """Dashboard/API users with role-based access."""
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, autoincrement=True)
    username = Column(String(50), unique=True, index=True)
    password_hash = Column(String(200))
    role = Column(String(20), default="viewer")   # admin / operator / viewer
    created_at = Column(DateTime, default=utcnow)


class RuleAuditLog(Base):
    """Tracks every rule change for accountability."""
    __tablename__ = "rule_audit_log"

    id = Column(Integer, primary_key=True, autoincrement=True)
    timestamp = Column(DateTime, default=utcnow)
    username = Column(String(50))
    action = Column(String(20))     # create / update / delete / enable / disable
    rule_id = Column(Integer)
    diff = Column(Text)
