#!/usr/bin/env python3
"""
SentinelWall CLI - sentinelctl
Headless management tool for the firewall (no dashboard needed).

Usage:
  sentinelctl status
  sentinelctl rules list
  sentinelctl rules toggle <id>
  sentinelctl block <ip> [--reason TEXT] [--duration SECONDS]
  sentinelctl unblock <ip>
  sentinelctl logs traffic [--limit N] [--action allow|deny]
  sentinelctl logs events [--limit N]
"""
import os
import sys
import click
import yaml

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, BASE_DIR)

from db.database import SessionLocal, init_db
from db.models import TrafficLog, SecurityEvent, BlockedIP
from sqlalchemy import desc
from datetime import datetime, timedelta, timezone

RULES_PATH = os.path.join(BASE_DIR, "config", "rules.yaml")


@click.group()
def cli():
    """SentinelWall firewall management CLI."""
    init_db()


@cli.command()
def status():
    """Show a quick health/status summary."""
    db = SessionLocal()
    since = datetime.now(timezone.utc) - timedelta(hours=1)
    total = db.query(TrafficLog).filter(TrafficLog.timestamp >= since).count()
    denied = db.query(TrafficLog).filter(TrafficLog.timestamp >= since, TrafficLog.action == "deny").count()
    blocked_ips = db.query(BlockedIP).count()
    events = db.query(SecurityEvent).filter(SecurityEvent.timestamp >= since).count()
    db.close()

    click.echo("=== SentinelWall Status ===")
    click.echo(f"Packets evaluated (last hour): {total}")
    click.echo(f"Denied (last hour):            {denied}")
    click.echo(f"Currently blocked IPs:         {blocked_ips}")
    click.echo(f"Security events (last hour):   {events}")


@cli.group()
def rules():
    """Manage firewall rules."""
    pass


@rules.command("list")
def rules_list():
    with open(RULES_PATH) as f:
        data = yaml.safe_load(f)
    for r in data.get("rules", []):
        status_icon = "✅" if r.get("enabled", True) else "⛔"
        click.echo(f"{status_icon} [{r['id']:>3}] {r['name']:<45} action={r['action']:<12} proto={r.get('proto','any')}")


@rules.command("toggle")
@click.argument("rule_id", type=int)
def rules_toggle(rule_id):
    with open(RULES_PATH) as f:
        data = yaml.safe_load(f)
    found = False
    for r in data["rules"]:
        if r["id"] == rule_id:
            r["enabled"] = not r.get("enabled", True)
            found = True
            click.echo(f"Rule {rule_id} is now {'enabled' if r['enabled'] else 'disabled'}.")
    if not found:
        click.echo(f"Rule {rule_id} not found.", err=True)
        sys.exit(1)
    with open(RULES_PATH, "w") as f:
        yaml.safe_dump(data, f, sort_keys=False)


@cli.command()
@click.argument("ip")
@click.option("--reason", default="Manually blocked via CLI")
@click.option("--duration", type=int, default=None, help="Seconds until auto-unblock (omit for permanent)")
def block(ip, reason, duration):
    """Block an IP address."""
    db = SessionLocal()
    expires_at = (datetime.now(timezone.utc) + timedelta(seconds=duration)) if duration else None
    existing = db.query(BlockedIP).filter_by(ip_address=ip).first()
    if existing:
        existing.reason, existing.expires_at = reason, expires_at
    else:
        db.add(BlockedIP(ip_address=ip, reason=reason, expires_at=expires_at, auto=False))
    db.commit()
    db.close()
    click.echo(f"Blocked {ip}" + (f" for {duration}s" if duration else " permanently"))


@cli.command()
@click.argument("ip")
def unblock(ip):
    """Unblock an IP address."""
    db = SessionLocal()
    deleted = db.query(BlockedIP).filter_by(ip_address=ip).delete()
    db.commit()
    db.close()
    click.echo(f"Unblocked {ip}" if deleted else f"{ip} was not blocked.")


@cli.group()
def logs():
    """View traffic and security event logs."""
    pass


@logs.command("traffic")
@click.option("--limit", default=20)
@click.option("--action", type=click.Choice(["allow", "deny"]), default=None)
def logs_traffic(limit, action):
    db = SessionLocal()
    q = db.query(TrafficLog).order_by(desc(TrafficLog.timestamp))
    if action:
        q = q.filter(TrafficLog.action == action)
    for r in q.limit(limit).all():
        click.echo(f"{r.timestamp} {r.src_ip:<15} -> {r.dst_ip:<15}:{r.dst_port or '-':<6} "
                    f"[{r.protocol}] {r.action.upper():<6} ({r.matched_rule_name})")
    db.close()


@logs.command("events")
@click.option("--limit", default=20)
def logs_events(limit):
    db = SessionLocal()
    for e in db.query(SecurityEvent).order_by(desc(SecurityEvent.timestamp)).limit(limit).all():
        click.echo(f"{e.timestamp} [{e.severity.upper():<8}] {e.event_type:<12} {e.src_ip:<15} {e.description}")
    db.close()


if __name__ == "__main__":
    cli()
