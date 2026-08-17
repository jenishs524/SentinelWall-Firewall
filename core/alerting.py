"""
Simple alerting helpers for SentinelWall.
Supports SMTP email and Slack webhook alerting. Configured via environment variables
or `config/settings.yaml` (environment overrides file settings).
"""
import os
import smtplib
import json
import logging
from email.message import EmailMessage

import requests

logger = logging.getLogger("sentinelwall.alerting")


def _get_env_or_default(key: str, default=None):
    return os.environ.get(key, default)


def send_email(subject: str, body: str, to_addrs: str | list[str]):
    smtp_server = _get_env_or_default("ALERT_SMTP_SERVER")
    if not smtp_server:
        logger.debug("SMTP not configured; skipping email alert")
        return
    smtp_port = int(_get_env_or_default("ALERT_SMTP_PORT", "25"))
    from_addr = _get_env_or_default("ALERT_SMTP_FROM", "sentinelwall@example.local")
    if isinstance(to_addrs, str):
        to_addrs = [a.strip() for a in to_addrs.split(",") if a.strip()]

    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = from_addr
    msg["To"] = ", ".join(to_addrs)
    msg.set_content(body)

    try:
        with smtplib.SMTP(smtp_server, smtp_port, timeout=10) as s:
            smtp_user = _get_env_or_default("ALERT_SMTP_USER")
            smtp_pass = _get_env_or_default("ALERT_SMTP_PASS")
            if smtp_user and smtp_pass:
                s.starttls()
                s.login(smtp_user, smtp_pass)
            s.send_message(msg)
            logger.info("Email alert sent to %s", to_addrs)
    except Exception as e:
        logger.exception("Failed to send alert email: %s", e)


def send_slack(message: str):
    webhook = _get_env_or_default("ALERT_SLACK_WEBHOOK")
    if not webhook:
        logger.debug("Slack webhook not configured; skipping slack alert")
        return
    try:
        resp = requests.post(webhook, json={"text": message}, timeout=5)
        resp.raise_for_status()
        logger.info("Slack alert posted")
    except Exception:
        logger.exception("Slack alert failed")


def notify_security_event(event_type: str, src_ip: str, severity: str, description: str):
    """Alert if severity is high or critical. Non-blocking and resilient."""
    severity_rank = {"low": 1, "medium": 2, "high": 3, "critical": 4}
    rank = severity_rank.get(severity.lower(), 2)
    if rank < 3:
        logger.debug("Security event %s from %s severity %s - no alert configured", event_type, src_ip, severity)
        return

    subj = f"[SentinelWall] {event_type} detected from {src_ip} (severity={severity})"
    body = f"Event: {event_type}\nSource: {src_ip}\nSeverity: {severity}\nDescription: {description}\n"

    # Email targets may be comma-separated in env
    email_targets = _get_env_or_default("ALERT_SMTP_TO")
    if email_targets:
        try:
            send_email(subj, body, email_targets)
        except Exception:
            logger.exception("Email notify failed")

    # Slack
    try:
        send_slack(f"{subj}\n{description}")
    except Exception:
        logger.exception("Slack notify failed")
