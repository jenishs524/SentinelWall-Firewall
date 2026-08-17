"""
SentinelWall - Rule Engine Tests
Run with: python3 -m pytest tests/test_rule_engine.py -v
"""
import os
import sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from core.rule_engine import RuleEngine, PacketInfo

RULES_PATH = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                           "config", "rules.yaml")


def make_engine():
    return RuleEngine(RULES_PATH, default_policy="deny")


def test_established_traffic_always_allowed():
    engine = make_engine()
    pkt = PacketInfo("8.8.8.8", "192.168.1.50", 443, 5000, "tcp", "inbound", conn_state="ESTABLISHED")
    assert engine.evaluate(pkt).action == "allow"


def test_ssh_allowed_from_admin_subnet():
    engine = make_engine()
    pkt = PacketInfo("192.168.1.5", "192.168.1.10", 51234, 22, "tcp", "inbound")
    assert engine.evaluate(pkt).action == "allow"


def test_ssh_denied_from_wan():
    engine = make_engine()
    pkt = PacketInfo("8.8.8.8", "192.168.1.10", 51234, 22, "tcp", "inbound")
    assert engine.evaluate(pkt).action == "deny"


def test_web_server_http_https_allowed():
    engine = make_engine()
    for port in (80, 443):
        pkt = PacketInfo("8.8.8.8", "192.168.1.10", 51234, port, "tcp", "inbound")
        assert engine.evaluate(pkt).action == "allow"


def test_malicious_ip_range_blocked_even_for_allowed_port():
    engine = make_engine()
    pkt = PacketInfo("203.0.113.99", "192.168.1.10", 1234, 80, "tcp", "inbound")
    assert engine.evaluate(pkt).action == "deny"


def test_default_deny_for_unmatched_traffic():
    engine = make_engine()
    pkt = PacketInfo("8.8.8.8", "192.168.1.99", 1234, 31337, "tcp", "inbound")
    d = engine.evaluate(pkt)
    assert d.action == "deny"
    assert d.rule_name == "Default deny (fail-safe)"


def test_lan_outbound_allowed():
    engine = make_engine()
    pkt = PacketInfo("192.168.1.50", "93.184.216.34", 5000, 443, "tcp", "outbound")
    assert engine.evaluate(pkt).action == "allow"


def test_icmp_hits_rate_limit_rule():
    engine = make_engine()
    pkt = PacketInfo("8.8.8.8", "192.168.1.10", None, None, "icmp", "inbound")
    assert engine.evaluate(pkt).action == "rate_limit"


def test_disabled_rules_are_skipped():
    engine = make_engine()
    # Rule 5 (torrent block) is enabled: false in rules.yaml
    pkt = PacketInfo("192.168.1.50", "8.8.8.8", 5000, 6881, "tcp", "outbound")
    d = engine.evaluate(pkt)
    assert d.rule_name != "Block torrent/P2P common ports"


def test_rule_reload_picks_up_file_changes(tmp_path):
    rules_file = tmp_path / "rules.yaml"
    rules_file.write_text("""
rules:
  - id: 1
    name: "test allow all"
    action: allow
    enabled: true
""")
    engine = RuleEngine(str(rules_file), default_policy="deny")
    pkt = PacketInfo("1.2.3.4", "5.6.7.8", 1111, 2222, "tcp", "inbound")
    assert engine.evaluate(pkt).action == "allow"

    rules_file.write_text("""
rules:
  - id: 1
    name: "test deny all"
    action: deny
    enabled: true
""")
    engine.reload()
    assert engine.evaluate(pkt).action == "deny"
