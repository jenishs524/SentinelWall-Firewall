"""
SentinelWall - Rule Engine
Loads rules from YAML, matches packets against them in priority order,
and returns a decision (allow / deny / log / rate_limit).
"""
import ipaddress
import yaml
import threading
from dataclasses import dataclass, field


@dataclass
class PacketInfo:
    src_ip: str
    dst_ip: str
    src_port: int | None
    dst_port: int | None
    proto: str                      # tcp / udp / icmp
    direction: str                  # inbound / outbound
    conn_state: str = "NEW"         # NEW / ESTABLISHED / RELATED / CLOSED
    size: int = 0


@dataclass
class Decision:
    action: str                     # allow / deny / log / rate_limit
    rule_id: int | None = None
    rule_name: str | None = None


def _ip_in_network(ip: str, network_str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False

    networks = network_str if isinstance(network_str, list) else [network_str]
    for net in networks:
        if net == "any":
            return True
        try:
            if addr in ipaddress.ip_network(net, strict=False):
                return True
        except ValueError:
            if ip == net:  # exact IP match fallback
                return True
    return False


def _port_matches(port: int | None, rule_port) -> bool:
    if rule_port is None:
        return True
    if port is None:
        return False
    ports = rule_port if isinstance(rule_port, list) else [rule_port]
    return port in ports


class Rule:
    def __init__(self, raw: dict):
        self.id = raw.get("id")
        self.name = raw.get("name", f"rule-{self.id}")
        self.enabled = raw.get("enabled", True)
        self.src = raw.get("src", "any")
        self.dst = raw.get("dst", "any")
        self.port = raw.get("port")            # applies to dst_port
        self.proto = raw.get("proto", "any")
        self.direction = raw.get("direction")   # None = both directions
        self.state = raw.get("state")           # list of conn states, or None
        self.action = raw.get("action", "deny")
        self.max_rate = raw.get("max_rate")      # e.g. "10/sec", used by rate_limit action

    def matches(self, pkt: PacketInfo) -> bool:
        if self.proto != "any" and self.proto != pkt.proto:
            return False
        if self.direction and self.direction != pkt.direction:
            return False
        if self.state and pkt.conn_state not in self.state:
            return False
        if self.src != "any" and not _ip_in_network(pkt.src_ip, self.src):
            return False
        if self.dst != "any" and not _ip_in_network(pkt.dst_ip, self.dst):
            return False
        if self.port is not None and not _port_matches(pkt.dst_port, self.port):
            return False
        return True


class RuleEngine:
    def __init__(self, rules_path: str, default_policy: str = "deny"):
        self.rules_path = rules_path
        self.default_policy = default_policy
        self.rules: list[Rule] = []
        self._lock = threading.RLock()
        self.reload()

    def reload(self):
        with open(self.rules_path) as f:
            data = yaml.safe_load(f) or {}
        raw_rules = data.get("rules", [])
        with self._lock:
            self.rules = [Rule(r) for r in raw_rules if r.get("enabled", True)]

    def evaluate(self, pkt: PacketInfo) -> Decision:
        with self._lock:
            for rule in self.rules:
                if rule.matches(pkt):
                    return Decision(action=rule.action, rule_id=rule.id, rule_name=rule.name)
        return Decision(action=self.default_policy, rule_id=None, rule_name="default_policy")
