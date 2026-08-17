"""
SentinelWall - Packet Engine
Ties together: NFQUEUE packet interception, connection tracking,
rule evaluation, rate limiting, port-scan detection, and logging.

This is the process that must run as root, bound to an nfqueue number
that nftables/iptables redirects traffic into (see scripts/setup_nftables.sh).
"""
import os
import sys
import time
import logging
import threading

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from scapy.all import IP, TCP, UDP, ICMP
from netfilterqueue import NetfilterQueue

from core.rule_engine import RuleEngine, PacketInfo
from core.connection_tracker import ConnectionTracker
from core.rate_limiter import RateLimiter
from core.port_scan_detector import PortScanDetector
from core.block_manager import BlockManager
from db.database import SessionLocal, init_db
from db.models import TrafficLog, SecurityEvent

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger("sentinelwall.engine")


def determine_direction(src_ip: str, lan_prefix: str = "192.168.1.") -> str:
    """Simple heuristic: traffic originating from the LAN subnet is outbound."""
    return "outbound" if src_ip.startswith(lan_prefix) else "inbound"


class PacketEngine:
    def __init__(self, settings: dict, rules_path: str):
        self.settings = settings
        fw = settings["firewall"]
        rl = settings["rate_limiting"]
        ps = settings["port_scan_detection"]

        self.rule_engine = RuleEngine(rules_path, default_policy=fw["default_policy"])
        self.conn_tracker = ConnectionTracker()
        self.rate_limiter = RateLimiter(
            max_connections_per_window=rl["max_connections_per_ip"],
            window_seconds=rl["rate_window_seconds"],
            syn_flood_threshold=rl["syn_flood_threshold"],
        ) if rl["enabled"] else None
        self.port_scan_detector = PortScanDetector(
            distinct_ports_threshold=ps["distinct_ports_threshold"],
            window_seconds=ps["window_seconds"],
        ) if ps["enabled"] else None
        self.block_manager = BlockManager(SessionLocal)

        self.nfqueue_num = fw["nfqueue_num"]
        self.ps_block_duration = ps.get("block_duration_seconds", 3600)

        self._running = False
        self._cleanup_thread = None

    # ---------- logging helpers ----------

    def _log_traffic(self, pkt: PacketInfo, action: str, rule_id, rule_name):
        db = SessionLocal()
        try:
            db.add(TrafficLog(
                src_ip=pkt.src_ip, dst_ip=pkt.dst_ip,
                src_port=pkt.src_port, dst_port=pkt.dst_port,
                protocol=pkt.proto, action=action,
                matched_rule_id=rule_id, matched_rule_name=rule_name,
                packet_size=pkt.size, direction=pkt.direction,
            ))
            db.commit()
        except Exception as e:
            logger.error(f"Failed to log traffic: {e}")
        finally:
            db.close()

    def _log_security_event(self, event_type: str, src_ip: str, description: str,
                             severity: str = "high", auto_blocked: bool = False):
        db = SessionLocal()
        try:
            db.add(SecurityEvent(
                event_type=event_type, src_ip=src_ip, severity=severity,
                description=description, auto_blocked=auto_blocked,
            ))
            db.commit()
        except Exception as e:
            logger.error(f"Failed to log security event: {e}")
        finally:
            db.close()
        logger.warning(f"[{event_type.upper()}] {src_ip} - {description}")

    # ---------- core packet handling ----------

    def _parse_packet(self, raw_pkt):
        """Extract a PacketInfo from a scapy-parsed IP packet. Returns None if unparseable."""
        if not raw_pkt.haslayer(IP):
            return None
        ip_layer = raw_pkt[IP]
        src_ip, dst_ip = ip_layer.src, ip_layer.dst
        size = len(raw_pkt)

        if raw_pkt.haslayer(TCP):
            proto = "tcp"
            sport, dport = raw_pkt[TCP].sport, raw_pkt[TCP].dport
            flags = str(raw_pkt[TCP].flags)
        elif raw_pkt.haslayer(UDP):
            proto = "udp"
            sport, dport = raw_pkt[UDP].sport, raw_pkt[UDP].dport
            flags = None
        elif raw_pkt.haslayer(ICMP):
            proto = "icmp"
            sport, dport = None, None
            flags = None
        else:
            return None, None

        direction = determine_direction(src_ip)
        conn_state = self.conn_tracker.get_state(src_ip, sport, dst_ip, dport, proto, flags)

        return PacketInfo(
            src_ip=src_ip, dst_ip=dst_ip, src_port=sport, dst_port=dport,
            proto=proto, direction=direction, conn_state=conn_state, size=size,
        ), flags

    def _process(self, nfq_packet):
        """Callback invoked by NetfilterQueue for every intercepted packet."""
        try:
            raw = IP(nfq_packet.get_payload())
        except Exception:
            nfq_packet.accept()
            return

        parsed = self._parse_packet(raw)
        if parsed is None or parsed[0] is None:
            nfq_packet.accept()
            return
        pkt, tcp_flags = parsed

        # 1. Dynamic block list (fastest check first)
        if self.block_manager.is_blocked(pkt.src_ip):
            nfq_packet.drop()
            return

        # 2. SYN flood detection
        if self.rate_limiter and pkt.proto == "tcp" and tcp_flags and "S" in tcp_flags and "A" not in tcp_flags:
            if self.rate_limiter.record_syn(pkt.src_ip):
                self.block_manager.block_ip(pkt.src_ip, "SYN flood detected", 3600)
                self._log_security_event("syn_flood", pkt.src_ip,
                                          "SYN flood threshold exceeded", "critical", True)
                nfq_packet.drop()
                return

        # 3. Port scan detection
        if self.port_scan_detector and pkt.dst_port and pkt.conn_state == "NEW":
            if self.port_scan_detector.record_and_check(pkt.src_ip, pkt.dst_port):
                self.block_manager.block_ip(pkt.src_ip, "Port scan detected", self.ps_block_duration)
                self._log_security_event("port_scan", pkt.src_ip,
                                          f"Touched >{self.port_scan_detector.threshold} ports "
                                          f"in {self.port_scan_detector.window}s", "high", True)
                nfq_packet.drop()
                return

        # 4. Rule engine evaluation
        decision = self.rule_engine.evaluate(pkt)

        # 5. Rate-limit action (per-rule, e.g. ICMP)
        if decision.action == "rate_limit":
            allowed = self.rate_limiter.allow_connection(pkt.src_ip) if self.rate_limiter else True
            final_action = "allow" if allowed else "deny"
        else:
            final_action = decision.action

        self._log_traffic(pkt, final_action, decision.rule_id, decision.rule_name)

        if final_action == "allow":
            nfq_packet.accept()
        else:
            nfq_packet.drop()

    # ---------- lifecycle ----------

    def _cleanup_loop(self):
        while self._running:
            time.sleep(30)
            self.conn_tracker.cleanup()
            if self.rate_limiter:
                self.rate_limiter.cleanup()
            if self.port_scan_detector:
                self.port_scan_detector.cleanup()
            self.block_manager.purge_expired()

    def start(self):
        init_db()
        self._running = True
        self._cleanup_thread = threading.Thread(target=self._cleanup_loop, daemon=True)
        self._cleanup_thread.start()

        nfqueue = NetfilterQueue()
        nfqueue.bind(self.nfqueue_num, self._process)
        logger.info(f"SentinelWall packet engine bound to NFQUEUE #{self.nfqueue_num}")
        try:
            nfqueue.run()
        except KeyboardInterrupt:
            pass
        finally:
            self._running = False
            nfqueue.unbind()
            logger.info("Packet engine stopped.")


if __name__ == "__main__":
    import yaml
    base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    with open(os.path.join(base_dir, "config", "settings.yaml")) as f:
        settings = yaml.safe_load(f)
    engine = PacketEngine(settings, os.path.join(base_dir, "config", "rules.yaml"))
    engine.start()
