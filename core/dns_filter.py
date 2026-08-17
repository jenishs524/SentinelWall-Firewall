"""
SentinelWall - DNS Filter
Sniffs DNS query packets and blocks resolution of domains on the blocklist.
Runs alongside the main packet engine using Scapy's sniff().
"""
import threading
from scapy.all import sniff, DNS, DNSQR, IP, UDP


class DNSFilter:
    def __init__(self, blocklist_path: str, on_block_callback=None):
        self.blocklist_path = blocklist_path
        self.blocklist: set[str] = set()
        self.on_block_callback = on_block_callback  # fn(src_ip, domain)
        self._lock = threading.Lock()
        self.load_blocklist()

    def load_blocklist(self):
        domains = set()
        try:
            with open(self.blocklist_path) as f:
                for line in f:
                    line = line.strip().lower()
                    if line and not line.startswith("#"):
                        domains.add(line)
        except FileNotFoundError:
            pass
        with self._lock:
            self.blocklist = domains

    def is_blocked(self, domain: str) -> bool:
        domain = domain.rstrip(".").lower()
        with self._lock:
            if domain in self.blocklist:
                return True
            # Also block subdomains of a blocked domain
            parts = domain.split(".")
            for i in range(len(parts) - 1):
                candidate = ".".join(parts[i:])
                if candidate in self.blocklist:
                    return True
        return False

    def _handle_packet(self, pkt):
        if pkt.haslayer(DNSQR) and pkt.haslayer(IP):
            try:
                qname = pkt[DNSQR].qname.decode(errors="ignore")
            except Exception:
                return
            if self.is_blocked(qname):
                src_ip = pkt[IP].src
                if self.on_block_callback:
                    self.on_block_callback(src_ip, qname)

    def start_sniffing(self, iface: str | None = None):
        """
        Blocking call — run in its own thread. Passive monitoring mode:
        logs/alerts on blocked-domain lookups. For active blocking, pair
        this with an nftables rule redirecting DNS through a local
        resolver that consults `is_blocked()` before resolving (see
        scripts/setup_nftables.sh for the redirect rule).
        """
        sniff(filter="udp port 53", prn=self._handle_packet, store=False, iface=iface)
