"""
Traffic capture and flow feature extraction.
Supports live capture (scapy/pcap) and offline PCAP replay.
Falls back to simulated flows for lab/demo environments.
"""
import os, time, logging, threading, random
from collections import defaultdict
from typing import Dict, Callable, Optional
import ipaddress

log = logging.getLogger(__name__)

# Flow key: (src_ip, dst_ip, src_port, dst_port, protocol)
FlowKey = tuple


class FlowRecord:
    """Accumulates packets into a flow-level feature vector."""

    def __init__(self, key: FlowKey):
        self.key = key
        self.start_time = time.time()
        self.last_time = self.start_time
        self.src_bytes = 0
        self.dst_bytes = 0
        self.packet_count = 0
        self.syn_count = 0
        self.ack_count = 0
        self.rst_count = 0
        self.fin_count = 0
        self.wrong_fragment = 0

    def update(self, pkt_len: int, direction: int, flags: int = 0):
        """direction: 1=forward (src→dst), -1=reverse"""
        now = time.time()
        self.last_time = now
        self.packet_count += 1
        if direction == 1:
            self.src_bytes += pkt_len
        else:
            self.dst_bytes += pkt_len
        # TCP flags bitmask: SYN=0x02, ACK=0x10, RST=0x04, FIN=0x01
        self.syn_count += int(bool(flags & 0x02))
        self.ack_count += int(bool(flags & 0x10))
        self.rst_count += int(bool(flags & 0x04))
        self.fin_count += int(bool(flags & 0x01))

    def to_feature_dict(self) -> Dict:
        duration = max(self.last_time - self.start_time, 0.001)
        src_ip, dst_ip, src_port, dst_port, proto = self.key
        serror_rate = self.syn_count / max(self.packet_count, 1)
        rerror_rate = self.rst_count / max(self.packet_count, 1)
        return {
            "src_ip": src_ip,
            "dst_ip": dst_ip,
            "src_port": src_port,
            "dst_port": dst_port,
            "protocol": proto,
            "duration": round(duration, 3),
            "protocol_type": proto.lower() if isinstance(proto, str) else "tcp",
            "service": _port_to_service(dst_port),
            "flag": _flags_to_nsl(self.syn_count, self.ack_count,
                                   self.rst_count, self.fin_count),
            "src_bytes": self.src_bytes,
            "dst_bytes": self.dst_bytes,
            "land": int(src_ip == dst_ip),
            "wrong_fragment": self.wrong_fragment,
            "count": self.packet_count,
            "srv_count": self.packet_count,
            "serror_rate": round(serror_rate, 3),
            "srv_serror_rate": round(serror_rate, 3),
            "rerror_rate": round(rerror_rate, 3),
            "srv_rerror_rate": round(rerror_rate, 3),
            "same_srv_rate": 0.9,
            "diff_srv_rate": 0.1,
            "dst_host_count": min(self.packet_count, 255),
            "dst_host_srv_count": min(self.packet_count, 255),
            "dst_host_same_srv_rate": 0.9,
            "dst_host_diff_srv_rate": 0.1,
            "dst_host_same_src_port_rate": 0.5,
            "dst_host_srv_diff_host_rate": 0.1,
            "dst_host_serror_rate": round(serror_rate, 3),
            "dst_host_srv_serror_rate": round(serror_rate, 3),
            "dst_host_rerror_rate": round(rerror_rate, 3),
            "dst_host_srv_rerror_rate": round(rerror_rate, 3),
        }


def _port_to_service(port: int) -> str:
    mapping = {
        21:"ftp", 22:"ssh", 23:"telnet", 25:"smtp", 53:"domain",
        80:"http", 110:"pop_3", 143:"imap4", 443:"http_443",
        445:"netbios_ssn", 3306:"other", 3389:"other",
    }
    return mapping.get(port, "other")


def _flags_to_nsl(syn, ack, rst, fin) -> str:
    if syn and not ack and not rst:
        return "S0"
    if syn and ack and not rst:
        return "SF"
    if rst:
        return "REJ"
    if fin:
        return "SF"
    return "OTH"


class TrafficCapture:
    """
    Live packet capture wrapper.
    Tries scapy; falls back to simulation if unavailable.
    """

    def __init__(self, iface: str = None, callback: Callable[[Dict], None] = None,
                 flow_timeout: float = 30.0):
        self.iface = iface
        self.callback = callback
        self.flow_timeout = flow_timeout
        self.flows: Dict[FlowKey, FlowRecord] = {}
        self._lock = threading.Lock()
        self._running = False
        self._thread: Optional[threading.Thread] = None

    def start(self):
        self._running = True
        try:
            from scapy.all import sniff, IP, TCP, UDP
            self._thread = threading.Thread(target=self._capture_live, daemon=True)
            log.info(f"Starting live capture on {self.iface or 'default'}")
        except ImportError:
            log.warning("Scapy not available; starting traffic simulator.")
            self._thread = threading.Thread(target=self._simulate, daemon=True)
        self._thread.start()
        # Flow expiry thread
        threading.Thread(target=self._expire_flows, daemon=True).start()

    def stop(self):
        self._running = False

    def _capture_live(self):
        from scapy.all import sniff, IP, TCP, UDP

        def pkt_handler(pkt):
            if not IP in pkt:
                return
            ip = pkt[IP]
            proto = "tcp" if TCP in pkt else ("udp" if UDP in pkt else "other")
            src_port = pkt[TCP].sport if TCP in pkt else (pkt[UDP].sport if UDP in pkt else 0)
            dst_port = pkt[TCP].dport if TCP in pkt else (pkt[UDP].dport if UDP in pkt else 0)
            flags = pkt[TCP].flags if TCP in pkt else 0
            key = (ip.src, ip.dst, src_port, dst_port, proto)
            with self._lock:
                if key not in self.flows:
                    self.flows[key] = FlowRecord(key)
                self.flows[key].update(len(pkt), 1, int(flags))

        sniff(iface=self.iface, prn=pkt_handler, store=False,
              stop_filter=lambda _: not self._running)

    def _simulate(self):
        """Generate synthetic normal and attack flows for demo/testing."""
        attack_types = ["dos_flood", "port_scan", "brute_force", "normal"]
        weights = [0.1, 0.1, 0.05, 0.75]
        ip_pool = [f"192.168.1.{i}" for i in range(2, 20)]

        while self._running:
            atype = random.choices(attack_types, weights=weights)[0]
            src = random.choice(ip_pool)
            dst = random.choice(ip_pool)
            while dst == src:
                dst = random.choice(ip_pool)

            flow = _generate_synthetic_flow(src, dst, atype)
            if self.callback:
                self.callback(flow)
            time.sleep(random.uniform(0.05, 0.3))

    def _expire_flows(self):
        while self._running:
            time.sleep(5)
            now = time.time()
            with self._lock:
                expired = [k for k, v in self.flows.items()
                           if now - v.last_time > self.flow_timeout]
                for k in expired:
                    flow = self.flows.pop(k)
                    if self.callback:
                        self.callback(flow.to_feature_dict())


def _generate_synthetic_flow(src_ip: str, dst_ip: str, attack_type: str) -> Dict:
    """Create a realistic synthetic flow feature dict."""
    base = {
        "src_ip": src_ip, "dst_ip": dst_ip,
        "protocol_type": "tcp", "service": "http", "flag": "SF",
        "land": 0, "wrong_fragment": 0, "urgent": 0, "hot": 0,
        "num_failed_logins": 0, "logged_in": 1, "num_compromised": 0,
        "root_shell": 0, "su_attempted": 0, "num_root": 0,
        "num_file_creations": 0, "num_shells": 0, "num_access_files": 0,
        "num_outbound_cmds": 0, "is_host_login": 0, "is_guest_login": 0,
        "same_srv_rate": 0.9, "diff_srv_rate": 0.1,
        "srv_diff_host_rate": 0.05,
    }

    if attack_type == "normal":
        base.update({
            "duration": random.uniform(0, 10),
            "src_bytes": random.randint(100, 5000),
            "dst_bytes": random.randint(100, 10000),
            "count": random.randint(1, 50),
            "srv_count": random.randint(1, 50),
            "serror_rate": 0.0, "srv_serror_rate": 0.0,
            "rerror_rate": 0.0, "srv_rerror_rate": 0.0,
            "dst_host_count": random.randint(1, 50),
            "dst_host_srv_count": random.randint(1, 50),
            "dst_host_same_srv_rate": 0.9,
            "dst_host_diff_srv_rate": 0.1,
            "dst_host_same_src_port_rate": 0.5,
            "dst_host_srv_diff_host_rate": 0.1,
            "dst_host_serror_rate": 0.0, "dst_host_srv_serror_rate": 0.0,
            "dst_host_rerror_rate": 0.0, "dst_host_srv_rerror_rate": 0.0,
            "src_port": random.randint(1024, 65535),
            "dst_port": random.choice([80, 443, 22]),
            "attack_type_sim": "normal",
        })
    elif attack_type == "dos_flood":
        base.update({
            "duration": 0, "src_bytes": random.randint(1, 100),
            "dst_bytes": 0, "flag": "S0",
            "count": random.randint(400, 512),
            "srv_count": random.randint(400, 512),
            "serror_rate": random.uniform(0.8, 1.0),
            "srv_serror_rate": random.uniform(0.8, 1.0),
            "rerror_rate": 0.0, "srv_rerror_rate": 0.0,
            "dst_host_count": 255, "dst_host_srv_count": 255,
            "dst_host_same_srv_rate": 1.0, "dst_host_diff_srv_rate": 0.0,
            "dst_host_same_src_port_rate": 1.0,
            "dst_host_srv_diff_host_rate": 0.0,
            "dst_host_serror_rate": 1.0, "dst_host_srv_serror_rate": 1.0,
            "dst_host_rerror_rate": 0.0, "dst_host_srv_rerror_rate": 0.0,
            "src_port": random.randint(1024, 65535), "dst_port": 80,
            "attack_type_sim": "dos",
        })
    elif attack_type == "port_scan":
        base.update({
            "duration": 0, "src_bytes": 0, "dst_bytes": 0,
            "flag": "REJ", "count": random.randint(200, 512),
            "srv_count": 1, "serror_rate": 0.0, "srv_serror_rate": 0.0,
            "rerror_rate": random.uniform(0.8, 1.0),
            "srv_rerror_rate": random.uniform(0.8, 1.0),
            "same_srv_rate": 0.05, "diff_srv_rate": 0.95,
            "dst_host_count": 255, "dst_host_srv_count": 1,
            "dst_host_same_srv_rate": 0.03, "dst_host_diff_srv_rate": 0.97,
            "dst_host_same_src_port_rate": 0.5,
            "dst_host_srv_diff_host_rate": 0.5,
            "dst_host_serror_rate": 0.0, "dst_host_srv_serror_rate": 0.0,
            "dst_host_rerror_rate": 1.0, "dst_host_srv_rerror_rate": 1.0,
            "src_port": random.randint(1024, 65535),
            "dst_port": random.randint(1, 1024),
            "attack_type_sim": "probe",
        })
    else:  # brute_force
        base.update({
            "duration": random.uniform(0, 1),
            "src_bytes": random.randint(50, 500),
            "dst_bytes": random.randint(50, 200),
            "service": "ftp", "num_failed_logins": random.randint(3, 10),
            "count": random.randint(50, 200), "srv_count": random.randint(50, 200),
            "serror_rate": 0.0, "srv_serror_rate": 0.0,
            "rerror_rate": random.uniform(0.5, 1.0),
            "srv_rerror_rate": random.uniform(0.5, 1.0),
            "dst_host_count": 100, "dst_host_srv_count": 100,
            "dst_host_same_srv_rate": 0.9, "dst_host_diff_srv_rate": 0.1,
            "dst_host_same_src_port_rate": 0.5,
            "dst_host_srv_diff_host_rate": 0.1,
            "dst_host_serror_rate": 0.0, "dst_host_srv_serror_rate": 0.0,
            "dst_host_rerror_rate": 0.5, "dst_host_srv_rerror_rate": 0.5,
            "src_port": random.randint(1024, 65535), "dst_port": 21,
            "attack_type_sim": "r2l",
        })

    return base
