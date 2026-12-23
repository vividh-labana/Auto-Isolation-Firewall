"""
Firewall Interface — translates policy decisions into iptables/nftables rules.
Runs as root for live enforcement; falls back to dry-run mode in lab/demo.
"""
import os, subprocess, logging, time, threading, ipaddress, shlex
from typing import Dict, List, Optional
from collections import defaultdict

log = logging.getLogger(__name__)

if hasattr(os, 'geteuid'):
    DRY_RUN = os.geteuid() != 0  # Non-root = dry-run
else:
    try:
        import ctypes
        DRY_RUN = ctypes.windll.shell32.IsUserAnAdmin() == 0
    except Exception:
        DRY_RUN = True


def _run(cmd, check: bool = False) -> tuple:
    if DRY_RUN:
        log.info(f"[DRY-RUN] {cmd if isinstance(cmd, str) else ' '.join(cmd)}")
        return 0, "", ""
    try:
        args = shlex.split(cmd) if isinstance(cmd, str) else cmd
        result = subprocess.run(args, shell=False, capture_output=True, text=True, timeout=10)
        if check and result.returncode != 0:
            log.error(f"Command failed: {' '.join(args)}\n{result.stderr}")
        return result.returncode, result.stdout, result.stderr
    except subprocess.TimeoutExpired:
        log.error(f"Command timed out: {cmd}")
        return 1, "", "timeout"


def _validate_ip(ip: str) -> str:
    try:
        return str(ipaddress.ip_address(ip.strip()))
    except (AttributeError, ValueError):
        raise ValueError(f"Invalid IP address: {ip}")


class FirewallInterface:
    """
    Manages iptables rules for the auto-isolation firewall.
    Supports: block_ip, unblock_ip, rate_limit, quarantine_vlan, log
    """

    CHAIN = "AUTO_ISOLATE"

    def __init__(self, iface_in: str = "eth0", iface_out: str = "eth1",
                 quarantine_vlan: int = 100):
        self.iface_in = iface_in
        self.iface_out = iface_out
        self.quarantine_vlan = quarantine_vlan
        self._blocked: Dict[str, float] = {}  # ip → timestamp
        self._rate_limited: Dict[str, float] = {}
        self._lock = threading.Lock()
        self._rule_log: List[Dict] = []
        self._initialized = False

    def initialize(self):
        """Set up custom iptables chain."""
        if self._initialized:
            return
        log.info(f"Initializing firewall chain {self.CHAIN} (dry_run={DRY_RUN})")
        _run(["iptables", "-N", self.CHAIN])
        rc, _, _ = _run(["iptables", "-C", "INPUT", "-j", self.CHAIN])
        if rc != 0:
            _run(["iptables", "-I", "INPUT", "-j", self.CHAIN])
        rc, _, _ = _run(["iptables", "-C", "FORWARD", "-j", self.CHAIN])
        if rc != 0:
            _run(["iptables", "-I", "FORWARD", "-j", self.CHAIN])
        self._initialized = True
        log.info("Firewall chain ready.")

    def apply_action(self, action: str, ip: str, reason: str = ""):
        """Dispatch action to appropriate handler."""
        handlers = {
            "block_ip": self.block_ip,
            "unblock_ip": self.unblock_ip,
            "rate_limit": self.rate_limit_ip,
            "quarantine_vlan": lambda ip, r: self.quarantine_to_vlan(ip),
            "unquarantine_vlan": lambda ip, r: self.unquarantine_from_vlan(ip),
            "unrate_limit": self.unrate_limit_ip,
            "log": self.log_only,
            "allow": self.log_only,
        }
        handler = handlers.get(action, self.log_only)
        handler(ip, reason)
        self._record(action, ip, reason)

    def block_ip(self, ip: str, reason: str = ""):
        """Block all traffic from IP."""
        ip = _validate_ip(ip)
        with self._lock:
            if ip in self._blocked:
                return
            _run(["iptables", "-I", self.CHAIN, "-s", ip, "-j", "DROP"])
            _run(["iptables", "-I", self.CHAIN, "-d", ip, "-j", "DROP"])
            self._blocked[ip] = time.time()
        log.warning(f"[FIREWALL] BLOCKED {ip} — {reason}")

    def unblock_ip(self, ip: str, reason: str = ""):
        """Remove block rules for IP."""
        ip = _validate_ip(ip)
        with self._lock:
            if ip not in self._blocked:
                return
            _run(["iptables", "-D", self.CHAIN, "-s", ip, "-j", "DROP"])
            _run(["iptables", "-D", self.CHAIN, "-d", ip, "-j", "DROP"])
            del self._blocked[ip]
        log.info(f"[FIREWALL] UNBLOCKED {ip} — {reason}")

    def rate_limit_ip(self, ip: str, reason: str = "", limit: str = "10/min"):
        """Rate-limit traffic from IP using hashlimit."""
        ip = _validate_ip(ip)
        with self._lock:
            if ip in self._rate_limited:
                return
            _run(["iptables", "-I", self.CHAIN, "-s", ip, "-m", "hashlimit",
                  "--hashlimit-name", f"rl_{ip.replace('.', '_')}",
                  "--hashlimit-above", limit, "-j", "DROP"])
            self._rate_limited[ip] = time.time()
        log.info(f"[FIREWALL] RATE-LIMITED {ip} ({limit}) — {reason}")

    def unrate_limit_ip(self, ip: str, reason: str = ""):
        ip = _validate_ip(ip)
        with self._lock:
            if ip not in self._rate_limited:
                return
            _run(["iptables", "-D", self.CHAIN, "-s", ip, "-m", "hashlimit",
                  "--hashlimit-name", f"rl_{ip.replace('.', '_')}",
                  "--hashlimit-above", "10/min", "-j", "DROP"])
            del self._rate_limited[ip]
        log.info(f"[FIREWALL] UN-RATE-LIMITED {ip} — {reason}")

    def quarantine_to_vlan(self, ip: str):
        """
        VLAN-based quarantine via tc/ip route manipulation.
        In production: integrate with managed switch VLAN API.
        """
        ip = _validate_ip(ip)
        log.warning(f"[FIREWALL] VLAN-QUARANTINE {ip} → VLAN {self.quarantine_vlan}")
        # Mark packets for VLAN routing via netfilter marks
        _run(["iptables", "-I", self.CHAIN, "-s", ip, "-j", "MARK",
              "--set-mark", str(self.quarantine_vlan)])
        _run(["ip", "rule", "add", "fwmark", str(self.quarantine_vlan),
              "table", str(self.quarantine_vlan)])
        _run(["ip", "route", "add", "default", "dev", "lo",
              "table", str(self.quarantine_vlan)])

    def unquarantine_from_vlan(self, ip: str, reason: str = ""):
        ip = _validate_ip(ip)
        _run(["iptables", "-D", self.CHAIN, "-s", ip, "-j", "MARK",
              "--set-mark", str(self.quarantine_vlan)])
        log.info(f"[FIREWALL] VLAN-UNQUARANTINE {ip} — {reason}")

    def log_only(self, ip: str, reason: str = ""):
        log.info(f"[FIREWALL] LOG {ip} — {reason}")

    def flush_chain(self):
        """Remove all rules in auto-isolate chain."""
        _run(["iptables", "-F", self.CHAIN])
        with self._lock:
            self._blocked.clear()
            self._rate_limited.clear()
        log.info(f"[FIREWALL] Chain {self.CHAIN} flushed.")

    def get_active_rules(self) -> Dict:
        rc, out, _ = _run(["iptables", "-L", "AUTO_ISOLATE", "-n", "--line-numbers"])
        return {
            "blocked": list(self._blocked.keys()),
            "rate_limited": list(self._rate_limited.keys()),
            "raw_rules": out if not DRY_RUN else "(dry-run mode)",
            "dry_run": DRY_RUN,
        }

    def _record(self, action: str, ip: str, reason: str):
        entry = {"action": action, "ip": ip, "reason": reason,
                 "timestamp": time.time(), "dry_run": DRY_RUN}
        self._rule_log.append(entry)
        if len(self._rule_log) > 5000:
            self._rule_log = self._rule_log[-2500:]

    def get_rule_log(self, limit: int = 50) -> List[Dict]:
        return list(reversed(self._rule_log[-limit:]))
