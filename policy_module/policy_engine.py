"""
Policy & Decision Module — Auto-Isolation Controller.
State machine: NORMAL → SUSPICIOUS → QUARANTINE → RELEASED
"""
import time, logging, threading
from dataclasses import dataclass, field
from enum import Enum, auto
from typing import Dict, Optional, Callable, List

log = logging.getLogger(__name__)


class IsolationState(Enum):
    NORMAL = auto()
    SUSPICIOUS = auto()
    QUARANTINE = auto()
    RELEASED = auto()


@dataclass
class HostRecord:
    ip: str
    state: IsolationState = IsolationState.NORMAL
    alert_count: int = 0
    alerts_since_release: int = 0
    confidence_sum: float = 0.0
    first_seen: float = field(default_factory=time.time)
    last_alert: float = field(default_factory=time.time)
    quarantine_time: Optional[float] = None
    release_time: Optional[float] = None
    actions_taken: List[str] = field(default_factory=list)
    attack_types: List[str] = field(default_factory=list)
    flows_inspected: int = 0

    @property
    def avg_confidence(self) -> float:
        return self.confidence_sum / max(self.alert_count, 1)


class PolicyConfig:
    # Thresholds
    SUSPICIOUS_THRESHOLD: int = 3       # alerts before SUSPICIOUS
    QUARANTINE_THRESHOLD: int = 6       # alerts before QUARANTINE
    CONFIDENCE_THRESHOLD: float = 0.40  # min confidence to count
    AUTO_RELEASE_SECONDS: int = 300     # 5 min quarantine
    # Actions per state
    SUSPICIOUS_ACTIONS = ["log", "rate_limit"]
    QUARANTINE_ACTIONS = ["block_ip", "quarantine_vlan", "log"]


class PolicyEngine:
    """
    Processes ML detection results and decides isolation actions.
    Fires callbacks to firewall interface.
    """

    def __init__(self, config: PolicyConfig = None,
                 action_callback: Callable[[str, str, str], None] = None):
        self.config = config or PolicyConfig()
        self.action_callback = action_callback  # (action, ip, reason)
        self.hosts: Dict[str, HostRecord] = {}
        self._lock = threading.Lock()
        self._event_log: List[Dict] = []
        # Start auto-release timer
        threading.Thread(target=self._auto_release_loop, daemon=True).start()

    def process(self, flow: Dict, label: int, confidence: float, category: str) -> Dict:
        """
        Main entry. Returns action dict.
        """
        src_ip = flow.get("src_ip", "unknown")
        dst_ip = flow.get("dst_ip", "unknown")

        with self._lock:
            host = self._get_or_create(src_ip)
            host.flows_inspected += 1

            if label == 0 or confidence < self.config.CONFIDENCE_THRESHOLD:
                return self._make_action("allow", src_ip, dst_ip, "normal traffic", host)

            # It's an attack
            now = time.time()
            host.alert_count += 1
            host.alerts_since_release += 1
            host.confidence_sum += confidence
            host.last_alert = now
            host.attack_types.append(category)

            prev_state = host.state
            action = self._decide_action(host, src_ip, dst_ip, category)

            if host.state != prev_state:
                log.info(f"[PolicyEngine] {src_ip}: {prev_state.name} → {host.state.name}")

            return action

    def _decide_action(self, host: HostRecord, src_ip: str, dst_ip: str,
                       category: str) -> Dict:
        cfg = self.config

        if host.state == IsolationState.QUARANTINE:
            return self._make_action("block_ip", src_ip, dst_ip,
                                     f"already quarantined ({category})", host)

        if host.alerts_since_release >= cfg.QUARANTINE_THRESHOLD:
            self._transition(host, IsolationState.QUARANTINE)
            host.quarantine_time = time.time()
            for act in cfg.QUARANTINE_ACTIONS:
                self._fire(act, src_ip, f"{category} - quarantine threshold reached")
                host.actions_taken.append(act)
            return self._make_action("quarantine", src_ip, dst_ip,
                                     f"{category} quarantine", host)

        if host.alerts_since_release >= cfg.SUSPICIOUS_THRESHOLD:
            self._transition(host, IsolationState.SUSPICIOUS)
            for act in cfg.SUSPICIOUS_ACTIONS:
                self._fire(act, src_ip, f"{category} - suspicious threshold")
                host.actions_taken.append(act)
            return self._make_action("rate_limit", src_ip, dst_ip,
                                     f"{category} suspicious", host)

        # First few alerts: just log
        return self._make_action("log", src_ip, dst_ip, f"{category} detected", host)

    def _transition(self, host: HostRecord, new_state: IsolationState):
        host.state = new_state

    def _fire(self, action: str, ip: str, reason: str):
        """Fire callback to firewall interface."""
        if self.action_callback:
            try:
                self.action_callback(action, ip, reason)
            except Exception as e:
                log.error(f"Action callback failed: {e}")

    def _make_action(self, action: str, src_ip: str, dst_ip: str,
                     reason: str, host: HostRecord) -> Dict:
        entry = {
            "action": action,
            "src_ip": src_ip,
            "dst_ip": dst_ip,
            "reason": reason,
            "timestamp": time.time(),
            "host_state": host.state.name,
            "alert_count": host.alert_count,
        }
        self._event_log.append(entry)
        if len(self._event_log) > 10000:
            self._event_log = self._event_log[-5000:]
        return entry

    def _get_or_create(self, ip: str) -> HostRecord:
        if ip not in self.hosts:
            self.hosts[ip] = HostRecord(ip=ip)
        return self.hosts[ip]

    def _auto_release_loop(self):
        """Periodically release hosts from quarantine."""
        while True:
            time.sleep(30)
            now = time.time()
            with self._lock:
                for ip, host in self.hosts.items():
                    if (host.state == IsolationState.QUARANTINE and
                            host.quarantine_time and
                            now - host.quarantine_time > self.config.AUTO_RELEASE_SECONDS):
                        log.info(f"[PolicyEngine] Auto-releasing {ip} from quarantine.")
                        self._transition(host, IsolationState.RELEASED)
                        host.release_time = now
                        host.alerts_since_release = 0
                        self._fire("unblock_ip", ip, "auto-release after timeout")
                        self._fire("unrate_limit", ip, "auto-release cleanup")
                        self._fire("unquarantine_vlan", ip, "auto-release cleanup")

    def get_quarantined_hosts(self) -> List[Dict]:
        with self._lock:
            return [
                {"ip": h.ip, "state": h.state.name,
                 "alert_count": h.alerts_since_release,
                 "total_alert_count": h.alert_count,
                 "avg_confidence": round(h.avg_confidence, 3),
                 "quarantine_time": h.quarantine_time,
                 "attack_types": list(set(h.attack_types[-10:]))}
                for h in self.hosts.values()
                if h.state in (IsolationState.QUARANTINE, IsolationState.SUSPICIOUS)
            ]

    def get_event_log(self, limit: int = 100) -> List[Dict]:
        with self._lock:
            return list(reversed(self._event_log[-limit:]))

    def manual_release(self, ip: str) -> bool:
        with self._lock:
            if ip in self.hosts:
                h = self.hosts[ip]
                self._transition(h, IsolationState.RELEASED)
                h.release_time = time.time()
                h.alerts_since_release = 0
                self._fire("unblock_ip", ip, "manual admin release")
                self._fire("unrate_limit", ip, "manual release cleanup")
                self._fire("unquarantine_vlan", ip, "manual release cleanup")
                log.info(f"[PolicyEngine] Manual release of {ip}")
                return True
        return False

    def manual_quarantine(self, ip: str) -> bool:
        with self._lock:
            h = self._get_or_create(ip)
            self._transition(h, IsolationState.QUARANTINE)
            h.quarantine_time = time.time()
            self._fire("block_ip", ip, "manual admin quarantine")
            return True

    def get_stats(self) -> Dict:
        with self._lock:
            total = len(self.hosts)
            quarantined = sum(1 for h in self.hosts.values()
                              if h.state == IsolationState.QUARANTINE)
            suspicious = sum(1 for h in self.hosts.values()
                             if h.state == IsolationState.SUSPICIOUS)
            return {
                "total_hosts": total,
                "quarantined": quarantined,
                "suspicious": suspicious,
                "normal": total - quarantined - suspicious,
                "total_events": len(self._event_log),
            }
