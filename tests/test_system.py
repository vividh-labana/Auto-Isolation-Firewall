"""
Unit and integration tests for the Auto-Isolation Firewall.
Run: python -m pytest tests/ -v
"""
import sys, os, time
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

import pytest
from policy_module.policy_engine import PolicyEngine, PolicyConfig, IsolationState
from policy_module import policy_engine as policy_engine_module
from firewall_interface.fw_manager import FirewallInterface
from traffic_capture.capture import _generate_synthetic_flow
from ml_engine.inference import _heuristic


# ── Heuristic tests ─────────────────────────────────────────────────────────

def test_heuristic_normal():
    flow = {"src_bytes": 500, "dst_bytes": 1000, "serror_rate": 0.0,
            "rerror_rate": 0.0, "count": 10}
    assert _heuristic(flow) == 0

def test_heuristic_dos():
    flow = {"serror_rate": 0.95, "src_bytes": 0, "dst_bytes": 0,
            "count": 500, "rerror_rate": 0.0}
    assert _heuristic(flow) == 1

def test_heuristic_scan():
    flow = {"count": 250, "src_bytes": 5, "serror_rate": 0.0,
            "rerror_rate": 0.0, "dst_bytes": 0}
    assert _heuristic(flow) == 1


# ── Synthetic flow generation ─────────────────────────────────────────────────

def test_synthetic_normal():
    f = _generate_synthetic_flow("10.0.0.1", "10.0.0.2", "normal")
    assert f["src_ip"] == "10.0.0.1"
    assert f["serror_rate"] == 0.0
    assert f["attack_type_sim"] == "normal"

def test_synthetic_dos():
    f = _generate_synthetic_flow("10.0.0.1", "10.0.0.2", "dos_flood")
    assert f["serror_rate"] >= 0.8
    assert f["count"] >= 400

def test_synthetic_scan():
    f = _generate_synthetic_flow("10.0.0.1", "10.0.0.2", "port_scan")
    assert f["rerror_rate"] >= 0.8


# ── Policy Engine tests ───────────────────────────────────────────────────────

@pytest.fixture
def engine():
    cfg = PolicyConfig()
    cfg.SUSPICIOUS_THRESHOLD = 3
    cfg.QUARANTINE_THRESHOLD = 6
    actions = []
    def cb(action, ip, reason):
        actions.append((action, ip))
    p = PolicyEngine(config=cfg, action_callback=cb)
    p._actions = actions
    return p

def _attack_flow(src="10.0.0.5", dst="192.168.1.1"):
    return _generate_synthetic_flow(src, dst, "dos_flood")

def test_policy_normal_flow(engine):
    flow = _generate_synthetic_flow("10.0.0.1","192.168.1.1","normal")
    result = engine.process(flow, 0, 0.95, "Normal")
    assert result["action"] == "allow"

def test_policy_escalation_to_suspicious(engine):
    flow = _attack_flow()
    # After 3 alerts host moves to SUSPICIOUS; 4 and 5 alerts should still stay suspicious.
    for _ in range(5):
        r = engine.process(flow, 1, 0.9, "DoS")
    host = engine.hosts.get("10.0.0.5")
    assert host is not None
    assert host.state == IsolationState.SUSPICIOUS
    assert r["action"] in ("rate_limit", "log")

def test_policy_escalation_to_quarantine(engine):
    flow = _attack_flow()
    for _ in range(6):
        r = engine.process(flow, 1, 0.95, "DoS")
    host = engine.hosts["10.0.0.5"]
    assert host.state == IsolationState.QUARANTINE
    assert r["action"] == "quarantine"

def test_policy_quarantines_after_six_alerts_across_time(engine, monkeypatch):
    current_time = [1000.0]
    monkeypatch.setattr(policy_engine_module.time, "time",
                        lambda: current_time[0])
    flow = _attack_flow("10.0.0.6")

    for _ in range(6):
        result = engine.process(flow, 1, 0.95, "DoS")
        current_time[0] += 61

    assert result["action"] == "quarantine"
    assert engine.hosts["10.0.0.6"].state == IsolationState.QUARANTINE

def test_policy_release_starts_new_alert_threshold(engine):
    flow = _attack_flow("10.0.0.8")
    for _ in range(5):
        engine.process(flow, 1, 0.95, "DoS")
    assert engine.manual_release("10.0.0.8")

    for _ in range(5):
        result = engine.process(flow, 1, 0.95, "DoS")
    assert result["host_state"] == IsolationState.SUSPICIOUS.name

    result = engine.process(flow, 1, 0.95, "DoS")
    assert result["action"] == "quarantine"

def test_policy_manual_release(engine):
    engine.manual_quarantine("10.0.0.99")
    h = engine.hosts["10.0.0.99"]
    assert h.state == IsolationState.QUARANTINE
    ok = engine.manual_release("10.0.0.99")
    assert ok
    assert h.state == IsolationState.RELEASED

def test_policy_stats(engine):
    engine.manual_quarantine("10.0.1.1")
    s = engine.get_stats()
    assert s["quarantined"] >= 1

def test_policy_event_log(engine):
    flow = _attack_flow("10.0.0.7")
    engine.process(flow, 1, 0.9, "Probe")
    log = engine.get_event_log(10)
    assert len(log) >= 1
    assert "src_ip" in log[0]


# ── Firewall Interface tests ──────────────────────────────────────────────────

@pytest.fixture
def fw():
    return FirewallInterface()

def test_fw_block_unblock(fw):
    fw.block_ip("10.99.0.1", "test")
    assert "10.99.0.1" in fw._blocked
    fw.unblock_ip("10.99.0.1", "test")
    assert "10.99.0.1" not in fw._blocked

def test_fw_rate_limit(fw):
    fw.rate_limit_ip("10.99.0.2", "test")
    assert "10.99.0.2" in fw._rate_limited

def test_fw_apply_action_dispatch(fw):
    fw.apply_action("block_ip", "10.99.0.3", "test")
    assert "10.99.0.3" in fw._blocked
    fw.apply_action("unblock_ip", "10.99.0.3", "test")
    assert "10.99.0.3" not in fw._blocked

def test_fw_rule_log(fw):
    fw.apply_action("log", "10.99.0.4", "test")
    log = fw.get_rule_log(10)
    assert len(log) >= 1

def test_fw_get_active_rules(fw):
    fw.block_ip("10.99.0.5","test")
    rules = fw.get_active_rules()
    assert "10.99.0.5" in rules["blocked"]
    assert "dry_run" in rules  # key exists regardless of mode

def test_fw_rejects_invalid_ip(fw):
    with pytest.raises(ValueError):
        fw.block_ip("10.0.0.1; touch /tmp/pwned", "test")


# ── Dashboard API tests ───────────────────────────────────────────────────────

@pytest.fixture
def client():
    from dashboard.app import app
    app.config["TESTING"] = True
    return app.test_client()

def test_api_invalid_limit(client):
    response = client.get("/api/flows?limit=abc")
    assert response.status_code == 400

def test_api_rejects_invalid_manual_ip(client):
    response = client.post("/api/action", json={"action": "block", "ip": "bad-ip"})
    assert response.status_code == 400

def test_api_rejects_invalid_simulation_ip(client):
    response = client.post("/api/simulate", json={
        "attack_type": "dos_flood",
        "src_ip": "bad-ip",
        "dst_ip": "192.168.1.1",
    })
    assert response.status_code == 400


if __name__ == "__main__":
    import pytest
    pytest.main([__file__, "-v"])
