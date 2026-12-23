"""
Flask REST API + dashboard backend.
Exposes endpoints for the admin UI.
"""
import sys, os, logging, time, ipaddress
from flask import Flask, render_template, jsonify, request, abort

# Add parent to path so we can import siblings
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

from ml_engine.inference import predict
from traffic_capture.capture import TrafficCapture
from policy_module.policy_engine import PolicyEngine, PolicyConfig
from firewall_interface.fw_manager import FirewallInterface

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s — %(message)s",
    handlers=[
        logging.StreamHandler(),
        logging.FileHandler(os.path.join(os.path.dirname(__file__),
                                         "../logs/dashboard.log"), mode="a"),
    ]
)
log = logging.getLogger(__name__)

app = Flask(__name__, template_folder="templates", static_folder="static")
# ── Global components ──────────────────────────────────────────────────────────
fw = FirewallInterface()
policy = PolicyEngine(
    config=PolicyConfig(),
    action_callback=lambda action, ip, reason: fw.apply_action(action, ip, reason)
)

stats_counter = {
    "total_flows": 0,
    "attacks_detected": 0,
    "blocked": 0,
    "quarantined": 0,
    "start_time": time.time(),
}

recent_flows = []  # last N classified flows
MAX_RECENT = 500


def parse_limit(default: int, maximum: int) -> int:
    try:
        return min(max(int(request.args.get("limit", default)), 1), maximum)
    except (TypeError, ValueError):
        abort(400, "limit must be a positive integer")


def validate_ip(value: str) -> str:
    try:
        return str(ipaddress.ip_address(value.strip()))
    except (AttributeError, ValueError):
        abort(400, "invalid IP address")

def on_flow(flow: dict):
    """Called by TrafficCapture for each completed flow."""
    global stats_counter, recent_flows
    try:
        label, confidence, category = predict(flow)
        action_result = policy.process(flow, label, confidence, category)

        entry = {
            "ts": time.time(),
            "src_ip": flow.get("src_ip", "?"),
            "dst_ip": flow.get("dst_ip", "?"),
            "src_port": flow.get("src_port", 0),
            "dst_port": flow.get("dst_port", 0),
            "protocol": flow.get("protocol_type", "tcp"),
            "label": label,
            "confidence": round(confidence, 3),
            "category": category,
            "action": action_result.get("action", "allow"),
            "src_bytes": flow.get("src_bytes", 0),
            "dst_bytes": flow.get("dst_bytes", 0),
        }

        stats_counter["total_flows"] += 1
        if label == 1:
            stats_counter["attacks_detected"] += 1
        if action_result.get("action") in ("block_ip", "quarantine"):
            stats_counter["quarantined"] += 1

        recent_flows.append(entry)
        if len(recent_flows) > MAX_RECENT:
            recent_flows.pop(0)

    except Exception as e:
        log.error(f"Flow processing error: {e}")


capture = TrafficCapture(callback=on_flow)

# ── Routes ─────────────────────────────────────────────────────────────────────

@app.route("/")
def index():
    return render_template("index.html")


@app.route("/api/stats")
def api_stats():
    ps = policy.get_stats()
    uptime = int(time.time() - stats_counter["start_time"])
    return jsonify({
        **stats_counter,
        **ps,
        "uptime_seconds": uptime,
        "firewall_dry_run": fw.get_active_rules().get("dry_run", True),
    })


@app.route("/api/flows")
def api_flows():
    limit = parse_limit(50, 200)
    return jsonify(list(reversed(recent_flows[-limit:])))


@app.route("/api/events")
def api_events():
    limit = parse_limit(100, 500)
    return jsonify(policy.get_event_log(limit))


@app.route("/api/quarantined")
def api_quarantined():
    return jsonify(policy.get_quarantined_hosts())


@app.route("/api/rules")
def api_rules():
    return jsonify(fw.get_active_rules())


@app.route("/api/rule_log")
def api_rule_log():
    return jsonify(fw.get_rule_log(50))


@app.route("/api/action", methods=["POST"])
def api_action():
    data = request.json or {}
    action = data.get("action")
    ip = str(data.get("ip", "")).strip()
    if not ip or not action:
        abort(400, "ip and action required")
    ip = validate_ip(ip)

    if action == "quarantine":
        ok = policy.manual_quarantine(ip)
    elif action == "release":
        ok = policy.manual_release(ip)
    elif action == "block":
        fw.apply_action("block_ip", ip, "manual admin block")
        ok = True
    elif action == "unblock":
        fw.apply_action("unblock_ip", ip, "manual admin unblock")
        ok = True
    else:
        abort(400, f"Unknown action: {action}")
        return

    return jsonify({"ok": ok, "action": action, "ip": ip})


@app.route("/api/flush", methods=["POST"])
def api_flush():
    fw.flush_chain()
    return jsonify({"ok": True, "message": "Firewall chain flushed"})


@app.route("/api/simulate", methods=["POST"])
def api_simulate():
    """Inject a synthetic attack flow for testing.
    Bypasses ML prediction and forces label=1 (Attack) so the
    policy engine always registers it as an alert — this is a
    manual simulation, not an inference test.
    """
    from traffic_capture.capture import _generate_synthetic_flow
    data = request.json or {}
    atype = data.get("attack_type", "dos_flood")
    src = data.get("src_ip", "10.0.0.99")
    dst = data.get("dst_ip", "192.168.1.1")
    try:
        src = str(ipaddress.ip_address(str(src)))
        dst = str(ipaddress.ip_address(str(dst)))
    except ValueError:
        abort(400, "src_ip and dst_ip must be valid IP addresses")
    flow = _generate_synthetic_flow(src, dst, atype)

    # Force attack classification — simulation always injects an attack
    label, confidence, category = 1, 0.92, atype.replace("_", " ").title()
    action_result = policy.process(flow, label, confidence, category)

    entry = {
        "ts": time.time(),
        "src_ip": flow.get("src_ip", "?"),
        "dst_ip": flow.get("dst_ip", "?"),
        "src_port": flow.get("src_port", 0),
        "dst_port": flow.get("dst_port", 0),
        "protocol": flow.get("protocol_type", "tcp"),
        "label": label,
        "confidence": confidence,
        "category": category,
        "action": action_result.get("action", "log"),
        "src_bytes": flow.get("src_bytes", 0),
        "dst_bytes": flow.get("dst_bytes", 0),
    }
    stats_counter["total_flows"] += 1
    stats_counter["attacks_detected"] += 1
    recent_flows.append(entry)
    if len(recent_flows) > MAX_RECENT:
        recent_flows.pop(0)

    return jsonify({"ok": True, "action": action_result.get("action"), "host_state": action_result.get("host_state")})


@app.route("/health")
def health():
    return jsonify({"status": "ok", "ts": time.time()})


def start_capture():
    fw.initialize()
    capture.start()
    log.info("Traffic capture started.")


if __name__ == "__main__":
    import argparse
    p = argparse.ArgumentParser()
    p.add_argument("--host", default="0.0.0.0")
    p.add_argument("--port", type=int, default=5000)
    p.add_argument("--debug", action="store_true")
    args = p.parse_args()

    start_capture()
    log.info(f"Dashboard running at http://{args.host}:{args.port}")
    app.run(host=args.host, port=args.port, debug=args.debug, use_reloader=False)
