"""
main.py — Entry point for the Auto-Isolation Firewall system.

Usage:
  python main.py --mode dashboard          # Run web dashboard (default)
  python main.py --mode train              # Train ML model on NSL-KDD
  python main.py --mode demo               # CLI demo with simulated traffic
  python main.py --mode train_and_run      # Train then launch dashboard
"""
import sys, os, argparse, logging, time

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s — %(message)s"
)
log = logging.getLogger("main")

BASE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, BASE)


def run_dashboard(host="0.0.0.0", port=5000, debug=False):
    from dashboard.app import app, start_capture
    start_capture()
    log.info(f"Dashboard: http://localhost:{port}")
    app.run(host=host, port=port, debug=debug, use_reloader=False)


def run_train(train_path, test_path=None, model_type="rf"):
    if not os.path.exists(train_path):
        log.error(f"Training file not found: {train_path}")
        log.info("Download NSL-KDD from: https://www.unb.ca/cic/datasets/nsl.html")
        sys.exit(1)
    sys.path.insert(0, os.path.join(BASE, "ml_engine"))
    from ml_engine.train import train
    train(train_path, test_path, model_type)


def run_demo():
    """CLI demo: simulated traffic → ML → policy → console output."""
    from traffic_capture.capture import TrafficCapture, _generate_synthetic_flow
    from ml_engine.inference import predict
    from policy_module.policy_engine import PolicyEngine, PolicyConfig
    from firewall_interface.fw_manager import FirewallInterface

    fw = FirewallInterface()
    fw.initialize()

    def action_cb(action, ip, reason):
        print(f"  🔥 FIREWALL: {action.upper():15} {ip:18} — {reason}")

    policy = PolicyEngine(config=PolicyConfig(), action_callback=action_cb)

    print("\n" + "="*70)
    print("  Dynamic ML-Controlled Auto-Isolation Firewall — DEMO MODE")
    print("="*70)
    print("  Generating synthetic traffic... Press Ctrl+C to stop.\n")

    attack_types = ["dos_flood", "port_scan", "brute_force", "normal"]
    weights = [0.15, 0.1, 0.05, 0.7]
    import random

    ip_pool = [f"192.168.1.{i}" for i in range(2, 10)]

    try:
        n = 0
        while True:
            atype = random.choices(attack_types, weights=weights)[0]
            src = random.choice(ip_pool)
            dst = "192.168.1.1"
            flow = _generate_synthetic_flow(src, dst, atype)

            label, confidence, category = predict(flow)
            result = policy.process(flow, label, confidence, category)

            icon = "⚠" if label else "✓"
            action = result.get("action", "allow")
            state = result.get("host_state", "NORMAL")
            print(f"  {icon} [{category:8}] {src:15} → {dst:15} "
                  f"conf={confidence:.2f}  action={action:12} state={state}")

            n += 1
            if n % 20 == 0:
                stats = policy.get_stats()
                print(f"\n  --- Stats: total={stats['total_hosts']} hosts | "
                      f"quarantined={stats['quarantined']} | "
                      f"suspicious={stats['suspicious']} ---\n")

            time.sleep(0.1)

    except KeyboardInterrupt:
        print("\n\nStopped. Final stats:")
        print(policy.get_stats())
        print("\nQuarantined hosts:")
        for h in policy.get_quarantined_hosts():
            print(f"  {h}")


def main():
    p = argparse.ArgumentParser(description="Auto-Isolation Firewall")
    p.add_argument("--mode", default="dashboard",
                   choices=["dashboard","train","demo","train_and_run"])
    p.add_argument("--train-file", default="data/KDDTrain+.txt")
    p.add_argument("--test-file", default=None)
    p.add_argument("--model-type", default="rf", choices=["rf","gb"])
    p.add_argument("--host", default="0.0.0.0")
    p.add_argument("--port", type=int, default=5000)
    p.add_argument("--debug", action="store_true")
    args = p.parse_args()

    if args.mode == "train":
        run_train(args.train_file, args.test_file, args.model_type)
    elif args.mode == "demo":
        run_demo()
    elif args.mode == "train_and_run":
        run_train(args.train_file, args.test_file, args.model_type)
        run_dashboard(args.host, args.port, args.debug)
    else:
        run_dashboard(args.host, args.port, args.debug)


if __name__ == "__main__":
    main()
