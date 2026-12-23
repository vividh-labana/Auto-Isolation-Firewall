# Dynamic ML-Controlled Auto-Isolation Firewall

**Contributors:** Labana Vividh Amritlal · Varnika Khokhar · Ayush Kumar

---

## Overview

A real-time, machine-learning driven firewall that autonomously detects network intrusions and isolates attacker hosts without administrator intervention. The system implements a full pipeline from traffic capture to ML inference to firewall rule enforcement, with a live web dashboard.

## Architecture

```
Traffic Source
    │
    ▼
Traffic Capture & Feature Extraction  (traffic_capture/capture.py)
    │   Scapy live capture or synthetic simulator
    ▼
ML Detection Engine                   (ml_engine/)
    │   Random Forest / Gradient Boosting on NSL-KDD features
    │   Outputs: label (0/1), confidence, category
    ▼
Policy & Decision Module              (policy_module/policy_engine.py)
    │   State machine: NORMAL → SUSPICIOUS → QUARANTINE → RELEASED
    │   Auto-escalation based on cumulative qualifying alert counts
    ▼
Firewall Interface                    (firewall_interface/fw_manager.py)
    │   iptables rules: block_ip, rate_limit, VLAN quarantine
    │   Dry-run mode for non-root / lab environments
    ▼
Admin Dashboard + Logs                (dashboard/)
    │   Flask REST API + real-time HTML/JS UI
    └── Feedback loop → incremental retraining
```

## Quick Start

### 1. Install dependencies
Create a virtual environment and install the project dependencies:

```powershell
python -m venv .venv
.venv\Scripts\activate
python -m pip install -r requirements.txt
```

On Linux/macOS, activate it with `source .venv/bin/activate` instead.

To run tests, install the development dependencies:

```bash
python -m pip install -r requirements-dev.txt
python -m pytest tests/ -v
```

### 2. Demo mode (no dataset needed — uses synthetic traffic)
```bash
python main.py --mode demo
```

### 3. Train the ML model
```bash
# Download NSL-KDD dataset first:
python data/prepare_dataset.py

# Then train:
python main.py --mode train \
  --train-file data/KDDTrain+.txt \
  --test-file data/KDDTest+.txt
```

### 4. Launch the dashboard
```bash
python main.py --mode dashboard --port 5000
# Open http://localhost:5000
```

### 5. Train + launch in one step
```bash
python main.py --mode train_and_run \
  --train-file data/KDDTrain+.txt
```

## Dashboard Features

| Feature | Endpoint |
|---------|----------|
| Live traffic classification | `/api/flows` |
| Policy event log | `/api/events` |
| Quarantined hosts | `/api/quarantined` |
| Active firewall rules | `/api/rules` |
| Manual quarantine/release | `POST /api/action` |
| Simulate attack | `POST /api/simulate` |
| Flush all rules | `POST /api/flush` |
| System stats | `/api/stats` |

## Isolation State Machine

```
        alert_count ≥ 3          alert_count ≥ 6
NORMAL ──────────────→ SUSPICIOUS ──────────────→ QUARANTINE
                                                       │
                              auto-release (5 min) ←──┘
                              or manual admin release
```

Alert thresholds count qualifying attack detections cumulatively, not only within a
time window. Releasing a host resets its escalation count, so it must reach the
threshold again before being quarantined.

## ML Model

- **Algorithm:** Random Forest (200 trees, balanced class weights) or Gradient Boosting
- **Dataset:** NSL-KDD (41 features, binary classification: Normal / Attack)
- **Preprocessing:** Label encoding for categorical features (protocol, service, flag), StandardScaler
- **Evaluation metrics:** Accuracy, Precision, Recall, F1-score

## Firewall Actions

| Action | Mechanism | Trigger |
|--------|-----------|---------|
| `log` | Log only | 1–2 alerts |
| `rate_limit` | iptables hashlimit → DROP above 10/min | SUSPICIOUS state |
| `block_ip` | iptables DROP all src/dst | QUARANTINE state |
| `quarantine_vlan` | netfilter MARK + ip rule | QUARANTINE state |
| `unblock_ip` | Remove DROP rules | Auto-release / manual |

## Project Structure

```
firewall_project/
├── main.py                      # Entry point
├── requirements.txt
├── requirements-dev.txt         # Test dependencies
├── ml_engine/
│   ├── features.py              # NSL-KDD feature definitions
│   ├── train.py                 # Model training
│   └── inference.py             # Real-time classification
├── traffic_capture/
│   └── capture.py               # Packet capture + flow extraction
├── policy_module/
│   └── policy_engine.py         # Auto-isolation state machine
├── firewall_interface/
│   └── fw_manager.py            # iptables rule management
├── dashboard/
│   ├── app.py                   # Flask REST API
│   ├── static/
│   │   ├── css/dashboard.css    # Dashboard styles
│   │   └── js/dashboard.js      # Dashboard behavior
│   └── templates/index.html     # Admin UI template
├── data/
│   └── prepare_dataset.py       # NSL-KDD downloader
├── tests/
│   └── test_system.py           # Pytest unit + integration tests
└── logs/                        # Runtime logs (not committed)
```

## Running Tests
```bash
python -m pytest tests/ -v
```

## Hardware Requirements (Lab)

| Component | Spec |
|-----------|------|
| CPU | Quad-core 64-bit |
| RAM | 8–16 GB |
| Storage | 256 GB SSD |
| NIC | 2× Gigabit Ethernet |
| OS | Ubuntu Server 22.04 LTS |

## Notes

- Downloaded NSL-KDD files, trained model files, logs, caches, and virtual environments are generated locally and excluded from Git.
- Dashboard/demo mode can run without a trained model using the inference fallback. Train a model locally for dataset-based inference.
- **Dry-run mode:** When running as non-root, all iptables commands are logged but not executed. This is safe for lab/demo environments.
- **Live enforcement:** Run as root on a Linux gateway machine for actual packet blocking.
- **VLAN isolation:** Requires a managed switch with VLAN support and appropriate `ip rule` / routing table configuration.
- **Feedback retraining:** Misclassified samples are appended to `ml_engine/feedback_queue.jsonl` and can be used to periodically retrain the model offline.
