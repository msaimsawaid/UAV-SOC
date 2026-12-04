# UAV Security Operations Centre (UAV SOC)

A Final Year Project that builds a Security Operations Centre for monitoring and detecting cyberattacks against a **PX4-based UAV simulation**. It combines custom UAV attack detectors, a **Wazuh** SIEM, a Random Forest traffic classifier, and **Shuffle SOAR + TheHive** for automated incident handling and case management.

> **Author:** Muhammad Saim Sawaid · FAST University, Islamabad
> **Scope:** All attacks were run only inside a controlled, local simulation (PX4 SITL + Gazebo). The results do **not** claim equivalent performance on physical UAV hardware or in real flight operations.

---

## Table of Contents

- [Overview](#overview)
- [Architecture](#architecture)
- [Key Features](#key-features)
- [Tech Stack](#tech-stack)
- [Environment Setup](#environment-setup)
- [Repository Structure](#repository-structure)
- [Module 1: UAV Simulation and Telemetry Monitoring](#module-1-uav-simulation-and-telemetry-monitoring)
- [Module 2: Attack Implementation and Detection](#module-2-attack-implementation-and-detection)
- [Module 3: Wazuh SIEM Integration](#module-3-wazuh-siem-integration)
- [Module 4: Machine-Learning Detection](#module-4-machine-learning-detection)
- [Module 5: SOAR with Shuffle and TheHive](#module-5-soar-with-shuffle-and-thehive)
- [Screenshots](#screenshots)
- [Results Summary](#results-summary)
- [Limitations](#limitations)
- [Usage](#usage)
- [Documentation](#documentation)
- [References](#references)

---

## Overview

UAVs depend on MAVLink communication between the flight controller and the Ground Control Station (GCS). A packet can look valid at the transport layer while carrying an unexpected MAVLink command or manipulated telemetry, so conventional network monitoring is not enough.

This project monitors UAV traffic at several levels:

- Network traffic characteristics
- MAVLink message sources and command types
- Telemetry integrity
- System and security events
- Machine-learning-based traffic classification

Detected events flow into a SIEM for centralized visibility and then into a SOAR platform that turns alerts into structured investigation cases.

## Architecture

![Logical architecture of the UAV SOC](uav-soc-architecture.png)

The system runs on three virtual machines:

| VM | IP (lab) | Role |
|---|---|---|
| UAV/SOC VM | `192.168.10.148` | PX4 SITL, Gazebo, QGroundControl, packet capture, Python detectors, unified SOC engine, Wazuh agent |
| Wazuh VM | `192.168.10.142` | Wazuh manager, indexer and dashboard |
| Shuffle + TheHive VM | `192.168.10.141` | Dockerized Shuffle SOAR and TheHive (Cassandra + Elasticsearch) |

**Data flow:** UAV simulation → MAVLink 2 traffic → network monitoring → unified SOC engine (DoS / Injection / MITM detectors) → structured JSONL alerts → Wazuh agent → Wazuh manager and custom rules → Wazuh dashboard → alert webhook → Shuffle workflow → TheHive case → SOC analyst investigation.

## Key Features

- **Controlled UAV simulation** with PX4 SITL, Gazebo and QGroundControl over MAVLink 2.
- **Three attack detectors** for DoS, MAVLink command injection, and MITM telemetry manipulation, plus a MAVLink eavesdropping demonstration.
- **Unified SOC engine** (`uav_soc_live.py`) that shares one Scapy capture across detectors and writes structured JSONL alerts.
- **Wazuh integration** with custom detection rules and a dashboard for the three attack categories.
- **Random Forest classifier** trained on the ISOT Drone Anomaly Detection Dataset and applied to PX4/Gazebo PCAP captures.
- **Shuffle SOAR workflow** (`UAV_Threat_Detection_Response`) that parses, enriches, summarizes and recommends a response for each alert.
- **TheHive case management** with severity, TLP/PAP markings and attack-category tags.
- **Analyst-in-the-loop design:** nothing that could disrupt the UAV is executed automatically.

## Tech Stack

| Tool | Purpose |
|---|---|
| PX4 SITL | Simulated UAV flight controller |
| Gazebo | UAV simulation environment |
| QGroundControl | Ground Control Station |
| MAVLink 2 / pymavlink | UAV telemetry and command protocol |
| Wireshark / TShark | Packet inspection and PCAP processing |
| Scapy | Packet capture and processing |
| Python, scikit-learn | Detection engine, Random Forest training and evaluation |
| hping3 | Controlled DoS traffic generation (lab only) |
| Wazuh | SIEM monitoring and alert management |
| Shuffle | SOAR orchestration and automation |
| TheHive 6.0.0-3 | Case management |
| Docker | Shuffle and TheHive deployment |

## Environment Setup

| Component | Detail |
|---|---|
| Wazuh agent | Name `UAV-Simulation`, ID `005`, reports to `192.168.10.142` |
| Agent to manager | TCP `1514` (events), TCP `1515` (enrollment) |
| MAVLink GCS link | UDP `14550` |
| TheHive API | `http://192.168.10.141:9000/thehive` |
| TheHive organization | `UAV-SOC` |
| TheHive integration user | `Shuffle SOAR Integration` (Analyst profile, API key) |

> Never commit API keys, passwords or `.env` files. Use `.env.example` with placeholders.

## Repository Structure

```text
UAV-SOC-GitHub/
├── .gitignore
├── README.md
├── Saim UAV SOC Report.docx              # full project report
├── uav-soc-architecture.png              # logical architecture diagram
├── screenshots/                          # project screenshots used in this README
├── uav-detection/
│   ├── requirements.txt
│   ├── .gitignore
│   ├── README.md
│   ├── scripts/
│   │   ├── uav_soc_live.py               # unified live SOC engine
│   │   └── uav_soc_engine.py             # detection engine
│   ├── models/
│   │   ├── px4_udp_dos_rf.joblib         # DoS Random Forest model
│   │   └── mitm_dataset/
│   │       └── models/
│   │           └── mitm_integrity_v2.joblib
│   └── isot/                             # ISOT machine-learning pipeline
│       ├── team4_isot_multiclass_rf.joblib   # trained 52-feature model
│       ├── train_isot_multiclass.py          # model training
│       ├── predict_uav_pcap_isot.py          # PCAP classification
│       └── scripts/
│           ├── extract_mavlink_features.py
│           ├── extract_udp_features.py
│           └── extract_injection_features.py
├── shuffle-soar/
│   ├── .env.example
│   ├── docker-compose.yml
│   ├── DoS-Response-Playbook.md
│   └── README.md
└── wazuh-siem/
    ├── config/
    │   └── ossec-uav-integration.example.xml
    └── rules/
        └── uav_soc_rules.xml
```

The standalone attack-experiment scripts (for example the MITM relay), the PCAP captures and the raw ISOT dataset are described in the report but are **not included** in this repository.

## Module 1: UAV Simulation and Telemetry Monitoring

PX4 SITL runs the flight-control software in simulation, Gazebo provides the virtual world, and QGroundControl connects to the simulated vehicle. MAVLink 2 traffic on UDP port 14550 was captured with Wireshark/TShark and saved as PCAPs, forming the **normal traffic baseline**.

Monitored MAVLink messages:

| Message | ID | Purpose |
|---|---|---|
| `HEARTBEAT` | 0 | System presence and status |
| `ATTITUDE` | 30 | Roll, pitch and yaw |
| `GPS_RAW_INT` | 24 | Raw GPS data |
| `GLOBAL_POSITION_INT` | 33 | Global position and altitude |
| `RAW_IMU` | 27 | Raw inertial sensor data |

## Module 2: Attack Implementation and Detection

| Attack | How it was run | Detection method |
|---|---|---|
| **DoS** | Controlled UDP flood with `hping3` against local port 14550 | Random Forest (`models/px4_udp_dos_rf.joblib`) on 12 packet-window features: packet rate, counts, packet-length stats, port statistics |
| **Command injection** | `MAV_CMD_NAV_LAND` sent from an untrusted source component | Rule-based: trusted-source and authorized-command allowlist (QGroundControl `255/190`) |
| **MITM** | Relay that raises altitude in `GLOBAL_POSITION_INT` by 7,000 mm | Compares original and forwarded messages by `time_boot_ms`; alerts above a **2,500 mm** threshold |
| **Eavesdropping** | Passive capture of MAVLink telemetry | Demonstrates information exposure (no anomaly to detect) |

### Unified SOC engine

`scripts/uav_soc_live.py` shares one Scapy UDP capture across the DoS, injection and MITM detectors and writes alerts as JSON Lines.

| Option | Purpose | Default |
|---|---|---|
| `--interface` | Network interface to monitor | `lo` |
| `--dos-threshold` | DoS model probability threshold | `0.5` |
| `--output` | JSONL alert file | n/a |

Alert fields: `timestamp`, `detector`, `severity`, `message`, `evidence`.

## Module 3: Wazuh SIEM Integration

- The Wazuh agent on the UAV/SOC VM monitors the JSONL alert file in `json` log format and forwards events to the manager.
- Custom rules in `/var/ossec/etc/rules/uav_soc_rules.xml` classify DoS, injection and eavesdropping events as high severity (level 12), plus a level-5 test-event rule.
- Rules were validated with `wazuh-analysisd -t`. A duplicate rule-ID conflict in a backup rules file was resolved by moving the backup out of the active rules directory.
- Alerts were confirmed in the manager's `alerts.json` (agent ID 005) and displayed in the Wazuh dashboard.

Agent configuration:

```xml
<localfile>
  <location>/path/to/results/uav_soc_live_alerts.jsonl</location>
  <log_format>json</log_format>
</localfile>
```

Some historical validation records were appended to the monitored file to verify SIEM ingestion. They are forwarded validation events, not newly executed live attacks.

## Module 4: Machine-Learning Detection

**Dataset:** [ISOT Drone Anomaly Detection Dataset](https://onlineacademiccommunity.uvic.ca/isot/2024/12/05/drone-datasets/) (University of Victoria). Four classes: Regular, DoS, MITM, Injection.

**Model (research-dataset experiment):** Random Forest, 150 trees, max depth 25, balanced class weights, stratified 80/20 split, 57 features, 1,598,370 training and 399,593 test records.

| Class | Precision | Recall | F1 | Support |
|---|---|---|---|---|
| Regular | 0.9999 | 0.9998 | 0.9999 | 133,590 |
| DoS | 1.0000 | 1.0000 | 1.0000 | 244,026 |
| MITM | 0.9989 | 0.9993 | 0.9991 | 21,028 |
| Injection | 1.0000 | 0.9979 | 0.9989 | 949 |

Overall accuracy was **99.99%** (399,554 of 399,593 correct).

**Pipeline files** (in `uav-detection/isot/`): `train_isot_multiclass.py` trains the classifier, `scripts/extract_*_features.py` build MAVLink, UDP and injection feature sets, and `predict_uav_pcap_isot.py` classifies PCAPs.

**Practical PX4/Gazebo evaluation:** a later 52-feature model artifact (`team4_isot_multiclass_rf.joblib`) was applied to four captures using `predict_uav_pcap_isot.py`, which extracts features with TShark and classifies **10-packet windows** (both are in `uav-detection/isot/`).

| Scenario | Windows | Prediction distribution | Avg. confidence |
|---|---|---|---|
| Normal | 14,455 | Regular: 14,454 · DoS: 1 | 80.93% |
| DoS | 85,004 | DoS: 83,840 · other: 1,164 | 98.19% |
| MITM | 272 | MITM: 127 · Regular: 145 | 60.20% |
| Injection | 6 | Injection: 6 | 79.33% |

The 99.99% research-dataset figure and the practical confidence values are different measurements and must not be compared directly.

## Module 5: SOAR with Shuffle and TheHive

Shuffle and TheHive run in Docker on a dedicated Ubuntu VM. A single workflow, **`UAV_Threat_Detection_Response`**, handles DoS, MITM and Injection alerts:

1. **Wazuh Webhook Trigger:** receives the forwarded alert.
2. **Parse Alerts:** extracts incident type, rule ID and level, severity, source IP, agent name, description and status.
3. **Enrich Incident Context:** organizes incident attributes.
4. **Generate Response Recommendation:** suggests a response for analyst review.
5. **Generate Incident Summary:** builds a structured summary.
6. **TheHive Create Case:** creates a case through an authenticated API call.

Cases carry a title, description, severity, **TLP** and **PAP** markings, tags (attack category) and status. A successful test case returned **HTTP 201** with severity High, TLP Amber and PAP Amber.

The design is **analyst-in-the-loop**: automation covers alert handling, enrichment, recommendations and documentation, while actions that could affect UAV availability are never run automatically.

Synthetic test events for the workflow (run on the Wazuh VM):

```bash
echo '{"detector":"DoS","severity":"HIGH","message":"UAV SOC DoS workflow verification","src_ip":"192.168.10.80"}' | sudo tee -a /var/log/uav_soc_test.log
echo '{"detector":"MITM","severity":"HIGH","message":"UAV SOC MITM workflow verification","src_ip":"192.168.10.81"}' | sudo tee -a /var/log/uav_soc_test.log
echo '{"detector":"Injection","severity":"HIGH","message":"UAV SOC Injection workflow verification","src_ip":"192.168.10.82"}' | sudo tee -a /var/log/uav_soc_test.log
```

## Screenshots

### UAV simulation and attack

| PX4 SITL in QGroundControl | DoS test: QGroundControl reports *Comms Lost* |
|---|---|
| ![QGroundControl with the simulated UAV](screenshots/01-px4-qgroundcontrol.png) | ![Comms Lost during the DoS test](screenshots/02-dos-comms-lost.png) |

### Detection engine and Wazuh SIEM

| Unified SOC engine raising DoS alerts | Wazuh Threat Hunting: DoS alerts |
|---|---|
| ![Unified SOC engine DoS alerts](screenshots/03-unified-soc-engine-dos-alerts.png) | ![Wazuh DoS alert events](screenshots/04-wazuh-dos-alerts.png) |

| Wazuh Threat Hunting: MITM alerts | Wazuh Threat Hunting: command-injection alerts |
|---|---|
| ![Wazuh MITM alert events](screenshots/05-wazuh-mitm-alerts.png) | ![Wazuh command-injection alert events](screenshots/06-wazuh-injection-alerts.png) |

### Machine learning

![Random Forest metrics and confusion matrix](screenshots/07-ml-confusion-matrix.png)

### SOAR and case management

| Shuffle workflow `UAV_Threat_Detection_Response` | TheHive cases created by Shuffle |
|---|---|
| ![Shuffle workflow](screenshots/08-shuffle-workflow.png) | ![TheHive case list](screenshots/09-thehive-cases.png) |

![TheHive case detail with severity, TLP and PAP](screenshots/10-thehive-case-detail.png)

## Results Summary

| Area | Outcome |
|---|---|
| DoS detection | Alerts raised for the controlled UDP flood (standalone and unified runs) |
| Injection detection | Untrusted-source `MAV_CMD_NAV_LAND` flagged as suspicious |
| MITM detection | Offline: 0 alerts on 334 normal messages, 95 of 95 attack messages flagged. Real-time: 0 of 350 normal, 290 of 290 attack |
| SIEM | Custom Wazuh rules matched forwarded events for all attack categories |
| ML | 99.99% accuracy on ISOT split; strong DoS, weaker MITM on PX4 captures |
| SOAR | Shuffle to TheHive case creation verified (HTTP 201) using synthetic alerts |

The offline and real-time MITM runs, and the standalone and unified DoS runs, are separate validation runs and should not be merged into one figure.

## Limitations

- Results come from a **simulation**, not physical UAV hardware.
- The ML result uses a row-wise random split, which can leak correlated records between train and test. A capture-wise split would better measure generalization.
- The 99.99% model (57 features) and the practical PCAP model (52 features) are different stages; practical accuracy, precision and recall need ground-truth labels per window.
- The preliminary DoS detector used a small training set, and the injection test had only 6 windows.
- Injection detection relies on source-ID rules, not cryptographic authentication, so MAVLink source IDs can be spoofed.
- The MITM test covers altitude manipulation only, not every MITM technique.
- ML predictions are saved to CSV/JSON and are **not** forwarded into Wazuh; Wazuh ingests only the unified engine's JSONL alerts.
- SOAR validation used **synthetic alerts**. Live Wazuh-to-Shuffle processing for every attack category was not independently demonstrated.

## Usage

> Run everything in an isolated lab. Only generate attack traffic against systems you own.

**Run the unified SOC engine** on the UAV/SOC VM (from `uav-detection/`):

```bash
pip install -r requirements.txt
sudo -E "$(which python)" scripts/uav_soc_live.py \
  --interface lo \
  --output results/uav_soc_live_alerts.jsonl
```

**Classify a PCAP with the ML model** (from `uav-detection/isot/`, with TShark installed):

```bash
python3 predict_uav_pcap_isot.py path/to/capture.pcap \
  --output predictions.csv \
  --soc-log summary.json
```

**Generate controlled DoS traffic** (local loopback, 5 seconds):

```bash
sudo timeout 5s hping3 --flood --udp -p 14550 127.0.0.1
```

**Install the Wazuh rules and agent config** (see `wazuh-siem/`): copy `rules/uav_soc_rules.xml` to `/var/ossec/etc/rules/` on the manager, and merge `config/ossec-uav-integration.example.xml` into the agent's `ossec.conf` with your own paths and manager IP.

**Start Shuffle** (see `shuffle-soar/README.md`): copy `.env.example` to `.env`, fill in your own values, then run `docker compose up -d`.

**Validate Wazuh rules** on the manager:

```bash
sudo /var/ossec/bin/wazuh-analysisd -t
```

## Documentation

The full project report with methodology, figures and analysis is in [`Saim UAV SOC Report.docx`](Saim%20UAV%20SOC%20Report.docx). Component details are in [`uav-detection/README.md`](uav-detection/README.md) and [`shuffle-soar/README.md`](shuffle-soar/README.md), and the DoS response workflow is in [`shuffle-soar/DoS-Response-Playbook.md`](shuffle-soar/DoS-Response-Playbook.md).

## References

- ISOT Lab, University of Victoria. [Drone Datasets: ISOT Drone Anomaly Detection Dataset](https://onlineacademiccommunity.uvic.ca/isot/2024/12/05/drone-datasets/)
- [PX4 Autopilot Documentation](https://docs.px4.io/)
- [MAVLink Developer Guide](https://mavlink.io/en/)
- [Wazuh Documentation](https://documentation.wazuh.com/)
- [Wireshark Documentation](https://www.wireshark.org/docs/)
- [scikit-learn Documentation](https://scikit-learn.org/stable/)

## Disclaimer

This project is for academic and research purposes. Attack tooling is for use in isolated lab environments only.
