# UAV Detection Engine

Real-time and offline detection module for the UAV Security Operations Center (UAV SOC) project, developed around PX4 and MAVLink traffic.

## Detection Capabilities

| Attack | Detection Method |
|---|---|
| DoS | Random Forest classification using UDP traffic features |
| MITM | MAVLink telemetry integrity comparison |
| Command Injection | Rule-based MAVLink COMMAND_LONG inspection |

## Directory Structure

- `scripts/uav_soc_live.py` — Unified real-time detection engine.
- `scripts/uav_soc_engine.py` — Offline detection engine.
- `models/px4_udp_dos_rf.joblib` — DoS Random Forest model bundle.
- `models/mitm_dataset/models/mitm_integrity_v2.joblib` — MITM threshold configuration.
- `requirements.txt` — Python dependencies.

## Requirements

- Python 3.12
- tshark (required for offline injection detection)
- Linux packet capture permissions for live detection

Install dependencies:

    python3 -m venv venv
    source venv/bin/activate
    pip install -r requirements.txt

Install tshark separately through your Linux package manager.

## Real-Time Detection

Run with the network interface carrying UAV UDP/MAVLink traffic:

    sudo ~/team4/venv/bin/python scripts/uav_soc_live.py --interface lo

Replace `lo` with the correct interface for your environment.

Optional arguments include `--dos-threshold` and `--output`.

## Offline Detection

The offline engine requires a DoS CSV, MITM CSV, and injection PCAP:

    python scripts/uav_soc_engine.py \
      --dos-csv PATH_TO_DOS_CSV \
      --mitm-csv PATH_TO_MITM_CSV \
      --injection-pcap PATH_TO_INJECTION_PCAP \
      --output results/offline_alerts.json

Input files must contain the fields expected by the corresponding detection functions.

## Model Details

- DoS model: Random Forest bundle containing the classifier and 12 traffic features.
- MITM configuration: telemetry altitude-difference threshold of 2,500 mm.
- Injection detection: MAVLink command inspection rules.

## Alerts

The live engine writes structured JSON Lines alerts containing a timestamp, detector, severity, message, and evidence.

## Wazuh Integration

Detection alerts are intended for collection by the Wazuh SIEM layer. Refer to the `wazuh-siem` module in the main project repository for integration configuration and custom rules.

## Security and Data Handling

Do not commit virtual environments, credentials, private datasets, raw PCAP captures, or sensitive network information.
