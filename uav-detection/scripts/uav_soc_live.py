import argparse
import csv
import json
import time
from collections import defaultdict, deque
from datetime import datetime, timezone
from pathlib import Path

import joblib
import pandas as pd
from scapy.all import sniff, UDP, IP
from pymavlink.dialects.v20 import common as mavlink


BASE = Path(__file__).resolve().parent.parent

DOS_MODEL_PATH = BASE / "models/px4_udp_dos_rf.joblib"
MITM_MODEL_PATH = BASE / "mitm_dataset/models/mitm_integrity_v2.joblib"

TRUSTED_SOURCES = {(255, 190): "QGC"}

AUTHORIZED_COMMANDS = {
    (255, 190, 400): "MAV_CMD_COMPONENT_ARM_DISARM"
}

MITM_ORIGINAL = (18571, 14551)
MITM_FORWARDED = (14551, 14552)

INJECTION_PORTS = {18570, 14550}


parser = argparse.ArgumentParser(
    description="Unified real-time PX4 UAV SOC engine"
)
parser.add_argument("--interface", default="lo")
parser.add_argument("--dos-threshold", type=float, default=0.5)
parser.add_argument(
    "--output",
    default="results/uav_soc_live_alerts.jsonl"
)
args = parser.parse_args()


# Load existing detection models
dos_bundle = joblib.load(DOS_MODEL_PATH)
dos_model = dos_bundle["model"]
dos_features = dos_bundle["features"]

mitm_model = joblib.load(MITM_MODEL_PATH)
MITM_THRESHOLD = mitm_model["threshold_mm"]


# Output setup
OUTPUT = Path(args.output)
OUTPUT.parent.mkdir(parents=True, exist_ok=True)

alert_file = open(OUTPUT, "a", buffering=1)

def emit_alert(detector, severity, message, evidence):
    alert = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "detector": detector,
        "severity": severity,
        "message": message,
        "evidence": evidence
    }

    alert_file.write(json.dumps(alert) + "\n")

    print(
        f"[SOC ALERT] {severity} | {detector} | {message}",
        flush=True
    )


# DoS packet windows
dos_windows = defaultdict(list)


def process_dos_window(window, packets):
    if not packets:
        return

    df = pd.DataFrame(
        packets,
        columns=[
            "timestamp", "length", "src_ip",
            "dst_ip", "src_port", "dst_port"
        ]
    )

    features = {
        "packet_count": len(df),
        "mean_packet_length": df["length"].mean(),
        "std_packet_length": df["length"].std(),
        "min_packet_length": df["length"].min(),
        "max_packet_length": df["length"].max(),
        "unique_sources": df["src_ip"].nunique(),
        "unique_destinations": df["dst_ip"].nunique(),
        "unique_src_ports": df["src_port"].nunique(),
        "unique_dst_ports": df["dst_port"].nunique(),
        "port_14550_count": (df["dst_port"] == 14550).sum(),
        "port_14550_ratio": (df["dst_port"] == 14550).mean(),
        "packet_rate": len(df)
    }

    row = pd.DataFrame(
        [[features[name] for name in dos_features]],
        columns=dos_features
    )

    probabilities = dos_model.predict_proba(row)[0]
    attack_index = list(dos_model.classes_).index(1)
    probability = float(probabilities[attack_index])

    prediction = (
        "DOS_ALERT"
        if probability >= args.dos_threshold
        else "NORMAL"
    )

    print(
        f"[DoS {prediction}] "
        f"Packets/sec={len(df)} "
        f"Probability={probability:.3f}",
        flush=True
    )

    if prediction == "DOS_ALERT":
        emit_alert(
            "DoS",
            "HIGH",
            "UDP traffic window classified as DoS",
            {
                "window": int(window),
                "packet_count": int(len(df)),
                "packet_rate": int(len(df)),
                "port_14550_ratio": float(
                    features["port_14550_ratio"]
                ),
                "dos_probability": probability
            }
        )


def flush_dos_windows(current_window):
    completed = [
        window for window in dos_windows
        if window < current_window
    ]

    for window in sorted(completed):
        process_dos_window(
            window,
            dos_windows.pop(window)
        )


# MITM pairing state
pending = defaultdict(deque)

counts = {
    "dos_windows": 0,
    "injection_messages": 0,
    "mitm_matched": 0,
    "mitm_alerts": 0,
    "soc_alerts": 0
}


def analyze_mavlink(payload, sport, dport):
    try:
        messages = mavlink.MAVLink(None).parse_buffer(payload) or []
    except Exception:
        return

    for msg in messages:

        # Injection detection
        if (
            msg.get_type() == "COMMAND_LONG"
            and (sport in INJECTION_PORTS or dport in INJECTION_PORTS)
        ):
            counts["injection_messages"] += 1

            source_system = msg.get_srcSystem()
            source_component = msg.get_srcComponent()
            command_id = int(msg.command)

            source = (source_system, source_component)
            authorized_key = (
                source_system, source_component, command_id
            )

            if authorized_key in AUTHORIZED_COMMANDS:
                status = "AUTHORIZED"
                severity = None
                reason = AUTHORIZED_COMMANDS[authorized_key]

            elif source_component == 0:
                status = "SUSPICIOUS"
                severity = "HIGH"
                reason = "UNTRUSTED_SOURCE_COMPONENT"

            elif source not in TRUSTED_SOURCES:
                status = "SUSPICIOUS"
                severity = "HIGH"
                reason = "Unrecognized source identity"

            else:
                status = "REVIEW"
                severity = "MEDIUM"
                reason = "Unrecognized command from trusted source"

            print(
                f"[Injection {status}] "
                f"Source={source_system}:{source_component} "
                f"Command={command_id}",
                flush=True
            )

            if severity:
                emit_alert(
                    "Injection",
                    severity,
                    "Suspicious MAVLink command detected",
                    {
                        "source_system": source_system,
                        "source_component": source_component,
                        "command_id": command_id,
                        "target_system": msg.target_system,
                        "target_component": msg.target_component,
                        "reason": reason
                    }
                )

        # MITM detection
        if (
            msg.get_type() != "GLOBAL_POSITION_INT"
            or (sport, dport) not in [
                MITM_ORIGINAL, MITM_FORWARDED
            ]
        ):
            continue

        boot_time = int(msg.time_boot_ms)
        altitude = int(msg.alt)

        if (sport, dport) == MITM_ORIGINAL:
            pending[boot_time].append(altitude)
            continue

        if not pending[boot_time]:
            continue

        original_alt = pending[boot_time].popleft()

        if not pending[boot_time]:
            del pending[boot_time]

        delta = abs(altitude - original_alt)

        counts["mitm_matched"] += 1

        if delta > MITM_THRESHOLD:
            counts["mitm_alerts"] += 1

            emit_alert(
                "MITM",
                "HIGH",
                "Telemetry integrity mismatch detected",
                {
                    "time_boot_ms": boot_time,
                    "original_alt": original_alt,
                    "forwarded_alt": altitude,
                    "altitude_delta_mm": delta,
                    "threshold_mm": MITM_THRESHOLD
                }
            )
        else:
            print(
                f"[MITM NORMAL] Delta={delta} mm",
                flush=True
            )


def process_packet(packet):
    if UDP not in packet or IP not in packet:
        return

    udp = packet[UDP]

    sport = int(udp.sport)
    dport = int(udp.dport)

    timestamp = float(packet.time)

    # DoS detector: all IPv4 UDP packets
    window = int(timestamp)

    dos_windows[window].append([
        timestamp,
        len(packet),
        packet[IP].src,
        packet[IP].dst,
        sport,
        dport
    ])

    # MAVLink detectors
    if (
        (sport, dport) in [
            MITM_ORIGINAL, MITM_FORWARDED
        ]
        or sport in INJECTION_PORTS
        or dport in INJECTION_PORTS
    ):
        analyze_mavlink(
            bytes(udp.payload),
            sport,
            dport
        )


def main():
    print("\n========== UAV LIVE SOC ENGINE ==========")
    print("[+] Interface:", args.interface)
    print("[+] DoS model loaded")
    print("[+] MITM threshold:", MITM_THRESHOLD, "mm")
    print("[+] Injection rules loaded")
    print("[+] Shared UDP packet capture started")
    print("[+] Central alert file:", OUTPUT)
    print("[+] Press Ctrl+C to stop.\n")

    try:
        while True:
            sniff(
                iface=args.interface,
                filter="udp",
                prn=process_packet,
                store=False,
                timeout=1
            )

            flush_dos_windows(int(time.time()))

    except KeyboardInterrupt:
        print("\n[+] Stopping UAV SOC engine...")

    finally:
        # Process remaining DoS windows
        for window in sorted(dos_windows):
            process_dos_window(
                window,
                dos_windows[window]
            )

        alert_file.close()

        print("\n========== SOC SUMMARY ==========")
        print("MITM matched packets:", counts["mitm_matched"])
        print("MITM alerts:", counts["mitm_alerts"])
        print("Injection messages:", counts["injection_messages"])
        print("Central alerts saved:", OUTPUT)


if __name__ == "__main__":
    main()
