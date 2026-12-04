import argparse
import json
import subprocess
from pathlib import Path
from datetime import datetime, timezone

import joblib
import pandas as pd

BASE = Path(__file__).resolve().parent.parent


def add_alert(alerts, detector, severity, message, evidence):
    alerts.append({
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "detector": detector,
        "severity": severity,
        "message": message,
        "evidence": evidence
    })


def detect_dos(path, alerts):
    model_path = BASE / "models/px4_udp_dos_rf.joblib"
    bundle = joblib.load(model_path)
    df = pd.read_csv(path)

    missing = set(bundle["features"]) - set(df.columns)
    if missing:
        raise ValueError(f"DoS CSV missing features: {missing}")

    X = df[bundle["features"]].fillna(0)
    predictions = bundle["model"].predict(X)

    for index, prediction in enumerate(predictions):
        if int(prediction) == 1:
            row = df.iloc[index]
            add_alert(
                alerts, "DoS", "HIGH",
                "UDP traffic window classified as DoS",
                {
                    "window": int(row["window"]),
                    "packet_rate": float(row["packet_rate"]),
                    "packet_count": int(row["packet_count"])
                }
            )

    print(f"[DoS] Checked {len(df)} traffic windows.")


def detect_mitm(path, alerts):
    model_path = BASE / "mitm_dataset/models/mitm_integrity_v2.joblib"
    model = joblib.load(model_path)
    df = pd.read_csv(path)

    threshold = model["threshold_mm"]

    # Already-paired telemetry CSV
    if "altitude_delta_mm" in df.columns:
        delta = df["altitude_delta_mm"].abs()

    elif (
        "mavlink_proto.GLOBAL_POSITION_INT_alt_original" in df.columns
        and "mavlink_proto.GLOBAL_POSITION_INT_alt_forwarded" in df.columns
    ):
        original = "mavlink_proto.GLOBAL_POSITION_INT_alt_original"
        forwarded = "mavlink_proto.GLOBAL_POSITION_INT_alt_forwarded"
        delta = (df[forwarded] - df[original]).abs()

    # Raw validation CSV: pair original and forwarded packets
    else:
        key = "mavlink_proto.GLOBAL_POSITION_INT_time_boot_ms"
        alt = "mavlink_proto.GLOBAL_POSITION_INT_alt"

        required = {key, alt, "udp.srcport", "udp.dstport"}
        if not required.issubset(df.columns):
            raise ValueError("MITM CSV does not contain the required raw telemetry fields.")

        original = df[
            (df["udp.srcport"] == 18571) &
            (df["udp.dstport"] == 14551)
        ][[key, alt]].drop_duplicates(subset=[key])

        forwarded = df[
            (df["udp.srcport"] == 14551) &
            (df["udp.dstport"] == 14552)
        ][[key, alt]].drop_duplicates(subset=[key])

        pairs = original.merge(
            forwarded, on=key, suffixes=("_original", "_forwarded")
        )

        if pairs.empty:
            raise ValueError("No matching original/forwarded telemetry packets found.")

        delta = (
            pairs[f"{alt}_forwarded"] -
            pairs[f"{alt}_original"]
        ).abs()

    suspicious = delta > threshold

    if suspicious.any():
        add_alert(
            alerts, "MITM", "HIGH",
            "Telemetry integrity mismatch detected",
            {
                "matched_packets": int(len(delta)),
                "suspicious_packets": int(suspicious.sum()),
                "maximum_altitude_delta_mm": float(delta.max()),
                "threshold_mm": threshold
            }
        )

    print(
        f"[MITM] Checked {len(delta)} pairs; "
        f"{int(suspicious.sum())} suspicious."
    )

def detect_injection(path, alerts):
    cmd = [
        "tshark", "-r", str(path),
        "-d", "udp.port==18570,mavlink_proto",
        "-d", "udp.port==14550,mavlink_proto",
        "-Y", "mavlink_proto.msgid == 76",
        "-T", "fields", "-E", "separator=,",
        "-e", "frame.number",
        "-e", "mavlink_proto.sysid",
        "-e", "mavlink_proto.compid",
        "-e", "mavlink_proto.COMMAND_LONG_command",
        "-e", "mavlink_proto.COMMAND_LONG_target_system",
        "-e", "mavlink_proto.COMMAND_LONG_target_component"
    ]

    result = subprocess.run(
        cmd, capture_output=True, text=True, check=True
    )

    for line in result.stdout.splitlines():
        fields = line.split(",")
        if len(fields) != 6:
            continue

        frame, sysid, compid, command, target_sys, target_comp = fields

        if compid == "0":
            add_alert(
                alerts, "Injection", "HIGH",
                "Suspicious MAVLink command from unknown component",
                {
                    "frame": frame,
                    "source_system": sysid,
                    "source_component": compid,
                    "command_id": command,
                    "target_system": target_sys,
                    "target_component": target_comp
                }
            )
        elif not (compid == "190" and command == "400"):
            add_alert(
                alerts, "Injection", "MEDIUM",
                "Unrecognized MAVLink command/source combination",
                {
                    "frame": frame,
                    "source_system": sysid,
                    "source_component": compid,
                    "command_id": command
                }
            )

    print("[Injection] Inspected COMMAND_LONG messages.")


def main():
    parser = argparse.ArgumentParser(
        description="Unified offline PX4 UAV SOC detection engine"
    )
    parser.add_argument("--dos-csv", required=True)
    parser.add_argument("--mitm-csv", required=True)
    parser.add_argument("--injection-pcap", required=True)
    parser.add_argument("--output", default="results/uav_soc_alerts")

    args = parser.parse_args()

    alerts = []

    detect_dos(Path(args.dos_csv), alerts)
    detect_mitm(Path(args.mitm_csv), alerts)
    detect_injection(Path(args.injection_pcap), alerts)

    output = BASE / args.output
    output.parent.mkdir(parents=True, exist_ok=True)

    with open(output.with_suffix(".json"), "w") as f:
        json.dump(alerts, f, indent=4)

    csv_rows = []
    for alert in alerts:
        row = {
            "timestamp": alert["timestamp"],
            "detector": alert["detector"],
            "severity": alert["severity"],
            "message": alert["message"]
        }
        if isinstance(alert["evidence"], dict):
            row.update(alert["evidence"])
        else:
            row["evidence"] = alert["evidence"]
        csv_rows.append(row)

    pd.DataFrame(csv_rows).to_csv(
        output.with_suffix(".csv"), index=False
    )

    print("\n========== UAV SOC SUMMARY ==========")
    print("Total alerts:", len(alerts))

    for detector in ["DoS", "MITM", "Injection"]:
        count = sum(a["detector"] == detector for a in alerts)
        print(f"{detector} alerts: {count}")

    print("\nReports saved:")
    print(output.with_suffix(".json"))
    print(output.with_suffix(".csv"))


if __name__ == "__main__":
    main()
