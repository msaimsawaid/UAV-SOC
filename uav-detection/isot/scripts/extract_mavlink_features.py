
#!/usr/bin/env python3

import argparse
import subprocess
import sys
from collections import Counter

import numpy as np
import pandas as pd


FIELDS = [
    "frame.time_epoch",
    "frame.len",
    "ip.src",
    "ip.dst",
    "udp.srcport",
    "udp.dstport",
    "mavlink_proto.msgid",
    "mavlink_proto.sequence",
    "mavlink_proto.sysid",
    "mavlink_proto.compid",
]


def extract_packets(pcap):
    command = [
        "tshark", "-r", pcap,
        "-Y", "mavlink_proto",
        "-T", "fields",
        "-E", "separator=,",
        "-E", "quote=d",
        "-E", "occurrence=f",
    ]

    for field in FIELDS:
        command.extend(["-e", field])

    result = subprocess.run(
        command,
        capture_output=True,
        text=True
    )

    if result.returncode != 0:
        raise RuntimeError(result.stderr)

    from io import StringIO

    columns = [
        "timestamp", "length", "src_ip", "dst_ip",
        "src_port", "dst_port", "msgid",
        "sequence", "sysid", "compid"
    ]

    df = pd.read_csv(
        StringIO(result.stdout),
        names=columns,
        header=None
    )

    if df.empty:
        raise ValueError("No decoded MAVLink packets found.")

    numeric = [
        "timestamp", "length", "src_port", "dst_port",
        "msgid", "sequence", "sysid", "compid"
    ]

    for col in numeric:
        df[col] = pd.to_numeric(df[col], errors="coerce")

    df = df.dropna(subset=numeric)
    df = df.sort_values("timestamp").reset_index(drop=True)

    return df


def calculate_features(df):
    df["window"] = (
        (df["timestamp"] - df["timestamp"].min()).astype(float)
    ).floordiv(1.0).astype(int)

    rows = []

    for window, group in df.groupby("window"):
        group = group.sort_values("timestamp")

        lengths = group["length"].to_numpy(dtype=float)
        times = group["timestamp"].to_numpy(dtype=float)

        iat = np.diff(times)
        counts = Counter(group["msgid"].astype(int))

        # Sequence analysis, separated by sender identity.
        gaps = []
        duplicates = 0

        for _, sender in group.groupby(["src_ip", "dst_ip", "src_port", "dst_port", "sysid", "compid"]):
            seq = sender["sequence"].astype(int).to_numpy()

            if len(seq) > 1:
                delta = (np.diff(seq) % 256)
                gaps.extend(np.maximum(delta - 1, 0).tolist())
                duplicates += int(np.sum(delta == 0))

        row = {
            "window": int(window),
            "packet_count": len(group),
            "packet_rate": len(group),
            "mean_packet_length": float(np.mean(lengths)),
            "std_packet_length": float(np.std(lengths)),
            "min_packet_length": float(np.min(lengths)),
            "max_packet_length": float(np.max(lengths)),
            "mean_iat": float(np.mean(iat)) if len(iat) else 0.0,
            "std_iat": float(np.std(iat)) if len(iat) else 0.0,
            "unique_message_ids": int(group["msgid"].nunique()),
            "unique_system_ids": int(group["sysid"].nunique()),
            "unique_component_ids": int(group["compid"].nunique()),
            "unique_sources": int(group["src_ip"].nunique()),
            "unique_destinations": int(group["dst_ip"].nunique()),
            "unique_src_ports": int(group["src_port"].nunique()),
            "unique_dst_ports": int(group["dst_port"].nunique()),
            "sequence_gap_count": int(sum(gaps)),
            "duplicate_sequence_count": duplicates,
            "mavlink_message_rate": len(group),
        }

        # Preserve the most common message IDs as individual features.
        for msgid in range(0, 256):
            row[f"msgid_{msgid}_count"] = counts.get(msgid, 0)

        rows.append(row)

    return pd.DataFrame(rows)


def main():
    parser = argparse.ArgumentParser(
        description="Extract PX4 MAVLink features from a PCAP."
    )

    parser.add_argument("--pcap", required=True)
    parser.add_argument("--output", required=True)

    args = parser.parse_args()

    try:
        packets = extract_packets(args.pcap)
        features = calculate_features(packets)

        features.to_csv(args.output, index=False)

        print(f"Packets extracted: {len(packets)}")
        print(f"One-second windows: {len(features)}")
        print(f"Feature columns: {len(features.columns)}")
        print(f"Saved: {args.output}")

        print("\nFirst five windows:")
        print(features.head().to_string(index=False))

    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
