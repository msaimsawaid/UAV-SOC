import subprocess
import pandas as pd
import numpy as np
import argparse

parser = argparse.ArgumentParser()
parser.add_argument("--pcap", required=True)
parser.add_argument("--output", required=True)
args = parser.parse_args()

fields = [
    "frame.time_epoch", "frame.len",
    "ip.src", "ip.dst",
    "udp.srcport", "udp.dstport"
]

cmd = ["tshark", "-r", args.pcap, "-Y", "udp",
       "-T", "fields", "-E", "separator=\t"]

for field in fields:
    cmd.extend(["-e", field])

result = subprocess.run(cmd, capture_output=True, text=True, check=True)

rows = []
for line in result.stdout.splitlines():
    p = line.split("\t")
    if len(p) != 6 or not p[0]:
        continue
    try:
        rows.append([
            float(p[0]), int(p[1]), p[2], p[3],
            int(p[4]), int(p[5])
        ])
    except ValueError:
        continue

df = pd.DataFrame(rows, columns=[
    "timestamp", "length", "src_ip", "dst_ip", "src_port", "dst_port"
])

df["window"] = (df["timestamp"] - df["timestamp"].min()).astype(float).floordiv(1).astype(int)

features = df.groupby("window").agg(
    packet_count=("length", "count"),
    mean_packet_length=("length", "mean"),
    std_packet_length=("length", "std"),
    min_packet_length=("length", "min"),
    max_packet_length=("length", "max"),
    unique_sources=("src_ip", "nunique"),
    unique_destinations=("dst_ip", "nunique"),
    unique_src_ports=("src_port", "nunique"),
    unique_dst_ports=("dst_port", "nunique"),
    port_14550_count=("dst_port", lambda x: (x == 14550).sum()),
    port_14550_ratio=("dst_port", lambda x: (x == 14550).mean()),
).reset_index()

features["packet_rate"] = features["packet_count"]

features.to_csv(args.output, index=False)
print("UDP packets:", len(df))
print("One-second windows:", len(features))
print("Features:", len(features.columns))
print("Saved:", args.output)
print(features.head())
