import argparse
import json
import math
import os
import subprocess
from collections import Counter
from io import StringIO
import joblib
import numpy as np
import pandas as pd

WINDOW_SIZE = 10  # ISOT dataset uses ~10-packet micro-flows (Number ~ 6.5-10)

def shannon_entropy(hex_payloads):
    raw_bytes = bytearray()
    for h in hex_payloads:
        if isinstance(h, str) and h:
            clean = h.replace(":", "")
            try:
                raw_bytes.extend(bytes.fromhex(clean))
            except ValueError:
                pass
    if not raw_bytes:
        return 0.0
    counts = Counter(raw_bytes)
    total = len(raw_bytes)
    return -sum((c / total) * math.log2(c / total) for c in counts.values())

def parse_hex_flag(series):
    def conv(v):
        if pd.isna(v) or v == "":
            return 0
        s = str(v).strip()
        try:
            return int(s, 16) if s.startswith("0x") else int(float(s))
        except ValueError:
            return 0
    return series.apply(conv).to_numpy()

def extract_isot_features_from_pcap(pcap_path):
    cmd = [
        "tshark", "-r", pcap_path, "-T", "fields",
        "-E", "header=y", "-E", "separator=,", "-E", "quote=d",
        "-e", "frame.time_epoch", "-e", "frame.len", "-e", "ip.proto",
        "-e", "ip.src", "-e", "ip.dst",
        "-e", "udp.srcport", "-e", "udp.dstport",
        "-e", "tcp.srcport", "-e", "tcp.dstport",
        "-e", "tcp.flags.fin", "-e", "tcp.flags.syn", "-e", "tcp.flags.reset",
        "-e", "tcp.flags.push", "-e", "tcp.flags.ack", "-e", "tcp.flags.urg",
        "-e", "tcp.flags.ece", "-e", "tcp.flags.cwr",
        "-e", "ip.ttl", "-e", "ip.flags.mf", "-e", "tcp.seq",
        "-e", "udp.length", "-e", "tcp.len", "-e", "data.data"
    ]
    res = subprocess.run(cmd, capture_output=True, text=True, check=True)
    df = pd.read_csv(StringIO(res.stdout), low_memory=False)
    df["frame.time_epoch"] = pd.to_numeric(df["frame.time_epoch"], errors="coerce")
    df["frame.len"] = pd.to_numeric(df["frame.len"], errors="coerce")
    df = df.dropna(subset=["frame.time_epoch", "frame.len"]).reset_index(drop=True)

    rows = []
    for start in range(0, len(df) - WINDOW_SIZE + 1, WINDOW_SIZE):
        w = df.iloc[start:start + WINDOW_SIZE]
        ts = w["frame.time_epoch"].to_numpy()
        lens = w["frame.len"].to_numpy(dtype=float)
        dur = max(float(ts[-1] - ts[0]), 1e-6)
        iat = np.diff(ts)
        mean_iat = float(np.mean(iat)) if len(iat) else 1e-6

        protos = pd.to_numeric(w["ip.proto"], errors="coerce").fillna(0).to_numpy()
        udp_mask = (protos == 17)
        tcp_mask = (protos == 6)
        icmp_mask = (protos == 1)

        # Payload lengths
        udp_len = pd.to_numeric(w["udp.length"], errors="coerce").fillna(8) - 8
        tcp_len = pd.to_numeric(w["tcp.len"], errors="coerce").fillna(0)
        payloads = np.where(udp_mask, np.maximum(udp_len, 0), np.where(tcp_mask, tcp_len, np.maximum(lens - 28, 0)))

        # Drone port (most frequent dst/src port in window)
        ports = pd.concat([
            pd.to_numeric(w["udp.dstport"], errors="coerce"),
            pd.to_numeric(w["udp.srcport"], errors="coerce"),
            pd.to_numeric(w["tcp.dstport"], errors="coerce"),
            pd.to_numeric(w["tcp.srcport"], errors="coerce")
        ]).dropna()
        drone_port = float(ports.mode().iloc[0]) if not ports.empty else 14550.0

        # Split incoming/outgoing relative to first source IP
        first_src = w["ip.src"].iloc[0]
        src_mask = (w["ip.src"] == first_src).to_numpy()
        s_lens = lens[src_mask] if np.any(src_mask) else lens
        d_lens = lens[~src_mask] if np.any(~src_mask) else np.array([0.0])

        fin_f = parse_hex_flag(w["tcp.flags.fin"])
        syn_f = parse_hex_flag(w["tcp.flags.syn"])
        rst_f = parse_hex_flag(w["tcp.flags.reset"])
        psh_f = parse_hex_flag(w["tcp.flags.push"])
        ack_f = parse_hex_flag(w["tcp.flags.ack"])
        urg_f = parse_hex_flag(w["tcp.flags.urg"])
        ece_f = parse_hex_flag(w["tcp.flags.ece"])
        cwr_f = parse_hex_flag(w["tcp.flags.cwr"])

        avg_len = float(np.mean(lens))
        std_len = float(np.std(lens))
        s_avg = float(np.mean(s_lens))
        d_avg = float(np.mean(d_lens))
        cov_val = float(np.cov(s_lens, d_lens[:len(s_lens)])[0, 1]) if len(s_lens) > 1 and len(d_lens) >= len(s_lens) else 0.0

        row = {
            "Payload_Length": float(np.mean(payloads)),
            "Var_Payload": float(np.var(payloads)),
            "Protocol Type": float(np.mean(protos)),
            "Duration": float(pd.to_numeric(w["ip.ttl"], errors="coerce").fillna(64).mean()),
            "Entropy": shannon_entropy(w["data.data"].tolist()),
            "Drone_port": drone_port,
            "Rate": float(len(w) / dur),
            "Srate": float(np.sum(src_mask) / dur),
            "Drate": float(np.sum(~src_mask) / dur),
            "fin_flag_number": float(np.mean(fin_f)),
            "syn_flag_number": float(np.mean(syn_f)),
            "rst_flag_number": float(np.mean(rst_f)),
            "psh_flag_number": float(np.mean(psh_f)),
            "ack_flag_number": float(np.mean(ack_f)),
            "urg_flag_number": float(np.mean(urg_f)),
            "ece_flag_number": float(np.mean(ece_f)),
            "cwr_flag_number": float(np.mean(cwr_f)),
            "ack_count": float(np.sum(ack_f)),
            "syn_count": float(np.sum(syn_f)),
            "fin_count": float(np.sum(fin_f)),
            "urg_count": float(np.sum(urg_f)),
            "rst_count": float(np.sum(rst_f)),
            "std_duration": float(np.std(ts)),
            "CoAP": 0.0, "HTTP": 0.0, "HTTPS": 0.0, "DNS": 0.0,
            "Telnet": 0.0, "SMTP": 0.0, "SSH": 0.0, "IRC": 0.0,
            "TCP": float(np.mean(tcp_mask)),
            "UDP": float(np.mean(udp_mask)),
            "DHCP": 0.0, "ARP": 0.0,
            "ICMP": float(np.mean(icmp_mask)),
            "IGMP": 0.0, "IPv": 1.0, "LLC": 1.0,
            "Tot sum": float(np.sum(lens)),
            "Min": float(np.min(lens)),
            "Max": float(np.max(lens)),
            "AVG": avg_len,
            "Std": std_len,
            "Tot size": avg_len,
            "IAT": mean_iat,
            "Number": float(len(w)),
            "Magnitue": float(math.sqrt(max(s_avg + d_avg, 0.0))),
            "Radius": float(math.sqrt(max(np.var(s_lens) + np.var(d_lens), 0.0))),
            "Covariance": 0.0 if np.isnan(cov_val) else cov_val,
            "Variance": float(np.var(s_lens) / max(np.var(d_lens), 1e-6)) if np.var(d_lens) > 0 else 1.0,
            "Weight": float(np.sum(src_mask) * max(np.sum(~src_mask), 1)),
            "DS status": 50.5,
            "Fragments": float(parse_hex_flag(w["ip.flags.mf"]).mean()),
            "Sequence number": float(pd.to_numeric(w["tcp.seq"], errors="coerce").fillna(0).mean()),
            "flow_idle_time": float(np.max(iat)) if len(iat) else 0.0,
            "flow_active_time": dur
        }
        rows.append(row)
    return pd.DataFrame(rows)

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("pcap", help="Path to input .pcap file")
    parser.add_argument("--model", default="/home/saim/team4_ai/team4_isot_multiclass_rf.joblib")
    parser.add_argument("--output", required=True, help="Output CSV path")
    parser.add_argument("--soc-log", default="/home/saim/team4_ai/uav_ml_soc_alerts.json")
    args = parser.parse_args()

    bundle = joblib.load(args.model)
    clf = bundle["model"]
    features = bundle["features"]
    class_names = bundle["class_names"]

    print(f"[*] Extracting 57 ISOT features from: {args.pcap}")
    feat_df = extract_isot_features_from_pcap(args.pcap)
    X = feat_df[features].replace([np.inf, -np.inf], np.nan).fillna(0.0)

    preds = clf.predict(X)
    probs = clf.predict_proba(X)

    feat_df["predicted_class"] = [class_names[p] for p in preds]
    feat_df["confidence"] = np.max(probs, axis=1)
    feat_df.to_csv(args.output, index=False)

    counts = feat_df["predicted_class"].value_counts().to_dict()
    print(f"[+] Windows analyzed: {len(feat_df)}")
    print(f"[+] Prediction breakdown: {counts}")
    print(f"[+] Saved predictions CSV: {args.output}")

    # Write SOC integration JSON event for Wazuh logcollector
    alert_event = {
        "integration": "uav-ml-detector",
        "source_pcap": os.path.basename(args.pcap),
        "total_windows": int(len(feat_df)),
        "class_distribution": {k: int(v) for k, v in counts.items()},
        "dominant_prediction": max(counts, key=counts.get) if counts else "Unknown"
    }
    with open(args.soc_log, "a") as jf:
        jf.write(json.dumps(alert_event) + "\n")
    print(f"[+] Appended SOC JSON alert to: {args.soc_log}")

if __name__ == "__main__":
    main()
