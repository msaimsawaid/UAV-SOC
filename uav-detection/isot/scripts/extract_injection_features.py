import subprocess
import pandas as pd
from pathlib import Path

base = Path.home() / "team4_ai/px4_detector"
raw = base / "injection_dataset/raw"
out = base / "injection_dataset/features"
out.mkdir(parents=True, exist_ok=True)

def extract(filename, label):
    cmd = [
        "tshark", "-r", str(raw / filename),
        "-d", "udp.port==18570,mavlink_proto",
        "-d", "udp.port==14550,mavlink_proto",
        "-Y", "mavlink_proto",
        "-T", "fields", "-E", "separator=,",
        "-e", "frame.time_epoch",
        "-e", "udp.srcport", "-e", "udp.dstport",
        "-e", "mavlink_proto.msgid",
        "-e", "mavlink_proto.sysid",
        "-e", "mavlink_proto.compid",
        "-e", "mavlink_proto.COMMAND_LONG_command",
        "-e", "mavlink_proto.COMMAND_LONG_target_system",
        "-e", "mavlink_proto.COMMAND_LONG_target_component"
    ]

    result = subprocess.run(cmd, capture_output=True, text=True, check=True)
    rows = [line.split(",") for line in result.stdout.splitlines() if line.strip()]

    columns = [
        "timestamp", "src_port", "dst_port", "msgid",
        "sysid", "compid", "command_id",
        "target_system", "target_component"
    ]

    df = pd.DataFrame(rows, columns=columns)
    df["label"] = label
    return df

normal = extract("normal_injection.pcap", 0)
attack = extract("land_injection.pcap", 1)

combined = pd.concat([normal, attack], ignore_index=True)
combined.to_csv(out / "injection_messages.csv", index=False)

print("Normal MAVLink records:", len(normal))
print("Attack MAVLink records:", len(attack))
print("Command ID 21 records:", (combined["command_id"] == "21").sum())
print("Saved:", out / "injection_messages.csv")
