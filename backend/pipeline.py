import json
from datetime import datetime
from collections import deque
from capture.live_capture import capture_packets
from features.window_buffer import PacketWindow
from features.flow_feature_extractor import extract_flow_features
from detection.threshold_engine import threshold_check
from detection.rule_engine import rule_based_detection
from detection.ml_detector import ml_detect

# ── ML feature names only — NOT src_ip/port etc ──────────────
ML_FEATURES = [
    "flow_duration", "total_packets", "total_bytes",
    "packets_per_sec", "bytes_per_sec",
    "syn_count", "ack_count", "fin_count", "rst_count",
]

def get_threat_type(flow):
    pps   = flow.get("packets_per_sec", 0)
    bps   = flow.get("bytes_per_sec",   0)
    syn   = flow.get("syn_count",       0)
    pkts  = flow.get("total_packets",   0)
    dur   = flow.get("flow_duration",   0)

    if pps > 5000:   return "High-Volume Packet Flood (possible DoS/DDoS)"
    elif pps > 1000: return "Elevated Packet Rate — suspicious traffic"
    elif bps > 1_000_000: return "Abnormal Data Volume — possible exfiltration"
    elif syn > 500:  return "Abnormal TCP Flag Pattern (possible SYN flood)"
    elif pkts == 1 and dur < 0.001: return "Single-packet anomaly"
    else:            return "Traffic pattern outside normal baseline"

def write_live_data(flow, prediction, stage="threshold_pass",
                    severity="None", score=0.0, threat_type=""):

    bps = flow.get("bytes_per_sec", 0)
    if bps >= 1_000_000: bw = f"{bps/1_000_000:.1f} MB/s"
    elif bps >= 1_000:   bw = f"{bps/1_000:.1f} KB/s"
    else:                bw = f"{bps:.0f} B/s"

    dur = flow.get("flow_duration", 0)
    dur_str = f"{dur*1000:.1f} ms" if dur < 1 else f"{dur:.2f} s"

    if prediction == 0:    status = "Rule Alert"
    elif prediction == -1: status = "Anomalous"
    else:                  status = "Normal"

    data = {
        "timestamp"       : datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "status"          : status,
        "detection_stage" : stage,
        "severity"        : severity,
        "score"           : round(float(score), 4),
        "threat_type"     : threat_type,
        # ── IP and port — now taken directly from flow dict ──
        "src_ip"          : flow.get("src_ip",   "unknown"),
        "dst_ip"          : flow.get("dst_ip",   "unknown"),
        "src_port"        : flow.get("src_port", "0"),
        "dst_port"        : flow.get("dst_port", "0"),
        "protocol"        : flow.get("protocol", "OTHER"),
        "readable"        : {
            "bandwidth"    : bw,
            "duration"     : dur_str,
            "packet_rate"  : f"{flow.get('packets_per_sec',0):.1f} pps",
            "total_packets": int(flow.get("total_packets", 0)),
            "total_bytes"  : int(flow.get("total_bytes",   0)),
        },
        "features": {k: flow[k] for k in ML_FEATURES if k in flow},
    }

    with open("live_data.json", "w") as f:
        json.dump(data, f, indent=4)

# ── Main loop ─────────────────────────────────────────────────
packet_queue = deque()
window       = PacketWindow(window_size=5)

print("[+] IoMT IDS started", flush=True)
print("[+] Window size: 5 seconds", flush=True)
print("-" * 60, flush=True)

while True:
    capture_packets(packet_queue, duration=1)

    while packet_queue:
        window.add_packet(packet_queue.popleft())

    if not window.is_window_complete():
        continue

    packets            = window.flush()
    flow_features_list = extract_flow_features(packets, window_size=window.window_size)

    print(f"\n[WINDOW] {len(packets)} packets → {len(flow_features_list)} flows", flush=True)

    for i, flow in enumerate(flow_features_list):

        # src/dst now come directly from flow dict (fixed unknown issue)
        src = flow.get("src_ip",   "unknown")
        dst = flow.get("dst_ip",   "unknown")
        pps = flow.get("packets_per_sec", 0)
        bps = flow.get("bytes_per_sec",   0)
        proto = flow.get("protocol", "OTHER")

        print(f"\n  Flow {i}: {src}:{flow.get('src_port','?')} → "
              f"{dst}:{flow.get('dst_port','?')} | {proto} | "
              f"pps={pps:.1f}", flush=True)

        # Extract only ML features for detection
        ml_flow = {k: flow[k] for k in ML_FEATURES if k in flow}

        # ── Stage 1: Rule check ───────────────────────────────
        rule_alerts = rule_based_detection(ml_flow)
        if rule_alerts:
            print(f"  ├─ RULE: {rule_alerts[0]}", flush=True)
            write_live_data(flow, 0, "rule", "Medium", 0.0, str(rule_alerts[0]))
            continue

        # ── Stage 2: Threshold check ──────────────────────────
        if not threshold_check(ml_flow):
            print(f"  ├─ THRESHOLD: Normal — IF skipped", flush=True)
            write_live_data(flow, 1, "threshold_pass", "None", 0.0, "")
            continue

        # ── Stage 3: IF on demand ─────────────────────────────
        print(f"  ├─ THRESHOLD: Suspicious → running IF...", flush=True)
        result = ml_detect(ml_flow)

        if result["is_anomaly"]:
            threat = get_threat_type(ml_flow)
            print(f"  ├─ IF: ANOMALY | {result['severity']} | score={result['score']}", flush=True)
            write_live_data(flow, -1, "deep_analysis",
                            result["severity"], result["score"], threat)
        else:
            print(f"  ├─ IF: Benign (threshold false alarm)", flush=True)
            write_live_data(flow, 1, "fast_check", "None", result["score"], "")