from collections import defaultdict
import time

def extract_flow_features(packets, window_size):
   

    flows = defaultdict(list)

    # -----------------------------
    # 1. FLOW CREATION (5-TUPLE)
    # -----------------------------
    for pkt in packets:
        try:
            if hasattr(pkt, "ip"):
                src_ip = pkt.ip.src
                dst_ip = pkt.ip.dst
                proto    = pkt.transport_layer or "OTHER"
                proto = pkt.transport_layer
                src_port = str(pkt[pkt.transport_layer].srcport) if proto and proto != "OTHER" else "0"
                dst_port = str(pkt[pkt.transport_layer].dstport) if proto and proto != "OTHER" else "0"
            else:
                src_ip   = "unknown"
                dst_ip   = "unknown"
                proto    = "OTHER"
                src_port = "0"
                dst_port = "0"

            flow_id = (src_ip, dst_ip, src_port, dst_port, proto)
            flows[flow_id].append(pkt)

        except:
            continue

    flow_features_list = []

    # -----------------------------
    # 2. FLOW-LEVEL FEATURES
    # -----------------------------
    for flow_id, flow_packets in flows.items():
        src_ip, dst_ip, src_port, dst_port, proto = flow_id

        total_packets = len(flow_packets)
        total_bytes = 0
        syn_count = 0
        ack_count = 0
        fin_count = 0
        rst_count = 0

        start_time = float(flow_packets[0].sniff_timestamp)
        end_time = float(flow_packets[-1].sniff_timestamp)

            

        for pkt in flow_packets:
            try:
                total_bytes += int(pkt.length)
            except:
                pass
            
            if "TCP" in pkt and hasattr(pkt.tcp, "flags"):
                try:
                    flags = int(pkt.tcp.flags, 16)
                    if flags & 0x02: syn_count += 1   # SYN bit
                    if flags & 0x10: ack_count += 1   # ACK bit
                    if flags & 0x01: fin_count += 1   # FIN bit
                    if flags & 0x04: rst_count += 1   # RST bit
                except:
                    pass

            if total_packets <= 2 and (end_time - start_time) < 0.01:
                duration = float(window_size)   # spread over window
            else:
                duration = max(end_time - start_time, 0.0001)
                    
            flow_features = {
                "flow_duration"  : duration,
                "total_packets"  : total_packets,
                "total_bytes"    : total_bytes,
                "packets_per_sec": total_packets / duration,
                "bytes_per_sec"  : total_bytes / duration,
                "syn_count"      : syn_count,
                "ack_count"      : ack_count,
                "fin_count"      : fin_count,
                "rst_count"      : rst_count,

                "src_ip"         : src_ip,
                "dst_ip"         : dst_ip,
                "src_port"       : src_port,
                "dst_port"       : dst_port,
                "protocol"       : proto,
        
            }



        flow_features_list.append(flow_features)

    return flow_features_list
