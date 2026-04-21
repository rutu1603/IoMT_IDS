def rule_based_detection(flow):
    alerts = []

    if flow.get("syn_count", 0) > 50:   # SYN flood
        return True
    if flow.get("rst_count", 0) > 30:   # RST flood
        return True

    return alerts
