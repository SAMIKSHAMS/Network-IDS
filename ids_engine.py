from scapy.all import PcapReader, IP, TCP, UDP, ICMP
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path

import pandas as pd

from ml_predictor import predict_flows


MAX_PCAP_SIZE = 50 * 1024 * 1024
MAX_PACKETS = 250000
MAX_CSV_ROWS = 25000


def analyze_pcap(filename):

    if Path(filename).stat().st_size > MAX_PCAP_SIZE:
        raise ValueError("PCAP exceeds the 50 MiB limit")

    protocols = Counter()
    port_attempts = defaultdict(set)
    syn_count = Counter()
    icmp_count = Counter()
    source_ips = Counter()

    total_packets = 0
    total_bytes = 0
    alerts = []

    with PcapReader(filename) as packets:

        for packet in packets:

            total_packets += 1

            if total_packets > MAX_PACKETS:
                raise ValueError("Packet processing limit exceeded")

            total_bytes += len(packet)

            if TCP in packet:
                protocols["TCP"] += 1

            elif UDP in packet:
                protocols["UDP"] += 1

            elif ICMP in packet:
                protocols["ICMP"] += 1

            else:
                protocols["Other"] += 1

            if IP not in packet:
                continue

            src = packet[IP].src
            dst = packet[IP].dst

            source_ips[src] += 1

            window = int(packet.time) // 10

            key = (src, dst, window)

            if TCP in packet and packet[TCP].flags == "S":

                port_attempts[key].add(packet[TCP].dport)
                syn_count[key] += 1

            if ICMP in packet and packet[ICMP].type == 8:

                icmp_count[key] += 1

    def add_alert(key, attack, severity, count, threshold):

        alerts.append({
            "type": attack,
            "severity": severity,
            "source_ip": key[0],
            "destination_ip": key[1],
            "window_start": key[2] * 10,
            "observed_count": count,
            "threshold": threshold
        })

    # Port scan detection

    for key, ports in port_attempts.items():

        if len(ports) >= 20:

            add_alert(
                key,
                "Possible Port Scan",
                "Medium",
                len(ports),
                20
            )

    # SYN burst detection

    for key, count in syn_count.items():

        if count >= 100:

            add_alert(
                key,
                "Unusual SYN Burst",
                "High",
                count,
                100
            )

    # ICMP burst detection

    for key, count in icmp_count.items():

        if count >= 100:

            add_alert(
                key,
                "Unusual ICMP Burst",
                "Medium",
                count,
                100
            )

    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "total_packets": total_packets,
        "total_bytes": total_bytes,
        "protocols": dict(protocols),
        "top_source_ips": dict(source_ips.most_common(5)),
        "total_alerts": len(alerts),
        "alerts": alerts
    }


# Machine learning analysis

def analyze_flow_csv(filename):

    data = pd.read_csv(
        filename,
        nrows=MAX_CSV_ROWS + 1
    )

    if data.empty:
        raise ValueError("CSV file contains no records")

    if len(data) > MAX_CSV_ROWS:
        raise ValueError("CSV exceeds the 25,000-row limit")

    return predict_flows(data)


# Standalone testing

if __name__ == "__main__":

    report = analyze_pcap("captures/test.pcap")

    print("Total packets:", report["total_packets"])
    print("Total alerts:", report["total_alerts"])
    print("Protocol statistics:", report["protocols"])