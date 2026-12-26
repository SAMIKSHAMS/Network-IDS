import json
from datetime import datetime, timezone

from scapy.all import rdpcap, IP, TCP, ICMP

packets = rdpcap("captures/test.pcap")

port_attempts = {}
syn_count = {}
icmp_count = {}

for packet in packets:

    if IP not in packet:
        continue

    src = packet[IP].src
    dst = packet[IP].dst

    window = int(packet.time) // 10
    key = (src, dst, window)

    if TCP in packet:

        if packet[TCP].flags == "S":

            if key not in port_attempts:
                port_attempts[key] = set()

            port_attempts[key].add(packet[TCP].dport)

            syn_count[key] = syn_count.get(key, 0) + 1

    if ICMP in packet and packet[ICMP].type == 8:

        icmp_count[key] = icmp_count.get(key, 0) + 1

alerts = []

for key, ports in port_attempts.items():

    if len(ports) >= 20:
        alerts.append({
            "type": "Possible Port Scan",
            "severity": "Medium",
            "source_ip": key[0],
            "destination_ip": key[1],
            "window_start": key[2] * 10,
            "unique_ports": len(ports)
        })

for key, count in syn_count.items():

    if count >= 100:
        alerts.append({
            "type": "Unusual SYN Burst",
            "severity": "High",
            "source_ip": key[0],
            "destination_ip": key[1],
            "window_start": key[2] * 10,
            "packet_count": count
        })

for key, count in icmp_count.items():

    if count >= 100:
        alerts.append({
            "type": "Unusual ICMP Burst",
            "severity": "Medium",
            "source_ip": key[0],
            "destination_ip": key[1],
            "window_start": key[2] * 10,
            "packet_count": count
        })

report = {
    "generated_at": datetime.now(timezone.utc).isoformat(),
    "total_packets": len(packets),
    "total_alerts": len(alerts),
    "alerts": alerts
}

with open("report.json", "w") as file:
    json.dump(report, file, indent=4)

print("Total packets:", len(packets))
print("Total alerts:", len(alerts))
print("Report saved to report.json")