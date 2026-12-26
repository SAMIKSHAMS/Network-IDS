from scapy.all import rdpcap, IP, TCP, UDP, ICMP

packets = rdpcap("captures/sample.pcap")

protocols = {
    "TCP": 0,
    "UDP": 0,
    "ICMP": 0,
    "Other": 0
}

ip_count = {}
total_bytes = 0

for packet in packets:

    total_bytes += len(packet)

    if TCP in packet:
        protocols["TCP"] += 1

    elif UDP in packet:
        protocols["UDP"] += 1

    elif ICMP in packet:
        protocols["ICMP"] += 1

    else:
        protocols["Other"] += 1

    if IP in packet:
        src = packet[IP].src
        ip_count[src] = ip_count.get(src, 0) + 1

print("Total packets:", len(packets))
print("Total bytes:", total_bytes)

print("\nProtocol Statistics:")

for protocol, count in protocols.items():
    print(protocol, ":", count)

print("\nTop 5 Source IP Addresses:")

top_ips = sorted(
    ip_count.items(),
    key=lambda item: item[1],
    reverse=True
)[:5]

for ip, count in top_ips:
    print(ip, ":", count)