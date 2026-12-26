from scapy.all import rdpcap, IP, TCP, UDP

packets = rdpcap("captures/sample.pcap")

flows = {}

for packet in packets:

    if IP not in packet:
        continue

    src = packet[IP].src
    dst = packet[IP].dst

    if TCP in packet:
        protocol = "TCP"
        sport = packet[TCP].sport
        dport = packet[TCP].dport

    elif UDP in packet:
        protocol = "UDP"
        sport = packet[UDP].sport
        dport = packet[UDP].dport

    else:
        continue

    flow = (src, dst, sport, dport, protocol)

    if flow not in flows:
        flows[flow] = {
            "packets": 0,
            "bytes": 0
        }

    flows[flow]["packets"] += 1
    flows[flow]["bytes"] += len(packet)

print("Total unique flows:", len(flows))

print("\nFirst 5 flows:")

for flow, data in list(flows.items())[:5]:
    print("Flow:", flow)
    print("Packets:", data["packets"])
    print("Bytes:", data["bytes"])
    print("--------------------")