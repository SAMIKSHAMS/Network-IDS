from scapy.all import Ether, IP, TCP, ICMP, wrpcap

packets = []

# Test 1: Possible port scan

for port in range(1000, 1025):
    packet = Ether() / IP(
        src="192.0.2.10",
        dst="192.0.2.20"
    ) / TCP(dport=port, flags="S")

    packet.time = 1000
    packets.append(packet)

# Test 2: SYN burst

for i in range(120):
    packet = Ether() / IP(
        src="192.0.2.11",
        dst="192.0.2.20"
    ) / TCP(dport=80, flags="S")

    packet.time = 1000
    packets.append(packet)

# Test 3: ICMP burst

for i in range(120):
    packet = Ether() / IP(
        src="192.0.2.12",
        dst="192.0.2.20"
    ) / ICMP(type=8)

    packet.time = 1000
    packets.append(packet)

import os

os.makedirs("captures", exist_ok=True)

wrpcap("captures/test.pcap", packets)

print("Test PCAP generated")
print("Total test packets:", len(packets))