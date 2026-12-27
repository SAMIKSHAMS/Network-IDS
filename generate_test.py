"""Generate the synthetic demo capture used by the dashboard and tests.

All addresses come from 192.0.2.0/24 (TEST-NET-1, RFC 5737), a range
reserved for documentation, so the capture contains no real traffic.
Fixed, locally administered MAC addresses keep the host's real MAC out
of the file and avoid ARP lookups while the packets are built.
"""

from pathlib import Path

from scapy.all import Ether, IP, TCP, ICMP, wrpcap


BASE_DIR = Path(__file__).resolve().parent
DEFAULT_CAPTURE = BASE_DIR / "captures" / "test.pcap"

SRC_MAC = "02:00:00:00:00:01"
DST_MAC = "02:00:00:00:00:02"


def build_test_packets():

    packets = []

    # Test 1: Possible port scan

    for port in range(1000, 1025):
        packet = Ether(src=SRC_MAC, dst=DST_MAC) / IP(
            src="192.0.2.10",
            dst="192.0.2.20"
        ) / TCP(dport=port, flags="S")

        packet.time = 1000
        packets.append(packet)

    # Test 2: SYN burst

    for i in range(120):
        packet = Ether(src=SRC_MAC, dst=DST_MAC) / IP(
            src="192.0.2.11",
            dst="192.0.2.20"
        ) / TCP(dport=80, flags="S")

        packet.time = 1000
        packets.append(packet)

    # Test 3: ICMP burst

    for i in range(120):
        packet = Ether(src=SRC_MAC, dst=DST_MAC) / IP(
            src="192.0.2.12",
            dst="192.0.2.20"
        ) / ICMP(type=8)

        packet.time = 1000
        packets.append(packet)

    return packets


def create_test_capture(path=DEFAULT_CAPTURE):

    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)

    packets = build_test_packets()

    wrpcap(str(path), packets)

    return len(packets)


if __name__ == "__main__":

    total = create_test_capture()

    print("Test PCAP generated")
    print("Total test packets:", total)
