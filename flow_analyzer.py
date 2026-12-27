"""Summarize unidirectional TCP/UDP flows (5-tuples) in a capture."""

import argparse

from scapy.all import PcapReader, IP, TCP, UDP


def extract_flows(filename):

    flows = {}

    with PcapReader(str(filename)) as packets:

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

    return flows


def main():

    parser = argparse.ArgumentParser(
        description="List unidirectional flows in a PCAP file."
    )
    parser.add_argument(
        "capture",
        nargs="?",
        default="captures/test.pcap",
        help="capture to analyze (default: captures/test.pcap)"
    )
    args = parser.parse_args()

    flows = extract_flows(args.capture)

    print("Total unique flows:", len(flows))

    print("\nFirst 5 flows:")

    for flow, data in list(flows.items())[:5]:
        print("Flow:", flow)
        print("Packets:", data["packets"])
        print("Bytes:", data["bytes"])
        print("--------------------")


if __name__ == "__main__":
    main()
