"""Extract bidirectional TCP/UDP flows with the three baseline ML features.

Experimental: these features approximate, but have not been validated
against, the CICFlowMeter features the models were trained on.
"""

import argparse

from scapy.all import PcapReader, IP, TCP, UDP
import pandas as pd


def extract_flows(filename):
    """Return bidirectional IPv4 TCP/UDP flow features from a capture path.

    Opposite directions share a flow keyed by endpoints and protocol.
    Duration is in microseconds; minor_direction_packets is the smaller
    directional count. Non-IPv4 and non-TCP/UDP packets are ignored. If no
    eligible packets exist, return an empty DataFrame with no columns.
    File access and capture parsing errors propagate from Scapy.
    """

    flows = {}

    with PcapReader(str(filename)) as packets:

        for packet in packets:

            if IP not in packet:
                continue

            if TCP in packet:
                transport = packet[TCP]
                protocol = "TCP"

            elif UDP in packet:
                transport = packet[UDP]
                protocol = "UDP"

            else:
                continue

            src = (packet[IP].src, transport.sport)
            dst = (packet[IP].dst, transport.dport)

            a, b = sorted([src, dst])

            key = (a, b, protocol)

            timestamp = float(packet.time)

            if key not in flows:
                flows[key] = {
                    "start": timestamp,
                    "end": timestamp,
                    "forward": 0,
                    "backward": 0,
                    "first_source": src
                }

            flow = flows[key]

            flow["start"] = min(flow["start"], timestamp)
            flow["end"] = max(flow["end"], timestamp)

            if src == flow["first_source"]:
                flow["forward"] += 1
            else:
                flow["backward"] += 1

    results = []

    for key, flow in flows.items():

        results.append({
            "endpoint_a": str(key[0]),
            "endpoint_b": str(key[1]),
            "protocol": key[2],
            "flow_duration": round(
                (flow["end"] - flow["start"]) * 1000000
            ),
            "total_packets": (
                flow["forward"] + flow["backward"]
            ),
            "minor_direction_packets": min(
                flow["forward"], flow["backward"]
            )
        })

    return pd.DataFrame(results)


if __name__ == "__main__":

    parser = argparse.ArgumentParser(
        description="Extract bidirectional flows from a PCAP file."
    )
    parser.add_argument(
        "capture",
        nargs="?",
        default="captures/test.pcap",
        help="capture to analyze (default: captures/test.pcap)"
    )
    args = parser.parse_args()

    data = extract_flows(args.capture)

    print("Total bidirectional flows:", len(data))
    print(data.head())
