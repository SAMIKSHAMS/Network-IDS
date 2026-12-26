from scapy.all import PcapReader, IP, TCP, UDP
import pandas as pd

def extract_flows(filename):

    flows = {}

    with PcapReader(filename) as packets:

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

    data = extract_flows("captures/sample.pcap")

    print("Total bidirectional flows:", len(data))
    print(data.head())