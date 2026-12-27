"""Print protocol statistics and top source IPs for a capture."""

import argparse

from ids_engine import analyze_pcap


def main():

    parser = argparse.ArgumentParser(
        description="Print traffic statistics for a PCAP file."
    )
    parser.add_argument(
        "capture",
        nargs="?",
        default="captures/test.pcap",
        help="capture to analyze (default: captures/test.pcap)"
    )
    args = parser.parse_args()

    report = analyze_pcap(args.capture)

    print("Total packets:", report["total_packets"])
    print("Total bytes:", report["total_bytes"])

    print("\nProtocol Statistics:")

    for protocol in ["TCP", "UDP", "ICMP", "Other"]:
        print(protocol, ":", report["protocols"].get(protocol, 0))

    print("\nTop 5 Source IP Addresses:")

    for ip, count in report["top_source_ips"].items():
        print(ip, ":", count)


if __name__ == "__main__":
    main()
