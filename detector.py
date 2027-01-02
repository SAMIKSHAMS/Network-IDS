"""Run the rule-based detector on a capture and save a JSON report."""

import argparse
import json

from ids_engine import analyze_pcap


def main():

    parser = argparse.ArgumentParser(
        description="Detect suspicious activity in a PCAP file."
    )
    parser.add_argument(
        "capture",
        nargs="?",
        default="captures/test.pcap",
        help="capture to analyze (default: captures/test.pcap)"
    )
    parser.add_argument(
        "-o", "--output",
        default="report.json",
        help="JSON report path (default: report.json)"
    )
    args = parser.parse_args()

    report = analyze_pcap(args.capture)

    with open(args.output, "w") as file:
        json.dump(report, file, indent=4)

    print(f"Analysis complete: {report['total_packets']:,} packets, "
          f"{report['total_alerts']:,} alerts.")
    print("JSON report saved.")


if __name__ == "__main__":
    main()
