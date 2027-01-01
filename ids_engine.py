from scapy.all import PcapReader, IP, TCP, UDP, ICMP
from scapy.error import Scapy_Exception
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path

import pandas as pd

from ml_predictor import predict_flows


MAX_PCAP_SIZE = 50 * 1024 * 1024
MAX_PACKETS = 250000
MAX_CSV_ROWS = 25000

# Detection rules count events per (source, destination) pair inside
# fixed, non-overlapping time windows.

WINDOW_SECONDS = 10
PORT_SCAN_THRESHOLD = 20     # unique destination ports probed with SYN
SYN_BURST_THRESHOLD = 100    # SYN packets
ICMP_BURST_THRESHOLD = 100   # ICMP echo requests


def analyze_pcap(filename):
    """Stream a PCAP/PCAPNG path and return traffic counts and rule alerts.

    The report includes a UTC generation timestamp, packet and byte totals,
    protocol counts, the five most frequent IPv4 sources, and alert details.
    A valid capture with no packets returns zero totals and empty collections.

    Raises:
        FileNotFoundError: The capture path does not exist.
        ValueError: The capture format is unreadable, the file exceeds
            MAX_PCAP_SIZE, or processing exceeds MAX_PACKETS.
    """

    if Path(filename).stat().st_size > MAX_PCAP_SIZE:
        raise ValueError("PCAP exceeds the 50 MiB limit")

    protocols = Counter()
    port_attempts = defaultdict(set)
    syn_count = Counter()
    icmp_count = Counter()
    source_ips = Counter()

    total_packets = 0
    total_bytes = 0
    alerts = []

    # Open the file here and hand Scapy the handle: when Scapy rejects a
    # file it leaves its own handle open, which locks the file on Windows
    # and breaks clean-up of the uploaded temporary copy.

    with open(filename, "rb") as handle:

        try:
            reader = PcapReader(handle)
        except Scapy_Exception as error:
            raise ValueError(
                f"Not a readable PCAP or PCAPNG capture ({error})"
            ) from None

        with reader as packets:

            for packet in packets:

                total_packets += 1

                if total_packets > MAX_PACKETS:
                    raise ValueError("Packet processing limit exceeded")

                total_bytes += len(packet)

                if TCP in packet:
                    protocols["TCP"] += 1

                elif UDP in packet:
                    protocols["UDP"] += 1

                elif ICMP in packet:
                    protocols["ICMP"] += 1

                else:
                    protocols["Other"] += 1

                if IP not in packet:
                    continue

                src = packet[IP].src
                dst = packet[IP].dst

                source_ips[src] += 1

                window = int(packet.time) // WINDOW_SECONDS

                key = (src, dst, window)

                if TCP in packet and packet[TCP].flags == "S":

                    port_attempts[key].add(packet[TCP].dport)
                    syn_count[key] += 1

                if ICMP in packet and packet[ICMP].type == 8:

                    icmp_count[key] += 1

    def add_alert(key, attack, severity, count, threshold):

        alerts.append({
            "type": attack,
            "severity": severity,
            "source_ip": key[0],
            "destination_ip": key[1],
            "window_start": key[2] * WINDOW_SECONDS,
            "observed_count": count,
            "threshold": threshold
        })

    # Port scan detection

    for key, ports in port_attempts.items():

        if len(ports) >= PORT_SCAN_THRESHOLD:

            add_alert(
                key,
                "Possible Port Scan",
                "Medium",
                len(ports),
                PORT_SCAN_THRESHOLD
            )

    # SYN burst detection

    for key, count in syn_count.items():

        if count >= SYN_BURST_THRESHOLD:

            add_alert(
                key,
                "Unusual SYN Burst",
                "High",
                count,
                SYN_BURST_THRESHOLD
            )

    # ICMP burst detection

    for key, count in icmp_count.items():

        if count >= ICMP_BURST_THRESHOLD:

            add_alert(
                key,
                "Unusual ICMP Burst",
                "Medium",
                count,
                ICMP_BURST_THRESHOLD
            )

    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "total_packets": total_packets,
        "total_bytes": total_bytes,
        "protocols": dict(protocols),
        "top_source_ips": dict(source_ips.most_common(5)),
        "total_alerts": len(alerts),
        "alerts": alerts
    }


# Machine learning analysis

def analyze_flow_csv(filename):
    """Validate a flow CSV path or file-like object and return predictions.

    The returned DataFrame preserves input columns and adds prediction,
    attack_score, and classification columns using the existing model.

    Raises:
        FileNotFoundError: The CSV path or trained model is missing.
        ValueError: The CSV is empty, has no records, cannot be parsed,
            exceeds MAX_CSV_ROWS, or fails model feature validation.
    """

    try:
        data = pd.read_csv(
            filename,
            nrows=MAX_CSV_ROWS + 1
        )

    except pd.errors.EmptyDataError:
        raise ValueError("CSV file is empty") from None

    except pd.errors.ParserError as error:
        raise ValueError(f"CSV file could not be parsed ({error})") from None

    if data.empty:
        raise ValueError("CSV file contains no records")

    if len(data) > MAX_CSV_ROWS:
        raise ValueError("CSV exceeds the 25,000-row limit")

    return predict_flows(data)


# Standalone testing

if __name__ == "__main__":

    report = analyze_pcap("captures/test.pcap")

    print("Total packets:", report["total_packets"])
    print("Total alerts:", report["total_alerts"])
    print("Protocol statistics:", report["protocols"])
