import unittest
import tempfile

from pathlib import Path
from scapy.all import Ether, IP, TCP, wrpcap

from ids_engine import analyze_pcap


class TestNetworkIDS(unittest.TestCase):

    def test_packet_count(self):

        report = analyze_pcap("captures/test.pcap")

        self.assertEqual(
            report["total_packets"], 265
        )

    def test_protocol_count(self):

        report = analyze_pcap("captures/test.pcap")

        self.assertEqual(
            report["protocols"]["TCP"], 145
        )

        self.assertEqual(
            report["protocols"]["ICMP"], 120
        )

    def test_alert_count(self):

        report = analyze_pcap("captures/test.pcap")

        self.assertEqual(
            report["total_alerts"], 3
        )

    def test_traffic_size(self):

        report = analyze_pcap("captures/test.pcap")

        self.assertGreater(
            report["total_bytes"], 0
        )

    def test_ordinary_traffic(self):

        with tempfile.TemporaryDirectory() as folder:

            path = Path(folder) / "normal.pcap"

            packets = [
                Ether() / IP(
                    src="192.0.2.10",
                    dst="192.0.2.20"
                ) / TCP(
                    dport=443,
                    flags="A"
                )
            ]

            wrpcap(str(path), packets)

            report = analyze_pcap(str(path))

            self.assertEqual(
                report["total_alerts"], 0
            )


if __name__ == "__main__":

    unittest.main()