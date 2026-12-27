import unittest
import tempfile

from pathlib import Path
from scapy.all import Ether, IP, TCP, ICMP, wrpcap
from ids_engine import analyze_pcap


class TestDetectionRules(unittest.TestCase):

    def analyze(self, packets):

        with tempfile.TemporaryDirectory() as folder:

            path = Path(folder) / "test.pcap"

            for packet in packets:
                packet.time = 1000

            wrpcap(str(path), packets)

            report = analyze_pcap(str(path))

            return [
                alert["type"]
                for alert in report["alerts"]
            ]

    def make_tcp(self, port):

        return Ether(
            src="02:00:00:00:00:01",
            dst="02:00:00:00:00:02"
        ) / IP(
            src="192.0.2.10",
            dst="192.0.2.20"
        ) / TCP(dport=port, flags="S")

    def make_icmp(self):

        return Ether(
            src="02:00:00:00:00:01",
            dst="02:00:00:00:00:02"
        ) / IP(
            src="192.0.2.10",
            dst="192.0.2.20"
        ) / ICMP(type=8)

    def test_port_scan_below_threshold(self):

        packets = [
            self.make_tcp(port)
            for port in range(1000, 1019)
        ]

        self.assertNotIn(
            "Possible Port Scan", self.analyze(packets)
        )

    def test_port_scan_at_threshold(self):

        packets = [
            self.make_tcp(port)
            for port in range(1000, 1020)
        ]

        self.assertIn(
            "Possible Port Scan", self.analyze(packets)
        )

    def test_repeated_same_port(self):

        packets = [
            self.make_tcp(443)
            for _ in range(20)
        ]

        self.assertNotIn(
            "Possible Port Scan", self.analyze(packets)
        )

    def test_syn_burst(self):

        for count in [99, 100]:

            packets = [
                self.make_tcp(443)
                for _ in range(count)
            ]

            alerts = self.analyze(packets)

            self.assertEqual(
                "Unusual SYN Burst" in alerts,
                count >= 100
            )

    def test_icmp_burst(self):

        for count in [99, 100]:

            packets = [
                self.make_icmp()
                for _ in range(count)
            ]

            alerts = self.analyze(packets)

            self.assertEqual(
                "Unusual ICMP Burst" in alerts,
                count >= 100
            )


if __name__ == "__main__":
    unittest.main()