import unittest
import tempfile

from pathlib import Path
from scapy.all import Ether, IP, TCP, wrpcap

from generate_test import create_test_capture
from ids_engine import analyze_pcap


class TestNetworkIDS(unittest.TestCase):

    @classmethod
    def setUpClass(cls):

        # Build the synthetic capture so tests do not depend on a
        # previously generated (and Git-ignored) captures/test.pcap.

        cls.folder = tempfile.TemporaryDirectory()

        cls.capture = str(Path(cls.folder.name) / "test.pcap")

        create_test_capture(cls.capture)

    @classmethod
    def tearDownClass(cls):

        cls.folder.cleanup()

    def test_packet_count(self):

        report = analyze_pcap(self.capture)

        self.assertEqual(
            report["total_packets"], 265
        )

    def test_protocol_count(self):

        report = analyze_pcap(self.capture)

        self.assertEqual(
            report["protocols"]["TCP"], 145
        )

        self.assertEqual(
            report["protocols"]["ICMP"], 120
        )

    def test_alert_count(self):

        report = analyze_pcap(self.capture)

        self.assertEqual(
            report["total_alerts"], 3
        )

    def test_traffic_size(self):

        report = analyze_pcap(self.capture)

        self.assertGreater(
            report["total_bytes"], 0
        )

    def test_ordinary_traffic(self):

        with tempfile.TemporaryDirectory() as folder:

            path = Path(folder) / "normal.pcap"

            packets = [
                Ether(
                    src="02:00:00:00:00:01",
                    dst="02:00:00:00:00:02"
                ) / IP(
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
