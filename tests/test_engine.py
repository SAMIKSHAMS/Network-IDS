import io
import struct
import unittest
import tempfile

from pathlib import Path
from unittest.mock import patch

from scapy.all import Ether, IP, TCP, rdpcap, wrpcap, wrpcapng

import ids_engine

from generate_test import (
    build_test_packets,
    create_test_capture,
    SRC_MAC,
    DST_MAC
)
from ids_engine import analyze_pcap, analyze_flow_csv


def make_syn(time):

    packet = Ether(src=SRC_MAC, dst=DST_MAC) / IP(
        src="192.0.2.10",
        dst="192.0.2.20"
    ) / TCP(dport=443, flags="S")

    packet.time = time

    return packet


class TestDemoCapture(unittest.TestCase):

    def setUp(self):

        self.folder = tempfile.TemporaryDirectory()

        self.capture = Path(self.folder.name) / "captures" / "test.pcap"

    def tearDown(self):

        self.folder.cleanup()

    def test_creates_parent_folder(self):

        total = create_test_capture(self.capture)

        self.assertEqual(total, 265)
        self.assertTrue(self.capture.exists())

    def test_uses_documentation_mac_addresses(self):

        create_test_capture(self.capture)

        macs = {
            (packet[Ether].src, packet[Ether].dst)
            for packet in rdpcap(str(self.capture))
        }

        self.assertEqual(macs, {(SRC_MAC, DST_MAC)})


class TestAlertDetails(unittest.TestCase):

    @classmethod
    def setUpClass(cls):

        cls.folder = tempfile.TemporaryDirectory()

        capture = Path(cls.folder.name) / "test.pcap"

        create_test_capture(capture)

        cls.report = analyze_pcap(capture)

    @classmethod
    def tearDownClass(cls):

        cls.folder.cleanup()

    def alert(self, attack):

        return next(
            alert for alert in self.report["alerts"]
            if alert["type"] == attack
        )

    def test_port_scan_alert_fields(self):

        alert = self.alert("Possible Port Scan")

        self.assertEqual(alert["severity"], "Medium")
        self.assertEqual(alert["source_ip"], "192.0.2.10")
        self.assertEqual(alert["destination_ip"], "192.0.2.20")
        self.assertEqual(alert["window_start"], 1000)
        self.assertEqual(alert["observed_count"], 25)
        self.assertEqual(alert["threshold"], 20)

    def test_syn_burst_alert_fields(self):

        alert = self.alert("Unusual SYN Burst")

        self.assertEqual(alert["severity"], "High")
        self.assertEqual(alert["source_ip"], "192.0.2.11")
        self.assertEqual(alert["observed_count"], 120)

    def test_top_source_ips(self):

        self.assertEqual(
            self.report["top_source_ips"],
            {"192.0.2.11": 120, "192.0.2.12": 120, "192.0.2.10": 25}
        )


class TestTimeWindows(unittest.TestCase):

    def analyze(self, packets):

        with tempfile.TemporaryDirectory() as folder:

            path = Path(folder) / "windows.pcap"

            wrpcap(str(path), packets)

            return [
                alert["type"]
                for alert in analyze_pcap(path)["alerts"]
            ]

    def test_burst_split_across_windows(self):

        # 60 SYNs in each of two different 10-second windows.

        packets = (
            [make_syn(1000) for _ in range(60)] +
            [make_syn(1015) for _ in range(60)]
        )

        self.assertNotIn("Unusual SYN Burst", self.analyze(packets))

    def test_burst_inside_one_window(self):

        packets = (
            [make_syn(1000) for _ in range(60)] +
            [make_syn(1009) for _ in range(60)]
        )

        self.assertIn("Unusual SYN Burst", self.analyze(packets))


class TestPcapValidation(unittest.TestCase):

    def setUp(self):

        self.folder = tempfile.TemporaryDirectory()

        self.path = Path(self.folder.name)

    def tearDown(self):

        self.folder.cleanup()

    def test_pcapng_format(self):

        path = self.path / "test.pcapng"

        wrpcapng(str(path), build_test_packets())

        report = analyze_pcap(path)

        self.assertEqual(report["total_packets"], 265)
        self.assertEqual(report["total_alerts"], 3)

    def test_not_a_capture(self):

        path = self.path / "notes.pcap"

        path.write_text("this is not a capture file")

        with self.assertRaises(ValueError):
            analyze_pcap(path)

        # The rejected file must not stay open (on Windows an open
        # handle would make tearDown fail to delete it).

        path.unlink()

    def test_empty_file(self):

        path = self.path / "empty.pcap"

        path.write_bytes(b"")

        with self.assertRaises(ValueError):
            analyze_pcap(path)

    def test_file_size_limit(self):

        path = self.path / "test.pcap"

        create_test_capture(path)

        with patch.object(ids_engine, "MAX_PCAP_SIZE", 100):

            with self.assertRaisesRegex(ValueError, "50 MiB"):
                analyze_pcap(path)

    def test_valid_capture_without_packets(self):

        path = self.path / "header_only.pcap"
        # Little-endian PCAP global header, Ethernet link type, no records.
        path.write_bytes(struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))

        report = analyze_pcap(path)

        self.assertEqual(report["total_packets"], 0)
        self.assertEqual(report["total_bytes"], 0)
        self.assertEqual(report["total_alerts"], 0)
        self.assertEqual(report["protocols"], {})
        self.assertEqual(report["top_source_ips"], {})
        self.assertEqual(report["alerts"], [])
        path.unlink()

    def test_packet_limit(self):

        path = self.path / "test.pcap"

        create_test_capture(path)

        with patch.object(ids_engine, "MAX_PACKETS", 10):

            with self.assertRaisesRegex(ValueError, "limit"):
                analyze_pcap(path)


class TestCsvValidation(unittest.TestCase):

    def test_malformed_csv_does_not_call_predictor(self):

        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "malformed.csv"
            path.write_text('flow_duration,total_packets\n"unterminated,1\n')

            with patch("ids_engine.predict_flows") as predictor:
                with self.assertRaisesRegex(ValueError, "CSV file could not be parsed"):
                    analyze_flow_csv(path)
                predictor.assert_not_called()

            path.unlink()

    def test_empty_csv(self):

        with self.assertRaisesRegex(ValueError, "empty"):
            analyze_flow_csv(io.StringIO(""))

    def test_header_only_csv(self):

        with self.assertRaisesRegex(ValueError, "no records"):
            analyze_flow_csv(io.StringIO("flow_duration,total_packets\n"))

    def test_row_limit(self):

        rows = "flow_duration\n" + "1\n" * 6

        with patch.object(ids_engine, "MAX_CSV_ROWS", 5):

            with self.assertRaisesRegex(ValueError, "row limit"):
                analyze_flow_csv(io.StringIO(rows))


if __name__ == "__main__":

    unittest.main()
