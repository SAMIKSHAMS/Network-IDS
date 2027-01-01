import tempfile
import unittest
from pathlib import Path

from scapy.all import PcapWriter

from flow_analyzer import extract_flows


class TestFlowAnalyzer(unittest.TestCase):
    def test_header_only_capture_has_no_flows(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "empty.pcap"
            with PcapWriter(str(path), linktype=1) as writer:
                writer.write_header(None)

            self.assertEqual(extract_flows(path), {})

    def test_missing_capture_is_rejected(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "missing.pcap"

            with self.assertRaises(FileNotFoundError):
                extract_flows(path)
