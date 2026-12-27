import unittest
import tempfile

from pathlib import Path
from scapy.all import Ether, IP, TCP, UDP, ICMP, wrpcap

from generate_test import SRC_MAC, DST_MAC
from pcap_flows import extract_flows


def packet(src, dst, layer, time):

    built = Ether(src=SRC_MAC, dst=DST_MAC) / IP(src=src, dst=dst) / layer

    built.time = time

    return built


class TestFlowExtraction(unittest.TestCase):

    @classmethod
    def setUpClass(cls):

        client = "192.0.2.10"
        server = "192.0.2.20"

        packets = [
            packet(client, server, TCP(sport=40000, dport=80), 1.0),
            packet(server, client, TCP(sport=80, dport=40000), 1.2),
            packet(client, server, TCP(sport=40000, dport=80), 1.5),
            packet(server, client, TCP(sport=80, dport=40000), 1.8),
            packet(client, server, TCP(sport=40000, dport=80), 2.0),
            packet(client, server, UDP(sport=50000, dport=53), 3.0),
            packet(client, server, ICMP(type=8), 4.0)
        ]

        with tempfile.TemporaryDirectory() as folder:

            path = Path(folder) / "flows.pcap"

            wrpcap(str(path), packets)

            cls.flows = extract_flows(path)

    def flow(self, protocol):

        return self.flows[
            self.flows["protocol"] == protocol
        ].iloc[0]

    def test_flow_count(self):

        # ICMP has no ports and is not treated as a flow.

        self.assertEqual(len(self.flows), 2)

    def test_both_directions_form_one_flow(self):

        tcp = self.flow("TCP")

        self.assertEqual(tcp["total_packets"], 5)
        self.assertEqual(tcp["minor_direction_packets"], 2)

    def test_duration_in_microseconds(self):

        tcp = self.flow("TCP")

        self.assertEqual(tcp["flow_duration"], 1000000)

    def test_single_packet_flow(self):

        udp = self.flow("UDP")

        self.assertEqual(udp["total_packets"], 1)
        self.assertEqual(udp["minor_direction_packets"], 0)
        self.assertEqual(udp["flow_duration"], 0)


if __name__ == "__main__":

    unittest.main()
