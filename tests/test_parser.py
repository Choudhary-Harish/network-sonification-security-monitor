from scapy.layers.inet import IP, TCP, UDP, ICMP
from scapy.layers.l2 import Ether
from scapy.packet import Raw

from app.analysis.packet_parser import parse_packet


def test_tcp_packet():
    packet = (
        Ether(
            src="00:11:22:33:44:55",
            dst="AA:BB:CC:DD:EE:FF",
        )
        / IP(src="192.168.1.10", dst="8.8.8.8")
        / TCP(sport=12345, dport=443)
    )

    result = parse_packet(packet)

    assert result["source"] == "192.168.1.10"
    assert result["destination"] == "8.8.8.8"
    assert result["source_mac"] == "00:11:22:33:44:55"
    assert result["destination_mac"] == "aa:bb:cc:dd:ee:ff"
    assert result["protocol"] == "TCP"
    assert result["source_port"] == 12345
    assert result["destination_port"] == 443


def test_udp_packet():
    packet = (
        Ether(
            src="00:11:22:33:44:55",
            dst="AA:BB:CC:DD:EE:FF",
        )
        / IP(src="192.168.1.10", dst="8.8.8.8")
        / UDP(sport=54321, dport=53)
    )

    result = parse_packet(packet)

    assert result["source"] == "192.168.1.10"
    assert result["destination"] == "8.8.8.8"
    assert result["source_mac"] == "00:11:22:33:44:55"
    assert result["destination_mac"] == "aa:bb:cc:dd:ee:ff"
    assert result["protocol"] == "UDP"
    assert result["source_port"] == 54321
    assert result["destination_port"] == 53


def test_icmp_packet():
    packet = (
        Ether(
            src="00:11:22:33:44:55",
            dst="AA:BB:CC:DD:EE:FF",
        )
        / IP(src="192.168.1.10", dst="8.8.8.8")
        / ICMP()
    )

    result = parse_packet(packet)

    assert result["source"] == "192.168.1.10"
    assert result["destination"] == "8.8.8.8"
    assert result["source_mac"] == "00:11:22:33:44:55"
    assert result["destination_mac"] == "aa:bb:cc:dd:ee:ff"
    assert result["protocol"] == "ICMP"
    assert result["source_port"] is None
    assert result["destination_port"] is None


def test_non_ip_packet():
    packet = (
        Ether(
            src="00:11:22:33:44:55",
            dst="AA:BB:CC:DD:EE:FF",
        )
        / Raw(load=b"test")
    )

    result = parse_packet(packet)

    assert result["source"] is None
    assert result["destination"] is None
    assert result["source_mac"] == "00:11:22:33:44:55"
    assert result["destination_mac"] == "aa:bb:cc:dd:ee:ff"
    assert result["protocol"] == "OTHER"
    assert result["source_port"] is None
    assert result["destination_port"] is None
