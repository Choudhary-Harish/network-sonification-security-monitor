from scapy.layers.inet import IP, TCP, UDP, ICMP
from scapy.packet import Raw

from app.analysis.packet_parser import parse_packet


def test_tcp_packet():
    packet = (
        IP(src="192.168.1.10", dst="192.168.1.1")
        / TCP(sport=12345, dport=443)
        / Raw(load=b"hello")
    )

    result = parse_packet(packet)

    assert result["source"] == "192.168.1.10"
    assert result["destination"] == "192.168.1.1"
    assert result["protocol"] == "TCP"
    assert result["source_port"] == 12345
    assert result["destination_port"] == 443
    assert result["size"] == len(packet)


def test_udp_packet():
    packet = (
        IP(src="10.0.0.5", dst="8.8.8.8")
        / UDP(sport=54321, dport=53)
        / Raw(load=b"dns")
    )

    result = parse_packet(packet)

    assert result["source"] == "10.0.0.5"
    assert result["destination"] == "8.8.8.8"
    assert result["protocol"] == "UDP"
    assert result["source_port"] == 54321
    assert result["destination_port"] == 53


def test_icmp_packet():
    packet = IP(
        src="192.168.1.20",
        dst="192.168.1.1",
    ) / ICMP()

    result = parse_packet(packet)

    assert result["protocol"] == "ICMP"
    assert result["source"] == "192.168.1.20"
    assert result["destination"] == "192.168.1.1"


def test_non_ip_packet():
    packet = Raw(load=b"test")

    result = parse_packet(packet)

    assert result["source"] is None
    assert result["destination"] is None
    assert result["protocol"] == "OTHER"
