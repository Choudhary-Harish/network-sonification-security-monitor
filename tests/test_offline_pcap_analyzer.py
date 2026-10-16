import pytest
from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.l2 import Ether
from scapy.utils import wrpcap

from app.analysis.offline_pcap_analyzer import analyze_capture


def test_analyze_pcap_counts_packets_protocols_and_bytes(tmp_path):
    capture = tmp_path / "sample.pcap"

    packets = [
        Ether() / IP(src="192.168.1.10", dst="192.168.1.20")
        / TCP(sport=12345, dport=443),
        Ether() / IP(src="192.168.1.10", dst="8.8.8.8")
        / UDP(sport=53000, dport=53),
    ]

    packets[0].time = 1000
    packets[1].time = 1002
    wrpcap(str(capture), packets)

    result = analyze_capture(capture)

    assert result["file_name"] == "sample.pcap"
    assert result["total_packets"] == 2
    assert result["total_bytes"] == sum(len(packet) for packet in packets)
    assert result["protocol_counts"] == {"TCP": 1, "UDP": 1}
    assert result["top_source_ips"][0] == ("192.168.1.10", 2)
    assert result["top_ports"][0] == (12345, 1)
    assert result["duration_seconds"] == 2.0
    assert result["packets_per_second"] == 1.0
    assert result["malformed_packets"] == 0


def test_missing_file_raises_clear_error(tmp_path):
    with pytest.raises(ValueError, match="does not exist"):
        analyze_capture(tmp_path / "missing.pcap")


def test_unsupported_extension_is_rejected(tmp_path):
    capture = tmp_path / "capture.txt"
    capture.write_text("not a capture")

    with pytest.raises(ValueError, match="Unsupported file extension"):
        analyze_capture(capture)


def test_invalid_capture_file_raises_clear_error(tmp_path):
    capture = tmp_path / "broken.pcap"
    capture.write_text("this is not a valid packet capture")

    with pytest.raises(ValueError, match="Could not read capture file"):
        analyze_capture(capture)


def test_empty_capture_returns_zero_counts(tmp_path):
    capture = tmp_path / "empty.pcap"
    wrpcap(str(capture), [])

    result = analyze_capture(capture)

    assert result["total_packets"] == 0
    assert result["total_bytes"] == 0
    assert result["protocol_counts"] == {}
