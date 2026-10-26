from scapy.layers.inet import IP, TCP
from scapy.layers.l2 import Ether
from scapy.utils import PcapReader

from app.capture.packet_capture import start_capture


def test_start_capture_accepts_optional_capture_path():
    import inspect

    parameters = inspect.signature(start_capture).parameters

    assert "capture_path" in parameters


def test_capture_path_is_written_as_readable_pcap(tmp_path, monkeypatch):
    import threading
    import app.capture.packet_capture as capture_module

    capture_path = tmp_path / "session.pcap"
    packet = (
        Ether()
        / IP(src="192.0.2.10", dst="198.51.100.20")
        / TCP(sport=12345, dport=443)
    )

    class FakeSniffer:
        def __init__(self, **kwargs):
            self.callback = kwargs["prn"]
            self.running = False

        def start(self):
            self.running = True
            self.callback(packet)
            self.running = False

        def stop(self):
            self.running = False

    monkeypatch.setattr(capture_module, "AsyncSniffer", FakeSniffer)

    handled_packets = []
    stop_event = threading.Event()

    start_capture(
        packet_handler=handled_packets.append,
        stop_event=stop_event,
        capture_path=capture_path,
    )

    assert handled_packets == [packet]
    assert capture_path.exists()

    with PcapReader(str(capture_path)) as reader:
        saved_packets = list(reader)

    assert len(saved_packets) == 1
    assert saved_packets[0][IP].src == "192.0.2.10"
    assert saved_packets[0][TCP].dport == 443
