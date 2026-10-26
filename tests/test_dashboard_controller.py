from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.l2 import Ether

from app.dashboard.dashboard_controller import DashboardController


def create_tcp_packet():
    """Create a sample TCP packet for controller testing."""

    return (
        Ether(
            src="aa:bb:cc:dd:ee:ff",
            dst="11:22:33:44:55:66",
        )
        / IP(
            src="192.168.1.10",
            dst="8.8.8.8",
        )
        / TCP(
            sport=50000,
            dport=443,
            flags="S",
        )
    )


def create_udp_packet():
    """Create a sample UDP packet for controller testing."""

    return (
        Ether(
            src="aa:bb:cc:dd:ee:ff",
            dst="11:22:33:44:55:66",
        )
        / IP(
            src="192.168.1.10",
            dst="8.8.8.8",
        )
        / UDP(
            sport=50001,
            dport=53,
        )
    )


def test_controller_processes_tcp_packet():
    controller = DashboardController()

    controller.handle_packet(
        create_tcp_packet()
    )

    summary = controller.analyzer.get_summary()

    assert summary["total_packets"] == 1
    assert summary["protocols"]["TCP"] == 1
    assert summary["total_bytes"] > 0


def test_controller_processes_udp_packet():
    controller = DashboardController()

    controller.handle_packet(
        create_udp_packet()
    )

    summary = controller.analyzer.get_summary()

    assert summary["total_packets"] == 1
    assert summary["protocols"]["UDP"] == 1


def test_controller_observes_local_device():
    controller = DashboardController()

    controller.handle_packet(
        create_tcp_packet()
    )

    devices = controller.device_monitor.get_devices()

    assert len(devices) == 1
    assert devices[0]["ip"] == "192.168.1.10"
    assert (
        devices[0]["mac"]
        == "aa:bb:cc:dd:ee:ff"
    )


def test_controller_generates_security_event_for_new_device():
    controller = DashboardController()

    controller.handle_packet(
        create_tcp_packet()
    )

    state = controller.get_state()

    events = state.get_security_events()

    assert len(events) >= 1

    assert any(
        event.event_type == "NEW_DEVICE"
        for event in events
    )


def test_controller_returns_dashboard_state():
    controller = DashboardController()

    controller.handle_packet(
        create_tcp_packet()
    )

    state = controller.get_state()

    assert state.get_traffic_summary()[
        "total_packets"
    ] == 1

    assert state.get_device_count() == 1


def test_controller_starts_in_stopped_state():
    controller = DashboardController()

    assert controller.is_running() is False

def test_controller_start_does_not_create_duplicate_capture_threads(
    monkeypatch,
):
    import threading

    capture_started = []
    capture_release = threading.Event()

    def fake_start_capture(packet_handler, stop_event=None, capture_path=None):
        capture_started.append(packet_handler)

        # Simulate a capture worker that responds to stop requests.
        if stop_event is not None:
            stop_event.wait(timeout=2)
        else:
            capture_release.wait(timeout=2)

    monkeypatch.setattr(
        "app.dashboard.dashboard_controller.start_capture",
        fake_start_capture,
    )

    controller = DashboardController()

    controller.start()

    # Give the background thread a moment to enter the
    # simulated capture function.
    assert controller.is_running() is True

    controller.start()

    # A second start must not create another capture thread.
    assert controller.is_running() is True
    assert len(capture_started) == 1

    controller.stop()

    assert controller.is_running() is False

    # Release the simulated capture worker so the test thread
    # can finish cleanly.
    capture_release.set()
