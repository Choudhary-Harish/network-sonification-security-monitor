from datetime import datetime

from app.analysis.traffic_analyzer import TrafficAnalyzer
from app.dashboard.dashboard_state import DashboardState
from app.discovery.device_monitor import DeviceMonitor
from app.security.security_event import SecurityEvent


def create_dashboard_state() -> DashboardState:
    """Create a dashboard state with sample monitoring data."""

    analyzer = TrafficAnalyzer()
    device_monitor = DeviceMonitor()

    analyzer.process_packet(
        {
            "source": "192.168.1.10",
            "destination": "8.8.8.8",
            "source_port": 50000,
            "destination_port": 443,
            "protocol": "TCP",
            "size": 100,
        }
    )

    analyzer.process_packet(
        {
            "source": "192.168.1.10",
            "destination": "8.8.8.8",
            "source_port": 50001,
            "destination_port": 53,
            "protocol": "UDP",
            "size": 80,
        }
    )

    device_monitor.observe_device(
        ip_address="192.168.1.10",
        mac_address="aa:bb:cc:dd:ee:ff",
    )

    events = [
        SecurityEvent(
            event_type="NEW_DEVICE",
            severity="INFO",
            message="New device observed",
            timestamp=datetime.now(),
            details={
                "ip": "192.168.1.10",
            },
        ),
        SecurityEvent(
            event_type="UNUSUAL_PORT",
            severity="WARNING",
            message="Unusual port detected",
            timestamp=datetime.now(),
            details={
                "destination_port": 9999,
            },
        ),
    ]

    return DashboardState(
        analyzer=analyzer,
        device_monitor=device_monitor,
        security_events=events,
    )


def test_dashboard_state_returns_traffic_summary():
    state = create_dashboard_state()

    summary = state.get_traffic_summary()

    assert summary["total_packets"] == 2
    assert summary["total_bytes"] == 180


def test_dashboard_state_returns_protocol_stats():
    state = create_dashboard_state()

    protocols = state.get_protocol_stats()

    assert protocols["TCP"] == 1
    assert protocols["UDP"] == 1


def test_dashboard_state_returns_top_services():
    state = create_dashboard_state()

    services = state.get_top_services()

    assert ("HTTPS", 1) in services
    assert ("DNS", 1) in services


def test_dashboard_state_returns_devices():
    state = create_dashboard_state()

    devices = state.get_devices()

    assert len(devices) == 1
    assert devices[0]["ip"] == "192.168.1.10"


def test_dashboard_state_returns_device_count():
    state = create_dashboard_state()

    assert state.get_device_count() == 1


def test_dashboard_state_returns_security_events():
    state = create_dashboard_state()

    events = state.get_security_events()

    assert len(events) == 2
    assert events[0].event_type == "NEW_DEVICE"
    assert events[1].event_type == "UNUSUAL_PORT"


def test_dashboard_state_limits_security_events():
    state = create_dashboard_state()

    events = state.get_security_events(limit=1)

    assert len(events) == 1
    assert events[0].event_type == "UNUSUAL_PORT"


def test_dashboard_state_counts_security_events():
    state = create_dashboard_state()

    counts = state.get_security_event_counts()

    assert counts["NEW_DEVICE"] == 1
    assert counts["UNUSUAL_PORT"] == 1


def test_dashboard_state_returns_snapshot():
    state = create_dashboard_state()

    snapshot = state.get_dashboard_snapshot()

    assert "traffic" in snapshot
    assert "protocols" in snapshot
    assert "top_services" in snapshot
    assert "devices" in snapshot
    assert "device_count" in snapshot
    assert "security_events" in snapshot
    assert "security_event_count" in snapshot
    assert "security_event_counts" in snapshot

    assert snapshot["traffic"]["total_packets"] == 2
    assert snapshot["device_count"] == 1
    assert snapshot["security_event_count"] == 2
