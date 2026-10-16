
from app.security.security_detector import SecurityDetector


def test_new_device_is_detected_once():
    detector = SecurityDetector()

    event = detector.check_new_device(
        "192.168.1.10",
        "AA:BB:CC:DD:EE:FF",
    )

    assert event is not None
    assert event.event_type == "NEW_DEVICE"

    second_event = detector.check_new_device(
        "192.168.1.10",
        "AA:BB:CC:DD:EE:FF",
    )

    assert second_event is None


def test_missing_ip_does_not_generate_new_device_event():
    detector = SecurityDetector()

    event = detector.check_new_device(None)

    assert event is None


def test_traffic_spike_by_packet_rate():
    detector = SecurityDetector(
        packet_rate_threshold=100,
        byte_rate_threshold=100_000,
    )

    event = detector.check_traffic_spike(
        packets_per_second=101,
        bytes_per_second=10_000,
    )

    assert event is not None
    assert event.event_type == "TRAFFIC_SPIKE"


def test_traffic_spike_by_byte_rate():
    detector = SecurityDetector(
        packet_rate_threshold=100,
        byte_rate_threshold=100_000,
    )

    event = detector.check_traffic_spike(
        packets_per_second=10,
        bytes_per_second=100_001,
    )

    assert event is not None
    assert event.event_type == "TRAFFIC_SPIKE"


def test_no_traffic_spike_below_thresholds():
    detector = SecurityDetector(
        packet_rate_threshold=100,
        byte_rate_threshold=100_000,
    )

    event = detector.check_traffic_spike(
        packets_per_second=50,
        bytes_per_second=50_000,
    )

    assert event is None


def test_known_service_destination_port_is_not_unusual():
    detector = SecurityDetector()

    event = detector.check_unusual_port(
        destination_port=443,
    )

    assert event is None


def test_known_service_source_port_is_not_unusual():
    detector = SecurityDetector()

    event = detector.check_unusual_port(
        destination_port=53000,
        source_port=443,
    )

    assert event is None


def test_unusual_ports_generate_security_event():
    detector = SecurityDetector()

    event = detector.check_unusual_port(
        destination_port=12345,
    )

    assert event is not None
    assert event.event_type == "UNUSUAL_PORT"
    assert event.details["destination_port"] == 12345


def test_missing_destination_port_does_not_generate_unusual_port_event():
    detector = SecurityDetector()

    event = detector.check_unusual_port(
        destination_port=None,
    )

    assert event is None


def test_known_destination_service_does_not_flag_even_if_source_is_unknown():
    detector = SecurityDetector()

    event = detector.check_unusual_port(
        destination_port=443,
        source_port=54321,
    )

    assert event is None


def test_multicast_destination_does_not_generate_unusual_port_event():
    detector = SecurityDetector()

    event = detector.check_unusual_port(
        destination_port=1900,
        source_port=54321,
        source_ip="192.168.1.10",
        destination_ip="239.255.255.250",
    )

    assert event is None


def test_mdns_multicast_does_not_generate_unusual_port_event():
    detector = SecurityDetector()

    event = detector.check_unusual_port(
        destination_port=5353,
        source_port=54321,
        source_ip="192.168.1.10",
        destination_ip="224.0.0.251",
    )

    assert event is None


def test_repeated_connection_is_detected_at_threshold():
    detector = SecurityDetector(
        repeated_connection_threshold=3,
    )

    for _ in range(2):
        event = detector.check_repeated_connection(
            source_ip="192.168.1.10",
            destination_ip="192.168.1.20",
            destination_port=22,
        )
        assert event is None

    event = detector.check_repeated_connection(
        source_ip="192.168.1.10",
        destination_ip="192.168.1.20",
        destination_port=22,
    )

    assert event is not None
    assert event.event_type == "REPEATED_CONNECTION"
    assert event.details["connection_count"] == 3


def test_different_connections_are_counted_separately():
    detector = SecurityDetector(
        repeated_connection_threshold=2,
    )

    first = detector.check_repeated_connection(
        source_ip="192.168.1.10",
        destination_ip="192.168.1.20",
        destination_port=22,
    )

    second = detector.check_repeated_connection(
        source_ip="192.168.1.10",
        destination_ip="192.168.1.30",
        destination_port=22,
    )

    assert first is None
    assert second is None

    first_alert = detector.check_repeated_connection(
        source_ip="192.168.1.10",
        destination_ip="192.168.1.20",
        destination_port=22,
    )

    second_alert = detector.check_repeated_connection(
        source_ip="192.168.1.10",
        destination_ip="192.168.1.30",
        destination_port=22,
    )

    assert first_alert is not None
    assert second_alert is not None


def test_analyze_packet_detects_new_devices_and_unusual_port():
    detector = SecurityDetector()

    packet = {
        "source": "192.168.1.10",
        "destination": "192.168.1.20",
        "source_mac": "AA:BB:CC:DD:EE:FF",
        "protocol": "UDP",
        "source_port": 54321,
        "destination_port": 12345,
        "size": 100,
    }

    events = detector.analyze_packet(packet)

    event_types = [event.event_type for event in events]

    assert "NEW_DEVICE" in event_types
    assert "UNUSUAL_PORT" in event_types


def test_analyze_packet_does_not_flag_incoming_known_service():
    detector = SecurityDetector()

    packet = {
        "source": "8.8.8.8",
        "destination": "192.168.1.10",
        "protocol": "TCP",
        "source_port": 443,
        "destination_port": 53000,
        "tcp_flags": "PA",
        "size": 100,
    }

    events = detector.analyze_packet(packet)

    event_types = [event.event_type for event in events]

    assert "UNUSUAL_PORT" not in event_types


def test_analyze_packet_does_not_flag_outgoing_known_service():
    detector = SecurityDetector()

    packet = {
        "source": "192.168.1.10",
        "destination": "8.8.8.8",
        "protocol": "TCP",
        "source_port": 53000,
        "destination_port": 443,
        "tcp_flags": "S",
        "size": 100,
    }

    events = detector.analyze_packet(packet)

    event_types = [event.event_type for event in events]

    assert "UNUSUAL_PORT" not in event_types


def test_analyze_packet_ignores_multicast_unusual_port():
    detector = SecurityDetector()

    packet = {
        "source": "192.168.1.10",
        "destination": "239.255.255.250",
        "source_mac": "AA:BB:CC:DD:EE:FF",
        "protocol": "UDP",
        "source_port": 54321,
        "destination_port": 1900,
        "size": 200,
    }

    events = detector.analyze_packet(packet)

    event_types = [event.event_type for event in events]

    assert "NEW_DEVICE" in event_types
    assert "UNUSUAL_PORT" not in event_types

