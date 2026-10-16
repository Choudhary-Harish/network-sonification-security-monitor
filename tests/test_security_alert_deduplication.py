from app.security.security_detector import SecurityDetector


def test_same_unusual_flow_generates_only_one_alert():
    detector = SecurityDetector()

    first_event = detector.check_unusual_port(
        destination_port=9999,
        source_port=50000,
        source_ip="10.0.0.10",
        destination_ip="10.0.0.20",
    )

    second_event = detector.check_unusual_port(
        destination_port=9999,
        source_port=50000,
        source_ip="10.0.0.10",
        destination_ip="10.0.0.20",
    )

    assert first_event is not None
    assert first_event.event_type == "UNUSUAL_PORT"

    assert second_event is None


def test_different_unusual_flows_generate_separate_alerts():
    detector = SecurityDetector()

    first_event = detector.check_unusual_port(
        destination_port=9999,
        source_port=50000,
        source_ip="10.0.0.10",
        destination_ip="10.0.0.20",
    )

    second_event = detector.check_unusual_port(
        destination_port=8888,
        source_port=50001,
        source_ip="10.0.0.10",
        destination_ip="10.0.0.20",
    )

    assert first_event is not None
    assert second_event is not None

    assert first_event.event_type == "UNUSUAL_PORT"
    assert second_event.event_type == "UNUSUAL_PORT"


def test_same_destination_with_different_source_port_is_separate_flow():
    detector = SecurityDetector()

    first_event = detector.check_unusual_port(
        destination_port=9999,
        source_port=50000,
        source_ip="10.0.0.10",
        destination_ip="10.0.0.20",
    )

    second_event = detector.check_unusual_port(
        destination_port=9999,
        source_port=50001,
        source_ip="10.0.0.10",
        destination_ip="10.0.0.20",
    )

    assert first_event is not None
    assert second_event is not None

