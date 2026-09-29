from app.analysis.traffic_analyzer import TrafficAnalyzer


def make_packet(
    source="10.0.0.10",
    destination="8.8.8.8",
    protocol="TCP",
    source_port=50000,
    destination_port=443,
    size=100,
):
    return {
        "source": source,
        "destination": destination,
        "protocol": protocol,
        "source_port": source_port,
        "destination_port": destination_port,
        "size": size,
    }


def test_process_tcp_packet():
    analyzer = TrafficAnalyzer()

    analyzer.process_packet(make_packet())

    assert analyzer.total_packets == 1
    assert analyzer.total_bytes == 100
    assert analyzer.protocols["TCP"] == 1
    assert analyzer.source_ips["10.0.0.10"] == 1
    assert analyzer.destination_ips["8.8.8.8"] == 1
    assert analyzer.source_ports[50000] == 1
    assert analyzer.destination_ports[443] == 1


def test_multiple_packets():
    analyzer = TrafficAnalyzer()

    packets = [
        make_packet(size=100),
        make_packet(
            source_port=50001,
            size=200,
        ),
        make_packet(
            source="10.0.0.20",
            destination="1.1.1.1",
            protocol="UDP",
            source_port=40000,
            destination_port=53,
            size=80,
        ),
    ]

    for packet in packets:
        analyzer.process_packet(packet)

    assert analyzer.total_packets == 3
    assert analyzer.total_bytes == 380

    assert analyzer.protocols["TCP"] == 2
    assert analyzer.protocols["UDP"] == 1

    assert analyzer.destination_ips["8.8.8.8"] == 2
    assert analyzer.destination_ips["1.1.1.1"] == 1

    assert analyzer.destination_ports[443] == 2
    assert analyzer.destination_ports[53] == 1


def test_top_destinations():
    analyzer = TrafficAnalyzer()

    for _ in range(5):
        analyzer.process_packet(make_packet())

    analyzer.process_packet(
        make_packet(
            destination="1.1.1.1",
            protocol="UDP",
            source_port=50001,
            destination_port=53,
            size=80,
        )
    )

    top_destinations = analyzer.get_top_destinations()

    assert top_destinations[0] == ("8.8.8.8", 5)
    assert top_destinations[1] == ("1.1.1.1", 1)


def test_summary():
    analyzer = TrafficAnalyzer()

    analyzer.process_packet(make_packet(size=150))

    summary = analyzer.get_summary()

    assert summary["total_packets"] == 1
    assert summary["total_bytes"] == 150
    assert summary["protocols"]["TCP"] == 1
    assert summary["top_destinations"][0] == ("8.8.8.8", 1)
    assert summary["packets_per_second"] > 0
    assert summary["bytes_per_second"] > 0


def test_packets_per_second():
    analyzer = TrafficAnalyzer(rate_window=1.0)

    for _ in range(5):
        analyzer.process_packet(make_packet(size=100))

    packets_per_second = analyzer.get_packets_per_second()

    assert packets_per_second == 5.0


def test_bytes_per_second():
    analyzer = TrafficAnalyzer(rate_window=1.0)

    analyzer.process_packet(make_packet(size=100))
    analyzer.process_packet(make_packet(size=200))
    analyzer.process_packet(make_packet(size=300))

    bytes_per_second = analyzer.get_bytes_per_second()

    assert bytes_per_second == 600.0


def test_service_name():
    analyzer = TrafficAnalyzer()

    assert analyzer.get_service_name(443) == "HTTPS"
    assert analyzer.get_service_name(80) == "HTTP"
    assert analyzer.get_service_name(53) == "DNS"
    assert analyzer.get_service_name(22) == "SSH"


def test_unknown_service():
    analyzer = TrafficAnalyzer()

    assert analyzer.get_service_name(54321) == "Unknown"


def test_service_tracking():
    analyzer = TrafficAnalyzer()

    analyzer.process_packet(
        make_packet(
            destination_port=443,
            size=100,
        )
    )

    analyzer.process_packet(
        make_packet(
            destination_port=443,
            size=100,
        )
    )

    analyzer.process_packet(
        make_packet(
            destination_port=53,
            protocol="UDP",
            size=80,
        )
    )

    assert analyzer.services["HTTPS"] == 2
    assert analyzer.services["DNS"] == 1

    top_services = analyzer.get_top_services()

    assert top_services[0] == ("HTTPS", 2)
    assert top_services[1] == ("DNS", 1)


def test_unknown_ports_are_not_added_as_services():
    analyzer = TrafficAnalyzer()

    analyzer.process_packet(
        make_packet(
            destination_port=54321,
            size=100,
        )
    )

    assert "Unknown" not in analyzer.services
    assert analyzer.destination_ports[54321] == 1
