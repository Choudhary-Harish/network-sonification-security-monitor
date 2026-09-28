from app.analysis.packet_parser import parse_packet
from app.analysis.traffic_stats import TrafficStats
from app.capture.packet_capture import start_capture


stats = TrafficStats()


def handle_packet(packet) -> None:
    """Process every captured packet."""

    packet_data = parse_packet(packet)

    stats.update(packet_data)

    source = packet_data["source"] or "-"
    destination = packet_data["destination"] or "-"
    protocol = packet_data["protocol"]
    source_port = packet_data["source_port"] or "-"
    destination_port = packet_data["destination_port"] or "-"
    size = packet_data["size"]

    print(
        f"{source:<16} "
        f"{destination:<16} "
        f"{protocol:<8} "
        f"{str(source_port):<8} "
        f"{str(destination_port):<8} "
        f"{size:<6}"
    )


def show_statistics() -> None:
    """Display current traffic statistics."""

    summary = stats.summary()

    print("\n")
    print("=" * 60)
    print("TRAFFIC STATISTICS")
    print("=" * 60)

    print(f"Total packets : {summary['total_packets']}")
    print(f"Total bytes   : {summary['total_bytes']}")

    print("\nProtocol counts:")

    for protocol, count in summary["protocol_counts"].items():
        print(f"  {protocol:<10}: {count}")

    print("\nTop destinations:")

    for destination, count in summary["top_destinations"]:
        print(f"  {destination:<16}: {count}")

    print("=" * 60)


def main() -> None:

    print(
        f"{'SOURCE':<16} "
        f"{'DESTINATION':<16} "
        f"{'PROTOCOL':<8} "
        f"{'SRC PORT':<8} "
        f"{'DST PORT':<8} "
        f"{'SIZE':<6}"
    )

    print("-" * 70)

    try:
        start_capture(packet_handler=handle_packet)

    finally:
        show_statistics()


if __name__ == "__main__":
    main()
