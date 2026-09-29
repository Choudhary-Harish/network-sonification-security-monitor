import threading

from app.analysis.packet_parser import parse_packet
from app.analysis.traffic_analyzer import TrafficAnalyzer
from app.capture.packet_capture import start_capture
from app.discovery.device_monitor import DeviceMonitor


analyzer = TrafficAnalyzer()
device_monitor = DeviceMonitor()

stop_event = threading.Event()


def observe_packet_devices(packet_data: dict) -> None:
    """Register devices observed in a parsed packet."""

    source_ip = packet_data["source"]
    destination_ip = packet_data["destination"]

    source_mac = packet_data["source_mac"]
    destination_mac = packet_data["destination_mac"]

    if source_ip:
        device_monitor.observe_device(
            ip_address=source_ip,
            mac_address=source_mac,
        )

    if destination_ip:
        device_monitor.observe_device(
            ip_address=destination_ip,
            mac_address=destination_mac,
        )


def handle_packet(packet) -> None:
    """Process every captured packet."""

    packet_data = parse_packet(packet)

    analyzer.process_packet(packet_data)

    observe_packet_devices(packet_data)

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


def format_bytes(value: float) -> str:
    """Convert bytes into a readable unit."""

    if value >= 1024 * 1024:
        return f"{value / (1024 * 1024):.2f} MB"

    if value >= 1024:
        return f"{value / 1024:.2f} KB"

    return f"{value:.0f} B"


def show_live_summary() -> None:
    """Display current live traffic and device statistics."""

    summary = analyzer.get_summary()
    device_summary = device_monitor.get_summary()

    print("\033[2J\033[H", end="")

    print("=" * 70)
    print("NETWORK SONIFICATION & SECURITY MONITOR")
    print("V2 - LIVE NETWORK MONITOR")
    print("=" * 70)

    print()

    print(f"Total packets : {summary['total_packets']}")
    print(f"Total bytes   : {format_bytes(summary['total_bytes'])}")
    print(f"Packets/sec   : {summary['packets_per_second']:.2f}")
    print(
        f"Bytes/sec     : "
        f"{format_bytes(summary['bytes_per_second'])}/s"
    )
    print(f"Devices seen  : {device_summary['device_count']}")

    print()

    print("-" * 70)
    print("PROTOCOLS")
    print("-" * 70)

    if summary["protocols"]:
        for protocol, count in summary["protocols"].items():
            print(f"{protocol:<15}: {count}")
    else:
        print("No traffic detected yet.")

    print()

    print("-" * 70)
    print("TOP DESTINATIONS")
    print("-" * 70)

    if summary["top_destinations"]:
        for destination, count in summary["top_destinations"][:5]:
            print(f"{destination:<20}: {count}")
    else:
        print("No destinations detected yet.")

    print()

    print("-" * 70)
    print("TOP SERVICES")
    print("-" * 70)

    if summary["top_services"]:
        for service, count in summary["top_services"][:5]:
            print(f"{service:<20}: {count}")
    else:
        print("No known services detected yet.")

    print()

    print("-" * 70)
    print("OBSERVED DEVICES")
    print("-" * 70)

    if device_summary["devices"]:
        for device in device_summary["devices"][:10]:
            mac = device["mac"] or "-"

            print(
                f"{device['ip']:<18} "
                f"{mac:<20} "
                f"Packets: {device['packet_count']}"
            )
    else:
        print("No devices observed yet.")

    print()

    print("=" * 70)
    print("Live monitoring active | Press CTRL+C to stop")
    print("=" * 70)


def live_status_loop() -> None:
    """Refresh the live dashboard every second."""

    while not stop_event.is_set():
        show_live_summary()

        stop_event.wait(1)


def show_final_statistics() -> None:
    """Display final traffic and device statistics."""

    summary = analyzer.get_summary()
    device_summary = device_monitor.get_summary()

    print()
    print("=" * 70)
    print("FINAL NETWORK ANALYSIS")
    print("=" * 70)

    print(f"Total packets : {summary['total_packets']}")
    print(f"Total bytes   : {format_bytes(summary['total_bytes'])}")
    print(f"Devices seen  : {device_summary['device_count']}")

    print()

    print("Protocol counts:")

    for protocol, count in summary["protocols"].items():
        print(f"  {protocol:<12}: {count}")

    print()

    print("Top source IPs:")

    for source, count in summary["top_sources"]:
        print(f"  {source:<20}: {count}")

    print()

    print("Top destinations:")

    for destination, count in summary["top_destinations"]:
        print(f"  {destination:<20}: {count}")

    print()

    print("Top destination ports:")

    for port, count in summary["top_destination_ports"]:
        service = analyzer.get_service_name(port)

        if service == "Unknown":
            print(f"  {port:<8}: {count}")
        else:
            print(
                f"  {port:<8} "
                f"({service:<10}): {count}"
            )

    print()

    print("Top services:")

    if summary["top_services"]:
        for service, count in summary["top_services"]:
            print(f"  {service:<20}: {count}")
    else:
        print("  None")

    print()

    print("Observed devices:")

    if device_summary["devices"]:
        for device in device_summary["devices"]:
            mac = device["mac"] or "-"

            print(
                f"  IP: {device['ip']:<18} "
                f"MAC: {mac:<20} "
                f"Packets: {device['packet_count']}"
            )
    else:
        print("  None")

    print()

    print("=" * 70)


def main() -> None:
    """Start the network monitor."""

    print("=" * 70)
    print("NETWORK SONIFICATION & SECURITY MONITOR")
    print("V2 - LIVE NETWORK MONITOR")
    print("=" * 70)

    print()
    print("Starting network monitoring...")
    print()

    dashboard_thread = threading.Thread(
        target=live_status_loop,
        daemon=True,
    )

    dashboard_thread.start()

    try:
        start_capture(
            packet_handler=handle_packet,
        )

    finally:
        stop_event.set()

        dashboard_thread.join(timeout=2)

        show_final_statistics()


if __name__ == "__main__":
    main()
