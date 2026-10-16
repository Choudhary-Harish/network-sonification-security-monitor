
import threading
import time
from collections import deque

from app.analysis.packet_parser import parse_packet
from app.analysis.traffic_analyzer import TrafficAnalyzer
from app.audio.sonification_engine import SonificationEngine
from app.capture.packet_capture import start_capture
from app.discovery.device_monitor import DeviceMonitor
from app.security.security_detector import SecurityDetector


analyzer = TrafficAnalyzer()
device_monitor = DeviceMonitor()
sonification_engine = SonificationEngine()
security_detector = SecurityDetector()

stop_event = threading.Event()

recent_security_events = deque(maxlen=20)
security_event_lock = threading.Lock()

# Prevent the same traffic-spike condition from creating
# a new alert every status refresh.
TRAFFIC_SPIKE_ALERT_COOLDOWN = 10.0
last_traffic_spike_alert = 0.0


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


def add_security_events(events: list) -> None:
    """Add security events to the recent event buffer."""

    if not events:
        return

    with security_event_lock:
        for event in events:
            recent_security_events.append(event)


def process_security_events(packet_data: dict) -> None:
    """Run packet-level security detection rules."""

    events = security_detector.analyze_packet(
        packet_data
    )

    add_security_events(events)


def check_traffic_spike() -> None:
    """
    Check current traffic rate for a traffic-spike event.

    A cooldown prevents the same sustained traffic spike from
    generating an alert every second.
    """

    global last_traffic_spike_alert

    summary = analyzer.get_summary()

    packets_per_second = summary[
        "packets_per_second"
    ]

    bytes_per_second = summary[
        "bytes_per_second"
    ]

    event = security_detector.check_traffic_spike(
        packets_per_second=packets_per_second,
        bytes_per_second=bytes_per_second,
    )

    if event is None:
        return

    current_time = time.monotonic()

    if (
        current_time - last_traffic_spike_alert
        < TRAFFIC_SPIKE_ALERT_COOLDOWN
    ):
        return

    last_traffic_spike_alert = current_time

    add_security_events([event])


def handle_packet(packet) -> None:
    """Process every captured packet."""

    packet_data = parse_packet(packet)

    analyzer.process_packet(packet_data)

    observe_packet_devices(packet_data)

    process_security_events(packet_data)

    sonification_engine.sonify_packet(packet_data)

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


def display_security_events() -> None:
    """Display the most recent security events."""

    with security_event_lock:
        events = list(recent_security_events)

    if not events:
        print("No security events detected.")
        return

    for event in events[-10:]:
        timestamp = event.timestamp.strftime(
            "%H:%M:%S"
        )

        print(
            f"[{timestamp}] "
            f"{event.severity:<7} "
            f"{event.event_type:<20} "
            f"{event.message}"
        )


def display_status() -> None:
    """Display live traffic statistics and security events."""

    while not stop_event.is_set():
        summary = analyzer.get_summary()

        # Check traffic-rate based security rules once per
        # status refresh instead of once per captured packet.
        check_traffic_spike()

        print("\033[2J\033[H", end="")

        print("=" * 80)
        print(
            "        NETWORK SONIFICATION & SECURITY MONITOR"
        )
        print("=" * 80)

        print()
        print(
            f"Local IP      : "
            f"{sonification_engine.local_ip or 'Unknown'}"
        )

        print()
        print("Live Traffic")
        print("-" * 80)

        print(
            f"Packets       : "
            f"{summary['total_packets']}"
        )

        print(
            f"Total Bytes   : "
            f"{summary['total_bytes']}"
        )

        print(
            f"Packets/sec   : "
            f"{summary['packets_per_second']:.2f}"
        )

        print(
            f"Bytes/sec     : "
            f"{summary['bytes_per_second']:.2f}"
        )

        print()
        print("Protocols")
        print("-" * 80)

        for protocol, count in summary[
            "protocols"
        ].items():
            print(
                f"{protocol:<10}: {count}"
            )

        print()
        print("Top Services")
        print("-" * 80)

        for service, count in analyzer.get_top_services(
            limit=10
        ):
            print(
                f"{service:<10}: {count}"
            )

        print()
        print("Observed Devices")
        print("-" * 80)

        for device in device_monitor.get_devices():
            print(
                f"{device['ip']:<16} "
                f"{str(device['mac']):<18} "
                f"packets={device['packet_count']}"
            )

        print()
        print("Security Events")
        print("-" * 80)

        display_security_events()

        print()
        print("=" * 80)
        print("Press Ctrl+C to stop.")
        print("=" * 80)

        stop_event.wait(1)


def main() -> None:
    """Start the network monitoring system."""

    status_thread = threading.Thread(
        target=display_status,
        daemon=True,
    )

    status_thread.start()

    try:
        print("Starting network capture...")
        print("Audio sonification enabled.")
        print("Security detection enabled.")

        print(
            f"Detected local IP: "
            f"{sonification_engine.local_ip or 'Unknown'}"
        )

        print()

        start_capture(
            packet_handler=handle_packet
        )

    except KeyboardInterrupt:
        print(
            "\nStopping monitor..."
        )

    finally:
        stop_event.set()

        sonification_engine.sound_engine.stop()

        status_thread.join(
            timeout=2
        )

        print()
        print("=" * 80)
        print("FINAL TRAFFIC SUMMARY")
        print("=" * 80)

        summary = analyzer.get_summary()

        print(
            f"Total packets : "
            f"{summary['total_packets']}"
        )

        print(
            f"Total bytes   : "
            f"{summary['total_bytes']}"
        )

        print(
            f"Packets/sec   : "
            f"{summary['packets_per_second']:.2f}"
        )

        print()
        print("Protocols:")

        for protocol, count in summary[
            "protocols"
        ].items():
            print(
                f"  {protocol}: "
                f"{count}"
            )

        print()
        print(
            f"Observed devices: "
            f"{device_monitor.get_device_count()}"
        )

        with security_event_lock:
            security_event_count = len(
                recent_security_events
            )

        print(
            f"Security events: "
            f"{security_event_count}"
        )

        print("=" * 80)
        print(
            "Monitor stopped cleanly."
        )
        print("=" * 80)


if __name__ == "__main__":
    main()
