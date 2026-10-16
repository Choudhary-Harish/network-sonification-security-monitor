"""Offline analysis for authorized PCAP and PCAPNG captures."""

from collections import Counter
from pathlib import Path
from typing import Any

from scapy.utils import PcapReader

from app.analysis.packet_parser import parse_packet


SUPPORTED_EXTENSIONS = {".pcap", ".pcapng", ".cap"}


def analyze_capture(file_path: str | Path) -> dict[str, Any]:
    """Analyze a capture file and return a JSON-friendly summary."""

    path = Path(file_path).expanduser()

    if not path.exists():
        raise ValueError(f"Capture file does not exist: {path}")

    if not path.is_file():
        raise ValueError(f"Capture path is not a file: {path}")

    if path.suffix.lower() not in SUPPORTED_EXTENSIONS:
        raise ValueError(
            "Unsupported file extension. Use .pcap, .pcapng, or .cap."
        )

    protocols: Counter[str] = Counter()
    sources: Counter[str] = Counter()
    destinations: Counter[str] = Counter()
    ports: Counter[int] = Counter()

    total_packets = 0
    total_bytes = 0
    malformed_packets = 0
    first_timestamp = None
    last_timestamp = None

    try:
        with PcapReader(str(path)) as reader:
            for packet in reader:
                try:
                    parsed = parse_packet(packet)
                    packet_size = int(parsed.get("size", len(packet)))
                    protocol = str(parsed.get("protocol") or "OTHER")

                    total_packets += 1
                    total_bytes += packet_size
                    protocols[protocol] += 1

                    source = parsed.get("source")
                    destination = parsed.get("destination")

                    if source:
                        sources[str(source)] += 1
                    if destination:
                        destinations[str(destination)] += 1

                    for key in ("source_port", "destination_port"):
                        port = parsed.get(key)
                        if port is not None:
                            ports[int(port)] += 1

                    timestamp = getattr(packet, "time", None)
                    if timestamp is not None:
                        timestamp = float(timestamp)
                        first_timestamp = (
                            timestamp if first_timestamp is None
                            else min(first_timestamp, timestamp)
                        )
                        last_timestamp = (
                            timestamp if last_timestamp is None
                            else max(last_timestamp, timestamp)
                        )

                except (ValueError, TypeError, AttributeError, KeyError):
                    malformed_packets += 1

    except Exception as exc:
        raise ValueError(
            f"Could not read capture file '{path}': {exc}"
        ) from exc

    duration = (
        max(0.0, last_timestamp - first_timestamp)
        if first_timestamp is not None and last_timestamp is not None
        else 0.0
    )

    return {
        "file_name": path.name,
        "total_packets": total_packets,
        "total_bytes": total_bytes,
        "duration_seconds": round(duration, 6),
        "packets_per_second": (
            round(total_packets / duration, 3) if duration > 0 else 0.0
        ),
        "protocol_counts": dict(protocols.most_common()),
        "top_source_ips": sources.most_common(10),
        "top_destination_ips": destinations.most_common(10),
        "top_ports": ports.most_common(10),
        "malformed_packets": malformed_packets,
    }
