from collections import Counter
from typing import Any, Dict


class TrafficStats:
    """Maintain basic network traffic statistics."""

    def __init__(self) -> None:
        self.total_packets = 0
        self.total_bytes = 0

        self.protocol_counts = Counter()
        self.source_counts = Counter()
        self.destination_counts = Counter()
        self.port_counts = Counter()

    def update(self, packet_data: Dict[str, Any]) -> None:
        """Update statistics using parsed packet information."""

        self.total_packets += 1
        self.total_bytes += packet_data.get("size", 0)

        protocol = packet_data.get("protocol")

        if protocol:
            self.protocol_counts[protocol] += 1

        source = packet_data.get("source")

        if source:
            self.source_counts[source] += 1

        destination = packet_data.get("destination")

        if destination:
            self.destination_counts[destination] += 1

        destination_port = packet_data.get("destination_port")

        if destination_port:
            self.port_counts[destination_port] += 1

    def summary(self) -> Dict[str, Any]:
        """Return the current statistics."""

        return {
            "total_packets": self.total_packets,
            "total_bytes": self.total_bytes,
            "protocol_counts": dict(self.protocol_counts),
            "top_sources": self.source_counts.most_common(5),
            "top_destinations": self.destination_counts.most_common(5),
            "top_ports": self.port_counts.most_common(5),
        }
