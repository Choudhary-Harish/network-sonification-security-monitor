from collections import Counter, deque
from time import monotonic


COMMON_SERVICES = {
    20: "FTP-DATA",
    21: "FTP",
    22: "SSH",
    23: "TELNET",
    25: "SMTP",
    53: "DNS",
    67: "DHCP",
    68: "DHCP",
    69: "TFTP",
    80: "HTTP",
    110: "POP3",
    123: "NTP",
    143: "IMAP",
    161: "SNMP",
    389: "LDAP",
    443: "HTTPS",
    445: "SMB",
    587: "SMTP",
    636: "LDAPS",
    993: "IMAPS",
    995: "POP3S",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
    5900: "VNC",
    8080: "HTTP-ALT",
}


class TrafficAnalyzer:
    """
    Analyze parsed network packets and calculate traffic statistics.
    """

    def __init__(self, rate_window: float = 1.0):
        self.total_packets = 0
        self.total_bytes = 0

        self.protocols = Counter()
        self.source_ips = Counter()
        self.destination_ips = Counter()
        self.source_ports = Counter()
        self.destination_ports = Counter()
        self.services = Counter()

        self.rate_window = rate_window
        self._rate_events = deque()

    def process_packet(self, packet: dict) -> None:
        """
        Process one parsed packet.
        """

        self.total_packets += 1

        size = packet.get("size", 0)

        if isinstance(size, int):
            self.total_bytes += size
            packet_size = size
        else:
            packet_size = 0

        protocol = packet.get("protocol")

        if protocol:
            self.protocols[protocol] += 1

        source = packet.get("source")

        if source and source != "-":
            self.source_ips[source] += 1

        destination = packet.get("destination")

        if destination and destination != "-":
            self.destination_ips[destination] += 1

        source_port = packet.get("source_port")

        if isinstance(source_port, int):
            self.source_ports[source_port] += 1

        destination_port = packet.get("destination_port")

        if isinstance(destination_port, int):
            self.destination_ports[destination_port] += 1

            service = self.get_service_name(destination_port)

            if service != "Unknown":
                self.services[service] += 1

        self._record_rate_event(packet_size)

    def _record_rate_event(self, packet_size: int) -> None:
        """
        Record a packet event for rate calculations.
        """

        now = monotonic()

        self._rate_events.append((now, packet_size))

        self._remove_old_rate_events(now)

    def _remove_old_rate_events(self, now: float) -> None:
        """
        Remove events outside the configured rate window.
        """

        cutoff = now - self.rate_window

        while self._rate_events and self._rate_events[0][0] < cutoff:
            self._rate_events.popleft()

    def get_packets_per_second(self) -> float:
        """
        Return the current packets-per-second rate.
        """

        now = monotonic()
        self._remove_old_rate_events(now)

        if self.rate_window <= 0:
            return 0.0

        return len(self._rate_events) / self.rate_window

    def get_bytes_per_second(self) -> float:
        """
        Return the current bytes-per-second rate.
        """

        now = monotonic()
        self._remove_old_rate_events(now)

        if self.rate_window <= 0:
            return 0.0

        total_bytes = sum(size for _, size in self._rate_events)

        return total_bytes / self.rate_window

    @staticmethod
    def get_service_name(port: int) -> str:
        """
        Return the common service name for a TCP/UDP port.

        Unknown ports are returned as 'Unknown'.
        """

        return COMMON_SERVICES.get(port, "Unknown")

    def get_top_sources(self, limit: int = 10):
        """
        Return the most active source IP addresses.
        """

        return self.source_ips.most_common(limit)

    def get_top_destinations(self, limit: int = 10):
        """
        Return the most active destination IP addresses.
        """

        return self.destination_ips.most_common(limit)

    def get_top_source_ports(self, limit: int = 10):
        """
        Return the most frequently used source ports.
        """

        return self.source_ports.most_common(limit)

    def get_top_destination_ports(self, limit: int = 10):
        """
        Return the most frequently used destination ports.
        """

        return self.destination_ports.most_common(limit)

    def get_top_services(self, limit: int = 10):
        """
        Return the most frequently observed known services.
        """

        return self.services.most_common(limit)

    def get_protocol_stats(self):
        """
        Return protocol statistics.
        """

        return self.protocols.most_common()

    def get_summary(self):
        """
        Return a complete traffic-analysis summary.
        """

        return {
            "total_packets": self.total_packets,
            "total_bytes": self.total_bytes,
            "packets_per_second": self.get_packets_per_second(),
            "bytes_per_second": self.get_bytes_per_second(),
            "protocols": dict(self.protocols),
            "top_sources": self.get_top_sources(),
            "top_destinations": self.get_top_destinations(),
            "top_source_ports": self.get_top_source_ports(),
            "top_destination_ports": self.get_top_destination_ports(),
            "top_services": self.get_top_services(),
        }
