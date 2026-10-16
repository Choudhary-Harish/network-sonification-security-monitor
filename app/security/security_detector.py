import ipaddress
from collections import defaultdict
from typing import Optional

from app.analysis.traffic_analyzer import COMMON_SERVICES
from app.security.security_event import SecurityEvent


class SecurityDetector:
    """Detect basic security-related network events."""

    def __init__(
        self,
        packet_rate_threshold: float = 100.0,
        byte_rate_threshold: float = 100_000.0,
        repeated_connection_threshold: int = 10,
    ) -> None:
        self.known_devices: set[str] = set()

        self.packet_rate_threshold = packet_rate_threshold
        self.byte_rate_threshold = byte_rate_threshold
        self.repeated_connection_threshold = (
            repeated_connection_threshold
        )

        self.connection_counts: defaultdict[
            tuple[str, str, int], int
        ] = defaultdict(int)

        self.alerted_connections: set[
            tuple[str, str, int]
        ] = set()

        # Remember unusual flows that have already generated
        # an alert so repeated packets do not flood the event list.
        self.alerted_unusual_ports: set[
            tuple[str | None, str | None, int | None, int | None]
        ] = set()

    @staticmethod
    def is_local_ip(ip_address: str) -> bool:
        """Return True when an IP is a valid local/private address."""

        try:
            address = ipaddress.ip_address(ip_address)
        except ValueError:
            return False

        if not address.is_private:
            return False

        if address.is_multicast:
            return False

        if address.is_loopback:
            return False

        if address.is_unspecified:
            return False

        return True

    @staticmethod
    def is_multicast_ip(
        ip_address: Optional[str],
    ) -> bool:
        """Return True when an IP address is multicast."""

        if not ip_address:
            return False

        try:
            address = ipaddress.ip_address(ip_address)
        except ValueError:
            return False

        return address.is_multicast

    def check_new_device(
        self,
        ip_address: Optional[str],
        mac_address: Optional[str] = None,
    ) -> Optional[SecurityEvent]:
        """Detect a newly observed local device."""

        if not ip_address:
            return None

        if not self.is_local_ip(ip_address):
            return None

        if ip_address in self.known_devices:
            return None

        self.known_devices.add(ip_address)

        details = {
            "ip": ip_address,
        }

        if mac_address:
            details["mac"] = mac_address

        return SecurityEvent(
            event_type="NEW_DEVICE",
            severity="INFO",
            message=f"New device observed: {ip_address}",
            details=details,
        )

    def check_traffic_spike(
        self,
        packets_per_second: float,
        bytes_per_second: float,
    ) -> Optional[SecurityEvent]:
        """Detect unusually high traffic rates."""

        if (
            packets_per_second <= self.packet_rate_threshold
            and bytes_per_second <= self.byte_rate_threshold
        ):
            return None

        return SecurityEvent(
            event_type="TRAFFIC_SPIKE",
            severity="WARNING",
            message="Traffic rate exceeded configured threshold",
            details={
                "packets_per_second": packets_per_second,
                "bytes_per_second": bytes_per_second,
            },
        )

    def check_unusual_port(
        self,
        destination_port: Optional[int],
        source_port: Optional[int] = None,
        source_ip: Optional[str] = None,
        destination_ip: Optional[str] = None,
    ) -> Optional[SecurityEvent]:
        """Detect traffic involving ports outside the known service list."""

        if destination_port is None:
            return None

        # Local multicast discovery traffic should not be treated
        # as suspicious unusual-port activity.
        if self.is_multicast_ip(destination_ip):
            return None

        known_destination_service = (
            destination_port in COMMON_SERVICES
        )

        known_source_service = (
            source_port in COMMON_SERVICES
            if source_port is not None
            else False
        )

        if (
            known_destination_service
            or known_source_service
        ):
            return None

        flow_key = (
            source_ip,
            destination_ip,
            source_port,
            destination_port,
        )

        # Do not generate the same alert repeatedly for every
        # packet belonging to the same unusual flow.
        if flow_key in self.alerted_unusual_ports:
            return None

        self.alerted_unusual_ports.add(flow_key)

        details = {
            "destination_port": destination_port,
        }

        if source_port is not None:
            details["source_port"] = source_port

        if source_ip:
            details["source_ip"] = source_ip

        if destination_ip:
            details["destination_ip"] = destination_ip

        return SecurityEvent(
            event_type="UNUSUAL_PORT",
            severity="WARNING",
            message=(
                "Traffic observed on unusual port: "
                f"{destination_port}"
            ),
            details=details,
        )

    def check_repeated_connection(
        self,
        source_ip: Optional[str],
        destination_ip: Optional[str],
        destination_port: Optional[int],
    ) -> Optional[SecurityEvent]:
        """
        Count repeated connection attempts for one network flow.

        This method is called by analyze_packet() only for TCP
        SYN packets that do not also contain the ACK flag.
        """

        if (
            not source_ip
            or not destination_ip
            or destination_port is None
        ):
            return None

        connection_key = (
            source_ip,
            destination_ip,
            destination_port,
        )

        self.connection_counts[connection_key] += 1

        count = self.connection_counts[connection_key]

        if count < self.repeated_connection_threshold:
            return None

        if connection_key in self.alerted_connections:
            return None

        self.alerted_connections.add(connection_key)

        return SecurityEvent(
            event_type="REPEATED_CONNECTION",
            severity="WARNING",
            message=(
                "Repeated connection attempts detected: "
                f"{source_ip} -> "
                f"{destination_ip}:{destination_port}"
            ),
            details={
                "source_ip": source_ip,
                "destination_ip": destination_ip,
                "destination_port": destination_port,
                "connection_count": count,
            },
        )

    @staticmethod
    def is_tcp_connection_attempt(
        tcp_flags: Optional[str],
    ) -> bool:
        """
        Return True when TCP flags represent an initial SYN.

        A SYN without ACK represents the beginning of a
        normal TCP connection attempt.
        """

        if not tcp_flags:
            return False

        flags = str(tcp_flags).upper()

        return "S" in flags and "A" not in flags

    def analyze_packet(
        self,
        packet_data: dict,
    ) -> list[SecurityEvent]:
        """Run packet-level security checks."""

        events: list[SecurityEvent] = []

        source_ip = packet_data.get("source")
        destination_ip = packet_data.get("destination")

        source_mac = packet_data.get("source_mac")

        source_port = packet_data.get("source_port")
        destination_port = packet_data.get(
            "destination_port"
        )

        protocol = packet_data.get(
            "protocol",
            "OTHER",
        )

        tcp_flags = packet_data.get("tcp_flags")

        new_device = self.check_new_device(
            ip_address=source_ip,
            mac_address=source_mac,
        )

        if new_device:
            events.append(new_device)

        unusual_port = self.check_unusual_port(
            destination_port=destination_port,
            source_port=source_port,
            source_ip=source_ip,
            destination_ip=destination_ip,
        )

        if unusual_port:
            events.append(unusual_port)

        # Only count actual TCP connection attempts.
        if (
            protocol == "TCP"
            and self.is_tcp_connection_attempt(tcp_flags)
        ):
            repeated_connection = (
                self.check_repeated_connection(
                    source_ip=source_ip,
                    destination_ip=destination_ip,
                    destination_port=destination_port,
                )
            )

            if repeated_connection:
                events.append(repeated_connection)

        return events
