import ipaddress


class SonificationMapper:
    """Convert network packet information into audio parameters."""

    PROTOCOL_FREQUENCIES = {
        "TCP": 440.0,
        "UDP": 660.0,
        "ICMP": 880.0,
        "OTHER": 220.0,
    }

    SERVICE_FREQUENCY_OFFSETS = {
        20: 20.0,
        21: 30.0,
        22: 50.0,
        23: 60.0,
        25: 70.0,
        53: 90.0,
        80: 110.0,
        110: 130.0,
        123: 150.0,
        143: 170.0,
        161: 190.0,
        389: 210.0,
        443: 240.0,
        445: 260.0,
        587: 280.0,
        636: 300.0,
        993: 320.0,
        995: 340.0,
        3306: 360.0,
        3389: 380.0,
        5432: 400.0,
        5900: 420.0,
        8080: 440.0,
    }

    def __init__(
        self,
        local_ip: str | None = None,
        min_frequency: float = 200.0,
        max_frequency: float = 1200.0,
        min_volume: float = 0.05,
        max_volume: float = 0.5,
    ) -> None:
        self.local_ip = local_ip
        self.min_frequency = min_frequency
        self.max_frequency = max_frequency
        self.min_volume = min_volume
        self.max_volume = max_volume

    def map_protocol_to_frequency(
        self,
        protocol: str,
    ) -> float:
        """Map a network protocol to a base frequency."""

        return self.PROTOCOL_FREQUENCIES.get(
            protocol.upper(),
            self.PROTOCOL_FREQUENCIES["OTHER"],
        )

    def map_packet_size_to_volume(
        self,
        packet_size: int,
        max_packet_size: int = 1500,
    ) -> float:
        """Map packet size to audio volume."""

        packet_size = max(0, packet_size)

        normalized = min(
            packet_size / max_packet_size,
            1.0,
        )

        return (
            self.min_volume
            + (
                normalized
                * (self.max_volume - self.min_volume)
            )
        )

    def map_port_to_frequency_offset(
        self,
        destination_port: int | None,
    ) -> float:
        """Map a known destination port to a frequency offset."""

        if destination_port is None:
            return 0.0

        return self.SERVICE_FREQUENCY_OFFSETS.get(
            destination_port,
            0.0,
        )

    def map_packet_to_frequency(
        self,
        packet_data: dict,
    ) -> float:
        """Map protocol and destination service to a frequency."""

        protocol = packet_data.get(
            "protocol",
            "OTHER",
        )

        destination_port = packet_data.get(
            "destination_port"
        )

        base_frequency = self.map_protocol_to_frequency(
            protocol
        )

        service_offset = self.map_port_to_frequency_offset(
            destination_port
        )

        frequency = base_frequency + service_offset

        return min(
            max(frequency, self.min_frequency),
            self.max_frequency,
        )

    def map_direction_to_pan(
        self,
        packet_data: dict,
    ) -> float:
        """
        Map packet direction to stereo position.

        Outgoing traffic:
            local machine -> remote machine
            Returns -1.0 (left)

        Incoming traffic:
            remote machine -> local machine
            Returns +1.0 (right)

        Unknown direction:
            Returns 0.0 (center)
        """

        if not self.local_ip:
            return 0.0

        source_ip = packet_data.get("source")
        destination_ip = packet_data.get("destination")

        if source_ip == self.local_ip:
            return -1.0

        if destination_ip == self.local_ip:
            return 1.0

        return 0.0

    def map_packet(
        self,
        packet_data: dict,
    ) -> dict:
        """
        Convert packet information into audio parameters.

        Returns:
            Dictionary containing frequency, volume,
            duration, and stereo pan.
        """

        packet_size = packet_data.get(
            "size",
            0,
        )

        frequency = self.map_packet_to_frequency(
            packet_data
        )

        volume = self.map_packet_size_to_volume(
            packet_size
        )

        pan = self.map_direction_to_pan(
            packet_data
        )

        return {
            "frequency": frequency,
            "volume": volume,
            "duration": 0.08,
            "pan": pan,
        }
