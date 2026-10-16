import socket

from app.audio.sonification_mapper import SonificationMapper
from app.audio.sound_engine import SoundEngine


class SonificationEngine:
    """Convert network packets into audible events."""

    def __init__(
        self,
        local_ip: str | None = None,
    ) -> None:
        if local_ip is None:
            local_ip = self._detect_local_ip()

        self.local_ip = local_ip

        self.mapper = SonificationMapper(
            local_ip=local_ip
        )

        self.sound_engine = SoundEngine()

    @staticmethod
    def _detect_local_ip() -> str | None:
        """
        Detect the local IPv4 address used for outbound traffic.

        A UDP socket is used only to determine which local
        interface/IP the operating system would use. No
        network data is actually sent.
        """

        try:
            with socket.socket(
                socket.AF_INET,
                socket.SOCK_DGRAM,
            ) as sock:
                sock.connect(("8.8.8.8", 80))
                return sock.getsockname()[0]

        except OSError:
            return None

    def sonify_packet(
        self,
        packet_data: dict,
    ) -> None:
        """Convert one packet into a stereo sound."""

        audio_parameters = self.mapper.map_packet(
            packet_data
        )

        self.sound_engine.volume = (
            audio_parameters["volume"]
        )

        self.sound_engine.play_tone(
            frequency=audio_parameters["frequency"],
            duration=audio_parameters["duration"],
            pan=audio_parameters["pan"],
        )
