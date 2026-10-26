import threading
from collections import deque
from datetime import datetime
from pathlib import Path
from typing import Optional

from app.analysis.packet_parser import parse_packet
from app.analysis.traffic_analyzer import TrafficAnalyzer
from app.audio.sonification_engine import SonificationEngine
from app.capture.packet_capture import start_capture
from app.dashboard.dashboard_state import DashboardState
from app.discovery.device_monitor import DeviceMonitor
from app.security.security_detector import SecurityDetector


class DashboardController:
    """Coordinate network capture, analysis, security, and audio."""

    def __init__(self) -> None:
        self.analyzer = TrafficAnalyzer()
        self.device_monitor = DeviceMonitor()
        self.security_detector = SecurityDetector()

        self.security_events = deque(maxlen=100)
        self.packet_history = deque(maxlen=100)

        self._capture_thread: Optional[threading.Thread] = None
        self._stop_event = threading.Event()
        self._lock = threading.Lock()
        self._running = False
        self.last_capture_path: Optional[Path] = None
        self.last_capture_error: Optional[str] = None

        self._audio_enabled = False
        self._audio_volume = 0.2
        self._audio_lock = threading.Lock()
        self._sonification_engine: Optional[SonificationEngine] = None

    def set_audio_enabled(self, enabled: bool) -> None:
        """Enable or disable packet sonification."""

        with self._audio_lock:
            if enabled and self._sonification_engine is None:
                self._sonification_engine = SonificationEngine()

            self._audio_enabled = enabled

            if self._sonification_engine is not None:
                self._sonification_engine.sound_engine.volume = (
                    self._audio_volume
                )

    def set_audio_volume(self, volume: float) -> None:
        """Set audio volume between zero and one."""

        volume = max(0.0, min(1.0, float(volume)))

        with self._audio_lock:
            self._audio_volume = volume

            if self._sonification_engine is not None:
                self._sonification_engine.sound_engine.volume = volume

    def _sonify_packet(self, packet_data: dict) -> None:
        """Play the mapped sound when audio is enabled."""

        with self._audio_lock:
            if not self._audio_enabled:
                return

            engine = self._sonification_engine

            if engine is not None:
                engine.sound_engine.volume = self._audio_volume
                engine.sonify_packet(packet_data)

    def handle_packet(self, packet) -> None:
        """Analyze a captured packet and update monitoring history."""

        packet_data = parse_packet(packet)

        packet_record = {
            "timestamp": datetime.now().strftime("%H:%M:%S"),
            "source": packet_data.get("source") or "—",
            "destination": packet_data.get("destination") or "—",
            "protocol": packet_data.get("protocol", "OTHER"),
            "source_port": packet_data.get("source_port"),
            "destination_port": packet_data.get("destination_port"),
            "size": packet_data.get("size", 0),
        }

        with self._lock:
            self.packet_history.append(packet_record)

        self.analyzer.process_packet(packet_data)
        self._observe_devices(packet_data)

        events = self.security_detector.analyze_packet(packet_data)

        if events:
            with self._lock:
                self.security_events.extend(events)

        self._sonify_packet(packet_data)

    def get_recent_packets(self, limit: int = 100) -> list[dict]:
        """Return the newest captured packet records."""

        limit = max(0, int(limit))

        with self._lock:
            packets = list(self.packet_history)

        return packets[-limit:] if limit else []

    def _observe_devices(self, packet_data: dict) -> None:
        """Register locally observed devices."""

        for ip_key, mac_key in (
            ("source", "source_mac"),
            ("destination", "destination_mac"),
        ):
            ip_address = packet_data.get(ip_key)

            if ip_address:
                self.device_monitor.observe_device(
                    ip_address=ip_address,
                    mac_address=packet_data.get(mac_key),
                )

    def _capture_worker(self) -> None:
        """Run packet capture and save this session to a PCAP file."""

        try:
            captures_dir = Path("captures")
            captures_dir.mkdir(parents=True, exist_ok=True)

            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S_%f")
            capture_path = captures_dir / f"capture_{timestamp}.pcap"

            self.last_capture_error = None
            start_capture(
                packet_handler=self.handle_packet,
                stop_event=self._stop_event,
                capture_path=capture_path,
            )

            # start_capture closes its PCAP writer before returning.
            self.last_capture_path = capture_path

        except Exception as exc:
            self.last_capture_error = f"{type(exc).__name__}: {exc}"
            self.last_capture_path = None
        finally:
            self._running = False

    def get_last_capture_path(self) -> Optional[Path]:
        """Return the last completed capture file, if available."""

        thread = self._capture_thread
        if thread is not None and thread.is_alive():
            return None

        path = self.last_capture_path
        return path if path is not None and path.is_file() else None

    def start(self) -> None:
        """Start packet capture without duplicate threads."""

        if self._running:
            return

        if (
            self._capture_thread is not None
            and self._capture_thread.is_alive()
        ):
            return

        self._stop_event.clear()

        self._capture_thread = threading.Thread(
            target=self._capture_worker,
            daemon=True,
        )

        self._running = True
        self._capture_thread.start()

    def stop(self) -> None:
        """Request packet capture shutdown."""

        self._stop_event.set()

        if (
            self._capture_thread is not None
            and self._capture_thread.is_alive()
        ):
            self._capture_thread.join(timeout=2)

        self._running = (
            self._capture_thread is not None
            and self._capture_thread.is_alive()
        )

    def is_running(self) -> bool:
        """Return whether capture is running."""

        return self._running

    def get_state(self) -> DashboardState:
        """Return the current dashboard state."""

        with self._lock:
            events = list(self.security_events)

        return DashboardState(
            analyzer=self.analyzer,
            device_monitor=self.device_monitor,
            security_events=events,
        )

    def shutdown(self) -> None:
        """Stop capture and release audio resources."""

        self.stop()

        with self._audio_lock:
            self._audio_enabled = False
            engine = self._sonification_engine
            self._sonification_engine = None

        if engine is not None:
            engine.sound_engine.stop()
