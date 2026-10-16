from dataclasses import dataclass, field
from typing import Any

from app.analysis.traffic_analyzer import TrafficAnalyzer
from app.discovery.device_monitor import DeviceMonitor
from app.security.security_event import SecurityEvent


@dataclass
class DashboardState:
    """
    Provide a clean snapshot of monitoring data for the dashboard.

    The dashboard should consume this state instead of directly
    manipulating the network monitoring components.
    """

    analyzer: TrafficAnalyzer
    device_monitor: DeviceMonitor
    security_events: list[SecurityEvent] = field(
        default_factory=list
    )

    def get_traffic_summary(self) -> dict[str, Any]:
        """Return the current traffic statistics."""

        return self.analyzer.get_summary()

    def get_protocol_stats(self) -> dict[str, int]:
        """Return protocol traffic counts."""

        summary = self.analyzer.get_summary()

        return dict(
            summary.get("protocols", {})
        )

    def get_top_services(
        self,
        limit: int = 10,
    ) -> list[tuple[str, int]]:
        """Return the most frequently observed services."""

        return self.analyzer.get_top_services(
            limit=limit
        )

    def get_devices(self) -> list[dict[str, Any]]:
        """Return currently observed local devices."""

        return self.device_monitor.get_devices()

    def get_device_count(self) -> int:
        """Return the number of observed local devices."""

        return self.device_monitor.get_device_count()

    def get_security_events(
        self,
        limit: int = 20,
    ) -> list[SecurityEvent]:
        """Return the most recent security events."""

        return self.security_events[-limit:]

    def get_security_event_count(self) -> int:
        """Return the number of stored security events."""

        return len(self.security_events)

    def get_security_event_counts(
        self,
    ) -> dict[str, int]:
        """Count security events by event type."""

        counts: dict[str, int] = {}

        for event in self.security_events:
            event_type = event.event_type

            counts[event_type] = (
                counts.get(event_type, 0) + 1
            )

        return counts

    def get_dashboard_snapshot(self) -> dict[str, Any]:
        """
        Return all information needed for a dashboard refresh.

        This method provides a stable boundary between the
        monitoring backend and the graphical dashboard.
        """

        traffic = self.get_traffic_summary()

        return {
            "traffic": traffic,
            "protocols": self.get_protocol_stats(),
            "top_services": self.get_top_services(),
            "devices": self.get_devices(),
            "device_count": self.get_device_count(),
            "security_events": self.get_security_events(),
            "security_event_count": (
                self.get_security_event_count()
            ),
            "security_event_counts": (
                self.get_security_event_counts()
            ),
        }

