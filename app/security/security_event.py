from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Optional


@dataclass
class SecurityEvent:
    """
    Represent a security-related event detected by the monitor.
    """

    event_type: str
    severity: str
    message: str
    timestamp: datetime = field(
        default_factory=datetime.now
    )

    source_ip: Optional[str] = None
    destination_ip: Optional[str] = None
    source_port: Optional[int] = None
    destination_port: Optional[int] = None
    protocol: Optional[str] = None

    details: dict[str, Any] = field(
        default_factory=dict
    )

    def to_dict(self) -> dict[str, Any]:
        """
        Convert the security event into a dictionary.
        """

        return {
            "event_type": self.event_type,
            "severity": self.severity,
            "message": self.message,
            "timestamp": self.timestamp.isoformat(),
            "source_ip": self.source_ip,
            "destination_ip": self.destination_ip,
            "source_port": self.source_port,
            "destination_port": self.destination_port,
            "protocol": self.protocol,
            "details": self.details,
        }

    def is_high_severity(self) -> bool:
        """
        Return True when the event severity is high or critical.
        """

        return self.severity.lower() in {
            "high",
            "critical",
        }

    def __str__(self) -> str:
        """
        Return a human-readable representation of the event.
        """

        return (
            f"[{self.severity.upper()}] "
            f"{self.event_type}: {self.message}"
        )
