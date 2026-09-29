import ipaddress
from datetime import datetime
from typing import Optional


class DeviceMonitor:
    """Track devices observed on an authorized local network."""

    def __init__(self) -> None:
        self.devices: dict[str, dict] = {}

    @staticmethod
    def is_local_ip(ip_address: str) -> bool:
        """Return True when an IP belongs to a private/local network."""

        try:
            address = ipaddress.ip_address(ip_address)
        except ValueError:
            return False

        return address.is_private

    def observe_device(
        self,
        ip_address: Optional[str],
        mac_address: Optional[str] = None,
    ) -> None:
        """
        Record a locally observed device.

        Public Internet IP addresses are ignored because their
        Ethernet MAC address is not the remote device's MAC.
        """

        if not ip_address:
            return

        if not self.is_local_ip(ip_address):
            return

        now = datetime.now()

        if ip_address not in self.devices:
            self.devices[ip_address] = {
                "ip": ip_address,
                "mac": mac_address,
                "first_seen": now,
                "last_seen": now,
                "packet_count": 1,
            }
            return

        device = self.devices[ip_address]

        device["last_seen"] = now
        device["packet_count"] += 1

        if mac_address and not device["mac"]:
            device["mac"] = mac_address

    def get_device(self, ip_address: str) -> Optional[dict]:
        """Return information about a specific device."""

        return self.devices.get(ip_address)

    def get_devices(self) -> list[dict]:
        """Return all observed local devices."""

        return list(self.devices.values())

    def get_device_count(self) -> int:
        """Return the number of observed local devices."""

        return len(self.devices)

    def get_summary(self) -> dict:
        """Return a summary of observed local devices."""

        return {
            "device_count": self.get_device_count(),
            "devices": self.get_devices(),
        }
