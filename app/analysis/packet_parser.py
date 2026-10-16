from typing import Any, Dict

from scapy.layers.inet import IP, TCP, UDP, ICMP
from scapy.layers.l2 import Ether
from scapy.packet import Packet


def normalize_mac(mac_address: str | None) -> str | None:
    """Normalize a MAC address to lowercase."""

    if not mac_address:
        return None

    return mac_address.lower()


def parse_packet(packet: Packet) -> Dict[str, Any]:
    """
    Parse a Scapy packet and extract useful network information.

    Returns a dictionary containing:
    - source IP
    - destination IP
    - source MAC
    - destination MAC
    - protocol
    - source port
    - destination port
    - TCP flags
    - packet size
    """

    result = {
        "source": None,
        "destination": None,
        "source_mac": None,
        "destination_mac": None,
        "protocol": "OTHER",
        "source_port": None,
        "destination_port": None,
        "tcp_flags": None,
        "size": len(packet),
    }

    # Extract Ethernet information when available.
    if packet.haslayer(Ether):
        ethernet_layer = packet[Ether]

        result["source_mac"] = normalize_mac(
            ethernet_layer.src
        )

        result["destination_mac"] = normalize_mac(
            ethernet_layer.dst
        )

    # We currently focus on IPv4 packets.
    if not packet.haslayer(IP):
        return result

    ip_layer = packet[IP]

    result["source"] = ip_layer.src
    result["destination"] = ip_layer.dst

    if packet.haslayer(TCP):
        result["protocol"] = "TCP"
        result["source_port"] = packet[TCP].sport
        result["destination_port"] = packet[TCP].dport
        result["tcp_flags"] = str(packet[TCP].flags)

    elif packet.haslayer(UDP):
        result["protocol"] = "UDP"
        result["source_port"] = packet[UDP].sport
        result["destination_port"] = packet[UDP].dport

    elif packet.haslayer(ICMP):
        result["protocol"] = "ICMP"

    return result
