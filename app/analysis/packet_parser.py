from typing import Any, Dict

from scapy.layers.inet import IP, TCP, UDP, ICMP
from scapy.packet import Packet


def parse_packet(packet: Packet) -> Dict[str, Any]:
    """
    Parse a Scapy packet and extract useful network information.

    Returns a dictionary containing:
    - source IP
    - destination IP
    - protocol
    - source port
    - destination port
    - packet size
    """

    result = {
        "source": None,
        "destination": None,
        "protocol": "OTHER",
        "source_port": None,
        "destination_port": None,
        "size": len(packet),
    }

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

    elif packet.haslayer(UDP):
        result["protocol"] = "UDP"
        result["source_port"] = packet[UDP].sport
        result["destination_port"] = packet[UDP].dport

    elif packet.haslayer(ICMP):
        result["protocol"] = "ICMP"

    return result
