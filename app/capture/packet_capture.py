from typing import Callable, Optional

from scapy.all import sniff
from scapy.packet import Packet


def start_capture(
    packet_handler: Callable[[Packet], None],
    interface: Optional[str] = None,
) -> None:
    """
    Start live packet capture.

    Parameters:
        packet_handler:
            Function called whenever a packet is captured.

        interface:
            Network interface to monitor.
            If None, Scapy uses its default interface.
    """

    print("=" * 70)
    print("NETWORK SONIFICATION & SECURITY MONITOR")
    print("=" * 70)

    if interface:
        print(f"Interface : {interface}")
    else:
        print("Interface : Default")

    print("Status    : Capturing packets...")
    print("Press CTRL+C to stop.")
    print("=" * 70)

    try:
        sniff(
            iface=interface,
            prn=packet_handler,
            store=False,
        )

    except KeyboardInterrupt:
        print("\n\nPacket capture stopped.")

    except PermissionError:
        print(
            "\nPermission denied.\n"
            "Run the program with appropriate privileges."
        )
