import threading
from typing import Callable, Optional

from scapy.all import AsyncSniffer
from scapy.packet import Packet


def start_capture(
    packet_handler: Callable[[Packet], None],
    interface: Optional[str] = None,
    stop_event: Optional[threading.Event] = None,
) -> None:
    """
    Start live packet capture.

    Parameters:
        packet_handler:
            Function called whenever a packet is captured.

        interface:
            Network interface to monitor.
            If None, Scapy uses its default interface.

        stop_event:
            Optional event used to request capture shutdown.

            The capture checks this event whenever a packet
            arrives. When set, packet capture stops cleanly.
    """

    if stop_event is None:
        stop_event = threading.Event()

    sniffer = None

    try:
        sniffer = AsyncSniffer(
            iface=interface,
            prn=packet_handler,
            store=False,
        )
        sniffer.start()

        # Check the stop request independently of packet arrivals.
        while not stop_event.wait(timeout=0.1):
            if not sniffer.running:
                break

    except KeyboardInterrupt:
        pass

    except PermissionError:
        print(
            "\nPermission denied.\n"
            "Run the program with appropriate privileges."
        )

    finally:
        if sniffer is not None and sniffer.running:
            sniffer.stop()
