import threading
from pathlib import Path
from typing import Callable, Optional

from scapy.all import AsyncSniffer
from scapy.packet import Packet
from scapy.utils import PcapWriter


def start_capture(
    packet_handler: Callable[[Packet], None],
    interface: Optional[str] = None,
    stop_event: Optional[threading.Event] = None,
    capture_path: Optional[Path | str] = None,
) -> None:
    """
    Capture live packets without storing them in memory.

    If capture_path is provided, write every packet to a PCAP file
    while continuing to send it to the existing packet_handler.
    """
    if stop_event is None:
        stop_event = threading.Event()

    sniffer = None
    writer = None

    try:
        if capture_path is not None:
            path = Path(capture_path)
            path.parent.mkdir(parents=True, exist_ok=True)
            writer = PcapWriter(str(path), append=False, sync=True)

        def on_packet(packet: Packet) -> None:
            if writer is not None:
                writer.write(packet)
            packet_handler(packet)

        sniffer = AsyncSniffer(
            iface=interface,
            prn=on_packet,
            store=False,
        )
        sniffer.start()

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
        raise

    finally:
        if sniffer is not None and sniffer.running:
            sniffer.stop()

        if writer is not None:
            writer.close()
