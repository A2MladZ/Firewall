"""
packet_capture.py

Simple wrapper around Scapy's sniff function to capture live packets.
The sniffer calls a user-provided callback for every captured packet.

Running this file directly will just print basic packet info and is
useful for quick testing.
"""

from typing import Callable, Optional

try:
    # Scapy imports may be slow; import only what we need
    from scapy.all import sniff, Packet
except ImportError:
    sniff = None
    Packet = object  # type: ignore


class PacketSniffer:
    """
    Beginner-friendly packet sniffer using Scapy.

    It calls the provided callback for each captured packet.
    """

    def __init__(
        self,
        packet_handler: Callable[[Packet], None],
        interface: Optional[str] = None,
        filter_expr: str = "",
    ) -> None:
        """
        :param packet_handler: function to call for each packet
        :param interface: network interface name (None = default)
        :param filter_expr: BPF filter string, e.g. "tcp or udp"
        """
        self.packet_handler = packet_handler
        self.interface = interface
        self.filter_expr = filter_expr

    def start(self, count: int = 0) -> None:
        """
        Start sniffing packets.

        :param count: number of packets to capture (0 = infinite)
        """
        if sniff is None:
            raise RuntimeError(
                "Scapy is not installed. Install it with 'pip install scapy'."
            )

        sniff(
            iface=self.interface,
            filter=self.filter_expr,
            prn=self.packet_handler,
            store=False,
            count=count,
        )


if __name__ == "__main__":
    # Very simple demo: print a line for each packet
    def print_packet(pkt: Packet) -> None:
        try:
            print(pkt.summary())
        except Exception as exc:  # pragma: no cover - defensive
            print(f"Error printing packet: {exc}")

    sniffer = PacketSniffer(packet_handler=print_packet)
    print("Starting test packet capture (Ctrl+C to stop)...")
    sniffer.start()

