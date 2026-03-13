"""
feature_extraction.py

Helpers to turn raw Scapy packets into numeric features that can be
fed into a machine learning model.

For simplicity this example extracts:
- source IP
- destination IP
- protocol (TCP/UDP/other)
- source port
- destination port
- packet size (bytes)
- packet count seen so far for this source IP (simple frequency proxy)
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, Tuple, Any
import time

try:
    from scapy.all import Packet, IP, TCP, UDP
except ImportError:
    Packet = object  # type: ignore
    IP = TCP = UDP = object  # type: ignore


@dataclass
class PacketFeatures:
    src_ip: str
    dst_ip: str
    protocol: str
    src_port: int
    dst_port: int
    packet_size: int
    src_ip_packet_count: int

    def to_feature_vector(self) -> Dict[str, Any]:
        """
        Return a plain dict representation (easy to log or convert to ML input).
        """
        return {
            "src_ip": self.src_ip,
            "dst_ip": self.dst_ip,
            "protocol": self.protocol,
            "src_port": self.src_port,
            "dst_port": self.dst_port,
            "packet_size": self.packet_size,
            "src_ip_packet_count": self.src_ip_packet_count,
        }


class FeatureExtractor:
    """
    Extracts basic features from network packets.

    It also keeps track of how many packets have been seen per source IP,
    which is a very rough measure of "packet frequency" for that IP
    during the lifetime of the program.
    """

    def __init__(self) -> None:
        # Simple in-memory counter: src_ip -> count
        self._ip_packet_counts: Dict[str, int] = {}
        self._start_time = time.time()

    def _update_ip_count(self, src_ip: str) -> int:
        current = self._ip_packet_counts.get(src_ip, 0) + 1
        self._ip_packet_counts[src_ip] = current
        return current

    def extract(self, packet: Packet) -> PacketFeatures:
        """
        Extract features from a Scapy packet and return a PacketFeatures object.
        """
        src_ip = "0.0.0.0"
        dst_ip = "0.0.0.0"
        protocol = "OTHER"
        src_port = 0
        dst_port = 0

        # IP layer
        if hasattr(packet, "getlayer"):
            ip_layer = packet.getlayer(IP)
        else:
            ip_layer = None

        if ip_layer is not None:
            src_ip = getattr(ip_layer, "src", src_ip)
            dst_ip = getattr(ip_layer, "dst", dst_ip)

        # Transport layer
        tcp_layer = packet.getlayer(TCP) if hasattr(packet, "getlayer") else None
        udp_layer = packet.getlayer(UDP) if hasattr(packet, "getlayer") else None

        if tcp_layer is not None:
            protocol = "TCP"
            src_port = getattr(tcp_layer, "sport", 0)
            dst_port = getattr(tcp_layer, "dport", 0)
        elif udp_layer is not None:
            protocol = "UDP"
            src_port = getattr(udp_layer, "sport", 0)
            dst_port = getattr(udp_layer, "dport", 0)

        packet_size = len(packet) if hasattr(packet, "__len__") else 0

        src_ip_count = self._update_ip_count(src_ip)

        return PacketFeatures(
            src_ip=src_ip,
            dst_ip=dst_ip,
            protocol=protocol,
            src_port=src_port,
            dst_port=dst_port,
            packet_size=packet_size,
            src_ip_packet_count=src_ip_count,
        )


def extract_features_from_packet(packet: Packet) -> Tuple[PacketFeatures, Dict[str, Any]]:
    """
    Convenience function for quick extraction without managing a class instance.
    Returns both the PacketFeatures and its dict representation.
    """
    extractor = FeatureExtractor()
    feats = extractor.extract(packet)
    return feats, feats.to_feature_vector()

