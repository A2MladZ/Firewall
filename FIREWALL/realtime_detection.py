"""
realtime_detection.py

Connects packet capture, feature extraction, machine learning model,
firewall control, and logging into a real-time detection loop.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any, Dict
import logging

from feature_extraction import FeatureExtractor, PacketFeatures
from firewall_controller import FirewallController


class RealTimeDetector:
    """
    Uses a trained model to classify incoming packets and block malicious IPs.
    """

    def __init__(
        self,
        model: Any,
        encoders: Dict[str, Any],
        firewall: FirewallController,
        logger: logging.Logger,
    ) -> None:
        self.model = model
        self.encoders = encoders
        self.firewall = firewall
        self.logger = logger
        self.feature_extractor = FeatureExtractor()

        # To translate numeric prediction back to label name (NORMAL / ATTACK)
        self.label_encoder = encoders.get("label")

    def _encode_feature_row(self, feats: PacketFeatures):
        """
        Convert PacketFeatures into the numeric feature vector expected by the model.
        """
        row_dict = feats.to_feature_vector()

        # Encode categorical fields using the same encoders as during training.
        src_ip_encoded = self._safe_encode("src_ip", row_dict["src_ip"])
        dst_ip_encoded = self._safe_encode("dst_ip", row_dict["dst_ip"])
        protocol_encoded = self._safe_encode("protocol", row_dict["protocol"])

        feature_row = [
            src_ip_encoded,
            dst_ip_encoded,
            protocol_encoded,
            row_dict["src_port"],
            row_dict["dst_port"],
            row_dict["packet_size"],
            row_dict["src_ip_packet_count"],
        ]
        return [feature_row]  # model expects 2D array

    def _safe_encode(self, encoder_key: str, value: str) -> int:
        """
        Encode a single categorical value, handling unseen values by mapping them
        to 0 (a basic and imperfect fallback but fine for this demo).
        """
        encoder = self.encoders.get(encoder_key)
        if encoder is None:
            return 0

        try:
            return int(encoder.transform([value])[0])
        except ValueError:
            # If value was not seen during training, fall back to first class
            return 0

    def handle_packet(self, packet) -> None:
        """
        This method is meant to be used as the callback from the packet sniffer.
        """
        try:
            feats = self.feature_extractor.extract(packet)
        except Exception:
            # In case of weird packets we can't parse, skip quietly
            return

        X_row = self._encode_feature_row(feats)
        try:
            y_pred = self.model.predict(X_row)[0]
        except Exception:
            # If the model raises an error for any reason, just skip this packet
            return

        label_name = "UNKNOWN"
        if self.label_encoder is not None:
            try:
                label_name = str(self.label_encoder.inverse_transform([y_pred])[0])
            except Exception:
                label_name = "UNKNOWN"

        src_ip = feats.src_ip
        timestamp = datetime.utcnow().isoformat()

        if label_name == "ATTACK":
            already_blocked = self.firewall.is_blocked(src_ip)
            if not already_blocked:
                blocked_ok = self.firewall.block_ip(src_ip)
                action = "BLOCKED" if blocked_ok else "BLOCKED_IN_MEMORY_ONLY"
            else:
                action = "ALREADY_BLOCKED"
        else:
            action = "ALLOWED"

        self._log_event(timestamp, src_ip, label_name, action)

    def _log_event(
        self, timestamp: str, src_ip: str, threat_type: str, action: str
    ) -> None:
        """
        Write a single log line containing timestamp, source IP, threat type,
        and action taken.
        """
        self.logger.info(
            f"{timestamp}, src_ip={src_ip}, threat={threat_type}, action={action}"
        )

