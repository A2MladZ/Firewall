"""
main.py

Entry point for the AI-based firewall prototype.

High-level flow:
1. Ensure a model is trained (train if needed).
2. Load the model and encoders.
3. Start packet capture with a callback into RealTimeDetector.
"""

from __future__ import annotations

import logging
from pathlib import Path

from packet_capture import PacketSniffer
from realtime_detection import RealTimeDetector
from firewall_controller import FirewallController
from train_model import (
    train_and_save_model,
    load_model_and_encoders,
    MODEL_PATH,
    ENCODERS_PATH,
)


PROJECT_ROOT = Path(__file__).resolve().parent
LOGS_DIR = PROJECT_ROOT / "logs"
LOG_FILE = LOGS_DIR / "ai_firewall.log"


def setup_logging() -> logging.Logger:
    """
    Configure basic file logging for detection events.
    """
    LOGS_DIR.mkdir(parents=True, exist_ok=True)

    logger = logging.getLogger("ai_firewall")
    logger.setLevel(logging.INFO)

    # Avoid duplicate handlers if main() is called more than once
    if not logger.handlers:
        fh = logging.FileHandler(LOG_FILE)
        fmt = logging.Formatter("%(message)s")
        fh.setFormatter(fmt)
        logger.addHandler(fh)

    return logger


def ensure_model() -> None:
    """
    Train a model if one does not already exist.
    """
    if not MODEL_PATH.exists() or not ENCODERS_PATH.exists():
        print("No trained model found. Training a new one...")
        train_and_save_model()
    else:
        print("Using existing trained model.")


def main() -> None:
    logger = setup_logging()
    ensure_model()

    print("Loading model and encoders...")
    model, encoders = load_model_and_encoders()

    firewall = FirewallController()
    detector = RealTimeDetector(
        model=model,
        encoders=encoders,
        firewall=firewall,
        logger=logger,
    )

    def on_packet(packet) -> None:
        # Hand off each packet to the detector
        detector.handle_packet(packet)

    sniffer = PacketSniffer(packet_handler=on_packet, filter_expr="")

    print("Starting AI firewall packet capture (Ctrl+C to stop)...")
    try:
        sniffer.start()  # capture indefinitely
    except KeyboardInterrupt:
        print("\nStopping packet capture.")


if __name__ == "__main__":
    main()

