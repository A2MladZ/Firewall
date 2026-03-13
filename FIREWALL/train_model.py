"""
train_model.py

Trains a simple RandomForestClassifier to label traffic as NORMAL or ATTACK.

If no dataset exists yet, this script will create a very small synthetic
example dataset under dataset/traffic_data.csv to demonstrate the workflow.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Tuple

import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report
from sklearn.preprocessing import LabelEncoder
import joblib


PROJECT_ROOT = Path(__file__).resolve().parent
DATASET_DIR = PROJECT_ROOT / "dataset"
DATASET_PATH = DATASET_DIR / "traffic_data.csv"
MODEL_PATH = PROJECT_ROOT / "model.joblib"
ENCODERS_PATH = PROJECT_ROOT / "encoders.joblib"


def _ensure_dataset_directory() -> None:
    DATASET_DIR.mkdir(parents=True, exist_ok=True)


def create_example_dataset(path: Path = DATASET_PATH) -> None:
    """
    Create a tiny synthetic dataset to make the project self-contained.

    The dataset is NOT realistic, but it is enough to demonstrate how the
    model is trained and used.
    """
    _ensure_dataset_directory()

    rows = [
        # src_ip, dst_ip, protocol, src_port, dst_port, packet_size, src_ip_packet_count, label
        ("192.168.1.10", "10.0.0.1", "TCP", 12345, 80, 400, 5, "NORMAL"),
        ("192.168.1.11", "10.0.0.1", "TCP", 23456, 80, 450, 3, "NORMAL"),
        ("192.168.1.12", "8.8.8.8", "UDP", 5353, 53, 120, 10, "NORMAL"),
        ("192.168.1.13", "10.0.0.5", "TCP", 34567, 22, 800, 2, "NORMAL"),
        # A few "attack-like" rows: larger sizes and higher counts
        ("203.0.113.1", "10.0.0.1", "TCP", 4444, 80, 1500, 200, "ATTACK"),
        ("203.0.113.1", "10.0.0.1", "TCP", 4445, 80, 1600, 220, "ATTACK"),
        ("198.51.100.2", "10.0.0.2", "UDP", 5555, 53, 1400, 180, "ATTACK"),
        ("198.51.100.3", "10.0.0.3", "TCP", 5556, 443, 1700, 250, "ATTACK"),
    ]

    df = pd.DataFrame(
        rows,
        columns=[
            "src_ip",
            "dst_ip",
            "protocol",
            "src_port",
            "dst_port",
            "packet_size",
            "src_ip_packet_count",
            "label",
        ],
    )
    df.to_csv(path, index=False)
    print(f"Created example dataset at {path}")


def load_dataset(path: Path = DATASET_PATH) -> pd.DataFrame:
    """
    Load the dataset; create an example one if it does not exist.
    """
    if not path.exists():
        print("No dataset found. Creating a small example dataset...")
        create_example_dataset(path)
    return pd.read_csv(path)


def encode_features(df: pd.DataFrame) -> Tuple[np.ndarray, np.ndarray, dict]:
    """
    Encode the dataset into numeric arrays and return:
    X (features), y (labels), encoders (for later use in real-time detection).
    """
    label_encoders: dict = {}

    # Encode string categorical columns
    for col in ["src_ip", "dst_ip", "protocol"]:
        le = LabelEncoder()
        df[col] = le.fit_transform(df[col])
        label_encoders[col] = le

    # Encode labels (NORMAL / ATTACK)
    label_encoder = LabelEncoder()
    df["label"] = label_encoder.fit_transform(df["label"])
    label_encoders["label"] = label_encoder

    feature_columns = [
        "src_ip",
        "dst_ip",
        "protocol",
        "src_port",
        "dst_port",
        "packet_size",
        "src_ip_packet_count",
    ]

    X = df[feature_columns].values
    y = df["label"].values

    return X, y, label_encoders


def train_and_save_model() -> None:
    """
    Train the RandomForest model and save it together with encoders.
    """
    print("Loading dataset...")
    df = load_dataset()

    print("Encoding features...")
    X, y, encoders = encode_features(df)

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.3, random_state=42, stratify=y
    )

    print("Training RandomForestClassifier...")
    clf = RandomForestClassifier(
        n_estimators=50,  # small for demo speed
        random_state=42,
    )
    clf.fit(X_train, y_train)

    print("Evaluating on test set...")
    y_pred = clf.predict(X_test)
    print(classification_report(y_test, y_pred, target_names=["NORMAL", "ATTACK"]))

    print(f"Saving model to {MODEL_PATH}")
    joblib.dump(clf, MODEL_PATH)

    print(f"Saving encoders to {ENCODERS_PATH}")
    joblib.dump(encoders, ENCODERS_PATH)

    print("Training complete.")


def load_model_and_encoders():
    """
    Load a previously trained model and encoders.
    """
    if not MODEL_PATH.exists() or not ENCODERS_PATH.exists():
        raise FileNotFoundError(
            "Model or encoders not found. Run 'python train_model.py' first."
        )
    clf = joblib.load(MODEL_PATH)
    encoders = joblib.load(ENCODERS_PATH)
    return clf, encoders


if __name__ == "__main__":
    train_and_save_model()

