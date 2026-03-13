AI Firewall (Python + Scapy + scikit-learn)
===========================================

This is a **beginner-friendly AI-based firewall prototype** written in Python.
It:

- captures live network packets using **Scapy**
- extracts simple features from each packet
- uses a **RandomForestClassifier** (scikit-learn) to classify traffic as `NORMAL` or `ATTACK`
- **automatically blocks** suspicious IP addresses using system firewall commands (iptables on Linux, netsh on Windows)
- logs detections and actions to a file

Project Structure
-----------------

ai_firewall/

- `packet_capture.py` – wraps Scapy's `sniff()` for live packet capture
- `feature_extraction.py` – extracts simple features from packets
- `train_model.py` – builds / loads dataset, trains RandomForest, saves model + encoders
- `firewall_controller.py` – blocks IPs via `iptables` (Linux) or `netsh advfirewall` (Windows)
- `realtime_detection.py` – uses the trained model to score packets and decide actions
- `dataset/` – contains training data (CSV) or a synthetic demo dataset
- `logs/` – contains firewall log files
- `main.py` – entry point which ties everything together
- `requirements.txt` – Python dependencies

Installation
------------

1. **Create and activate a virtual environment (recommended).**

   On Windows (PowerShell):

   ```powershell
   cd d:\Coding\CS\FIREWALL
   python -m venv venv
   .\venv\Scripts\Activate.ps1
   ```

   On Linux:

   ```bash
   cd /path/to/ai_firewall
   python3 -m venv venv
   source venv/bin/activate
   ```

2. **Install dependencies.**

   ```bash
   pip install -r requirements.txt
   ```

   If you run into permissions issues on Linux with Scapy, you may also need:

   ```bash
   sudo apt-get update
   sudo apt-get install -y tcpdump
   ```

Running the Project
-------------------

1. **Train the model (optional).**

   The first time you run the project, if no dataset is found, a small synthetic
   dataset will be created automatically and the model will be trained.

   You can also train explicitly with:

   ```bash
   python train_model.py
   ```

2. **Run the AI firewall.**

   You need administrator/root privileges so that packet capture and firewall
   changes work correctly.

   - On **Linux** (iptables):

     ```bash
     sudo python3 main.py
     ```

   - On **Windows** (netsh firewall rules):

     Open an **elevated PowerShell** (Run as Administrator), then:

     ```powershell
     cd d:\Coding\CS\FIREWALL
     .\venv\Scripts\Activate.ps1
     python .\main.py
     ```

3. **Stop the firewall.**

   Press `Ctrl + C` in the terminal to stop packet capture and exit.

Logs
----

- Logs are written to `logs/ai_firewall.log`.
- Each line includes:

  - timestamp (UTC, ISO format)
  - source IP
  - detected threat type (e.g. NORMAL, ATTACK)
  - action taken (ALLOWED, BLOCKED, etc.)

Notes and Limitations
---------------------

- This is a **learning/demo project**, not a production-grade firewall.
- The dataset is tiny and synthetic; for real security, you would replace it
  with a larger, high-quality labeled dataset.
- Feature extraction is intentionally simple so it is easy to understand.
- Firewall rules may need manual clean-up after testing (e.g. removing iptables
  rules or Windows firewall rules created by this tool).

