#!/usr/bin/env bash
set -e
echo "[*] Installing Jorma — African Coins (AFC) CLI Tool for Kali Linux..."
sudo mkdir -p /opt/jorma
sudo curl -fsSL https://githubusercontent.com -o /opt/jorma/jorma_cli.py
sudo chmod +x /opt/jorma/jorma_cli.py
python3 -m venv /tmp/jorma_venv && sudo mv /tmp/jorma_venv /opt/jorma/venv
sudo /opt/jorma/venv/bin/pip install -q cryptography mnemonic
sudo tee /usr/local/bin/jorma > /dev/null << 'WRAP'
#!/bin/bash
exec /opt/jorma/venv/bin/python /opt/jorma/jorma_cli.py "$@"
WRAP
sudo chmod +x /usr/local/bin/jorma
echo "[+] Installed! Run 'jorma --help' or 'jorma new mywallet' to start."
