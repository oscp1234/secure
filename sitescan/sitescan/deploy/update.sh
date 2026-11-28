#!/usr/bin/env bash
# Deploy a new version: upload the new sitescan folder, then run as root:  bash deploy/update.sh
set -euo pipefail
SRC="$(cd "$(dirname "$0")/.." && pwd)"
rm -rf /opt/sitescan/sitescan
cp -r "$SRC/sitescan" "$SRC/requirements.txt" /opt/sitescan/
/opt/sitescan/.venv/bin/pip install -r /opt/sitescan/requirements.txt
chown -R sitescan:sitescan /opt/sitescan
systemctl restart sitescan
echo "Updated. Logs: journalctl -u sitescan -f"
