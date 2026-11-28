#!/usr/bin/env bash
# One-time server setup for Ubuntu 22.04 / 24.04.
# Usage (as root, from the unzipped sitescan folder):  bash deploy/setup.sh yourdomain.com you@email.com
set -euo pipefail

DOMAIN="${1:?usage: setup.sh yourdomain.com you@email.com}"
EMAIL="${2:?usage: setup.sh yourdomain.com you@email.com}"
SRC="$(cd "$(dirname "$0")/.." && pwd)"

echo "==> Installing packages"
apt-get update
apt-get install -y python3 python3-venv nginx certbot python3-certbot-nginx ufw

echo "==> Creating app user and copying files to /opt/sitescan"
id sitescan >/dev/null 2>&1 || useradd --system --home /opt/sitescan --shell /usr/sbin/nologin sitescan
mkdir -p /opt/sitescan
cp -r "$SRC/sitescan" "$SRC/requirements.txt" /opt/sitescan/
python3 -m venv /opt/sitescan/.venv
/opt/sitescan/.venv/bin/pip install --upgrade pip
/opt/sitescan/.venv/bin/pip install -r /opt/sitescan/requirements.txt
chown -R sitescan:sitescan /opt/sitescan

echo "==> Starting the app service"
cp "$SRC/deploy/sitescan.service" /etc/systemd/system/sitescan.service
systemctl daemon-reload
systemctl enable --now sitescan

echo "==> Configuring nginx"
sed "s/YOURDOMAIN.COM/$DOMAIN/g" "$SRC/deploy/nginx-sitescan.conf" > /etc/nginx/sites-available/sitescan
ln -sf /etc/nginx/sites-available/sitescan /etc/nginx/sites-enabled/sitescan
rm -f /etc/nginx/sites-enabled/default
nginx -t && systemctl reload nginx

echo "==> Firewall: allow SSH, HTTP, HTTPS only"
ufw allow OpenSSH
ufw allow 'Nginx Full'
ufw --force enable

echo "==> Getting a free HTTPS certificate"
certbot --nginx -d "$DOMAIN" -d "www.$DOMAIN" -m "$EMAIL" --agree-tos --redirect --non-interactive

echo
echo "Done. Open https://$DOMAIN"
echo "Logs: journalctl -u sitescan -f"
