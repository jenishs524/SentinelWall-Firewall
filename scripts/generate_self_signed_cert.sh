#!/usr/bin/env bash
set -euo pipefail

# Generates a self-signed TLS certificate for local deployments.
# Outputs to /etc/sentinelwall/tls.crt and /etc/sentinelwall/tls.key

OUT_DIR="/etc/sentinelwall"
CRT_PATH="$OUT_DIR/tls.crt"
KEY_PATH="$OUT_DIR/tls.key"

mkdir -p "$OUT_DIR"
umask 077

if [[ -f "$CRT_PATH" && -f "$KEY_PATH" ]]; then
  echo "Using existing certificate: $CRT_PATH"
  exit 0
fi

echo "Generating self-signed certificate for SentinelWall..."
openssl req -x509 -nodes -newkey rsa:2048 \
  -keyout "$KEY_PATH" -out "$CRT_PATH" -days 365 \
  -subj "/C=US/ST=State/L=City/O=SentinelWall/CN=sentinelwall.local"

chown root:root "$CRT_PATH" "$KEY_PATH"
chmod 600 "$KEY_PATH"
chmod 644 "$CRT_PATH"

echo "Certificate written to $CRT_PATH and key to $KEY_PATH"
