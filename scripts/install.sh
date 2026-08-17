#!/usr/bin/env bash
# SentinelWall - Installation script for bare-metal Linux (Debian/Ubuntu/Kali)
set -euo pipefail

if [[ $EUID -ne 0 ]]; then
  echo "Please run as root (sudo ./scripts/install.sh)" >&2
  exit 1
fi

INSTALL_DIR="/opt/sentinelwall"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

# --- Pre-flight check: warn on very new Python versions before we waste time ---
PY_VER=$(python3 -c 'import sys; print(f"{sys.version_info.major}.{sys.version_info.minor}")')
PY_MAJOR=$(echo "$PY_VER" | cut -d. -f1)
PY_MINOR=$(echo "$PY_VER" | cut -d. -f2)
if [[ "$PY_MAJOR" -eq 3 && "$PY_MINOR" -ge 13 ]]; then
  echo "⚠️  WARNING: Detected Python ${PY_VER}."
  echo "   Some C-extension dependencies (NetfilterQueue, bcrypt) may not have"
  echo "   prebuilt wheels for this version yet and could hang while compiling"
  echo "   from source, or fail outright."
  echo ""
  echo "   Recommended: install Python 3.11 or 3.12 alongside your system Python"
  echo "   and point this installer at it, e.g.:"
  echo "     sudo apt install python3.12 python3.12-venv"
  echo "     PYTHON_BIN=python3.12 sudo -E ./scripts/install.sh"
  echo ""
  read -p "   Continue anyway with Python ${PY_VER}? [y/N] " -n 1 -r
  echo
  if [[ ! $REPLY =~ ^[Yy]$ ]]; then
    echo "Aborted. Install a supported Python version and re-run."
    exit 1
  fi
fi

PYTHON_BIN="${PYTHON_BIN:-python3}"

echo "[1/8] Installing system dependencies..."
apt-get update -qq
# Determine whether a distro package for the chosen Python's venv exists.
# If not, fall back to installing system `python3-venv` (if available) or skip
# installing a venv package (useful when PYTHON_BIN is a pyenv-provided python).
VENV_PKG=""
if apt-cache show "${PYTHON_BIN}-venv" >/dev/null 2>&1; then
  VENV_PKG="${PYTHON_BIN}-venv"
elif apt-cache show python3-venv >/dev/null 2>&1; then
  VENV_PKG="python3-venv"
fi

if [[ -n "$VENV_PKG" ]]; then
  apt-get install -y -qq "$VENV_PKG" python3-pip nftables libnetfilter-queue-dev build-essential
else
  apt-get install -y -qq python3-pip nftables libnetfilter-queue-dev build-essential
fi

echo "[2/8] Copying project to ${INSTALL_DIR}..."
mkdir -p "${INSTALL_DIR}"
cp -r "${SCRIPT_DIR}"/* "${INSTALL_DIR}/"

echo "[3/8] Creating dedicated service user (sentinelwall) for the API process..."
id -u sentinelwall &>/dev/null || useradd --system --no-create-home --shell /usr/sbin/nologin sentinelwall

echo "[4/8] Setting up Python virtual environment (using ${PYTHON_BIN})..."
"${PYTHON_BIN}" -m venv "${INSTALL_DIR}/venv"
"${INSTALL_DIR}/venv/bin/pip" install --upgrade pip -q

echo "[5/8] Installing Python packages (this can take a few minutes -- do not Ctrl+C)..."
if ! "${INSTALL_DIR}/venv/bin/pip" install -r "${INSTALL_DIR}/requirements.txt"; then
  echo ""
  echo "❌ pip install failed. Common causes:"
  echo "   - Python version too new for a C-extension package (see warning above)"
  echo "   - Missing OS dev headers (should be covered by step 1, but double check"
  echo "     'libnetfilter-queue-dev' installed correctly)"
  echo "   Re-run with: ${INSTALL_DIR}/venv/bin/pip install -r ${INSTALL_DIR}/requirements.txt -v"
  echo "   to see the full error."
  exit 1
fi

echo "[6/8] Generating JWT secret and admin password..."
JWT_SECRET=$(python3 -c "import secrets; print(secrets.token_hex(32))")
ADMIN_PASS=$(python3 -c "import secrets; print(secrets.token_urlsafe(12))")
mkdir -p /etc/sentinelwall
cat > /etc/sentinelwall/sentinelwall.env <<EOF
SENTINELWALL_JWT_SECRET=${JWT_SECRET}
SENTINELWALL_ADMIN_PASSWORD=${ADMIN_PASS}
EOF
chown root:root /etc/sentinelwall/sentinelwall.env
chmod 600 /etc/sentinelwall/sentinelwall.env
sed -i "s/CHANGE_ME_GENERATE_A_RANDOM_SECRET/${JWT_SECRET}/" "${INSTALL_DIR}/systemd/sentinelwall-api.service"
# Use an EnvironmentFile instead of inline Environment entries so secrets are not embedded in the service file.
sed -i "s/^Environment=\"SENTINELWALL_JWT_SECRET=.*\"$/EnvironmentFile=\/etc\/sentinelwall\/sentinelwall.env/" "${INSTALL_DIR}/systemd/sentinelwall-api.service"
sed -i "/^\[Install\]/i EnvironmentFile=\/etc\/sentinelwall\/sentinelwall.env" "${INSTALL_DIR}/systemd/sentinelwall-api.service"
# Remove any lingering admin password inline entries from the unit file.
sed -i "/^Environment=\"SENTINELWALL_ADMIN_PASSWORD=/d" "${INSTALL_DIR}/systemd/sentinelwall-api.service"

# Generate a self-signed TLS certificate for local deployments (idempotent).
if command -v openssl >/dev/null 2>&1; then
  echo "Generating self-signed TLS cert for API..."
  "${INSTALL_DIR}/scripts/generate_self_signed_cert.sh"
else
  echo "openssl not available; skipping TLS cert generation. Install openssl to enable TLS." >&2
fi

echo "[7/8] Installing systemd services..."
cp "${INSTALL_DIR}/systemd/"*.service /etc/systemd/system/
mkdir -p "${INSTALL_DIR}/db" "${INSTALL_DIR}/logs"
chown -R sentinelwall:sentinelwall "${INSTALL_DIR}/db" "${INSTALL_DIR}/logs"
systemctl daemon-reload
systemctl enable sentinelwall-engine sentinelwall-api

echo "[8/8] Starting services..."
systemctl start sentinelwall-engine
systemctl start sentinelwall-api
sleep 2
systemctl is-active --quiet sentinelwall-engine && echo "  engine: running" || echo "  engine: FAILED (check: journalctl -u sentinelwall-engine -n 50)"
systemctl is-active --quiet sentinelwall-api && echo "  api:    running" || echo "  api:    FAILED (check: journalctl -u sentinelwall-api -n 50)"

echo ""
echo "======================================================"
echo " SentinelWall installed!"
echo " Dashboard: http://<this-machine-ip>:8000"
echo " Admin username: admin"
echo " Admin password: ${ADMIN_PASS}"
echo " (Also saved to ${INSTALL_DIR}/systemd/sentinelwall-api.service)"
echo ""
echo " IMPORTANT: Edit config/rules.yaml BEFORE relying on this in"
echo " production -- the default rules assume a 192.168.1.0/24 LAN"
echo " and a web server at 192.168.1.10. Adjust to your network."
echo "======================================================"
