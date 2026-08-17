#!/usr/bin/env bash
set -euo pipefail
if [[ $EUID -ne 0 ]]; then echo "Run as root." >&2; exit 1; fi
systemctl stop sentinelwall-api sentinelwall-engine 2>/dev/null || true
systemctl disable sentinelwall-api sentinelwall-engine 2>/dev/null || true
rm -f /etc/systemd/system/sentinelwall-*.service
systemctl daemon-reload
nft delete table inet sentinelwall 2>/dev/null || true
echo "SentinelWall services removed. Project files left at /opt/sentinelwall (delete manually if desired)."
