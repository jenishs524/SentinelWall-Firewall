#!/usr/bin/env bash
# SentinelWall - nftables NFQUEUE redirect setup
# Redirects all forwarded/input traffic into userspace NFQUEUE #1,
# where core/packet_engine.py makes the allow/deny decision.
#
# Run as root. Idempotent-ish: flushes the sentinelwall table first.
set -euo pipefail

NFQUEUE_NUM=1
TABLE="sentinelwall"
# FAIL_MODE=bypass  -> if the packet engine isn't running, traffic passes through
#                      unfiltered (fail-open). Safer for not locking yourself out
#                      while you're still validating your ruleset.
# FAIL_MODE=closed  -> if the packet engine isn't running, traffic is DROPPED
#                      (fail-closed / fail-safe). Use this once your rules are
#                      proven correct and you want real protection guarantees.
FAIL_MODE="${FAIL_MODE:-bypass}"

if [[ $EUID -ne 0 ]]; then
  echo "This script must be run as root." >&2
  exit 1
fi

echo "[*] Enabling IP forwarding (gateway mode)..."
sysctl -w net.ipv4.ip_forward=1 > /dev/null

echo "[*] Flushing any previous sentinelwall nftables config..."
nft delete table inet ${TABLE} 2>/dev/null || true

echo "[*] Creating nftables table and chains..."
nft add table inet ${TABLE}

# Fail-safe default: DROP everything not explicitly queued/accepted.
nft add chain inet ${TABLE} input    '{ type filter hook input priority 0; policy drop; }'
nft add chain inet ${TABLE} forward  '{ type filter hook forward priority 0; policy drop; }'
nft add chain inet ${TABLE} output   '{ type filter hook output priority 0; policy accept; }'

echo "[*] Allowing loopback traffic..."
nft add rule inet ${TABLE} input iif lo accept

echo "[*] Sending all other traffic to NFQUEUE #${NFQUEUE_NUM} for SentinelWall decision (FAIL_MODE=${FAIL_MODE})..."
if [[ "${FAIL_MODE}" == "bypass" ]]; then
  nft add rule inet ${TABLE} input   queue num ${NFQUEUE_NUM} bypass
  nft add rule inet ${TABLE} forward queue num ${NFQUEUE_NUM} bypass
else
  nft add rule inet ${TABLE} input   queue num ${NFQUEUE_NUM}
  nft add rule inet ${TABLE} forward queue num ${NFQUEUE_NUM}
fi

echo "[*] Done. Current ruleset:"
nft list table inet ${TABLE}

echo ""
echo "IMPORTANT: Start the SentinelWall packet engine now (systemctl start"
echo "sentinelwall-engine), or traffic will pass through unfiltered ('bypass' mode)."
