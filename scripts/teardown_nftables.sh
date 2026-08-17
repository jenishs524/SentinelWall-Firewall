#!/usr/bin/env bash
# Removes the SentinelWall nftables table (emergency "open the firewall" switch).
set -euo pipefail
if [[ $EUID -ne 0 ]]; then echo "Run as root." >&2; exit 1; fi
nft delete table inet sentinelwall 2>/dev/null && echo "SentinelWall nftables rules removed." || echo "No rules to remove."
