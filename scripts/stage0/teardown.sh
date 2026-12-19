#!/usr/bin/env bash
# Atomic rollback / teardown for Stage 0 netns srv6-lab.
# Never touches root routing tables, netns: prod-net, Tailscale, or host services.
set -euo pipefail

NETNS="${NETNS:-srv6-lab}"
if ip netns list | grep -qw "$NETNS"; then
  ip -n "$NETNS" route flush proto 186 2>/dev/null || true
  ip -n "$NETNS" -6 route flush proto 186 2>/dev/null || true
  ip netns del "$NETNS"
  echo "Deleted netns: $NETNS"
else
  echo "netns $NETNS does not exist (nothing to clean)"
fi
