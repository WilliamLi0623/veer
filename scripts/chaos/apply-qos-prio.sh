#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# EXPERIMENTAL Stage 4 QoS helper inside netns: srv6-lab.
# Note (Mythos M5): virtual WireGuard devices do not generate backpressure on their own;
# without a shaper slightly below the physical uplink capacity, queueing occurs upstream
# (e.g. ISP modem). Treat this script as an experimental template — do not claim SLA isolation
# without pairing an explicit HTB/CAKE shaper and outer DSCP/IPv6 matching.
#
# Usage: ./apply-qos-prio.sh <wat|sjc|tyo|kix> [apply|clear]
set -euo pipefail

ROLE="${1:-}"
ACTION="${2:-apply}"
NETNS="${NETNS:-srv6-lab}"

if [[ ! "$NETNS" =~ ^srv6-lab[a-z0-9-]*$ ]]; then
  echo "ERROR: refusing unsafe NETNS='$NETNS'" >&2
  exit 1
fi
if [[ "$ACTION" != "apply" && "$ACTION" != "clear" ]]; then
  echo "ERROR: unknown action '$ACTION' (expected apply|clear)" >&2
  exit 1
fi

case "$ROLE" in
  wat) DEVS=(wg-sjc wg-tyo) ;;
  sjc) DEVS=(wg-wat) ;;
  tyo) DEVS=(wg-wat) ;;
  kix) DEVS=() ;;
  *)
    echo "Usage: $0 <wat|sjc|tyo|kix> [apply|clear]" >&2
    exit 1
    ;;
esac

for dev in "${DEVS[@]}"; do
  if ! ip -n "$NETNS" link show "$dev" >/dev/null 2>&1; then
    echo "WARN: interface $NETNS:$dev missing, skipping" >&2
    continue
  fi
  if [[ "$ACTION" == "clear" ]]; then
    tc -n "$NETNS" qdisc del dev "$dev" root 2>/dev/null || true
    echo "Cleared QoS qdisc on $NETNS:$dev"
  else
    tc -n "$NETNS" qdisc del dev "$dev" root 2>/dev/null || true
    tc -n "$NETNS" qdisc add dev "$dev" root handle 1: prio bands 3 priomap 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1
    tc -n "$NETNS" qdisc add dev "$dev" parent 1:1 handle 10: fq_codel
    tc -n "$NETNS" qdisc add dev "$dev" parent 1:2 handle 20: fq_codel
    tc -n "$NETNS" qdisc add dev "$dev" parent 1:3 handle 30: fq_codel
    # Band 1 (1:1): headend Color 10/30 fwmark + underlay IPv4 UDP 52010
    tc -n "$NETNS" filter add dev "$dev" parent 1: protocol all prio 1 handle 10 fw flowid 1:1
    tc -n "$NETNS" filter add dev "$dev" parent 1: protocol all prio 2 handle 30 fw flowid 1:1
    tc -n "$NETNS" filter add dev "$dev" parent 1: protocol ip prio 3 u32 match ip protocol 17 0xff match ip dport 52010 0xffff flowid 1:1
    # Band 3 (1:3): headend Color 20 bulk traffic
    tc -n "$NETNS" filter add dev "$dev" parent 1: protocol all prio 5 handle 20 fw flowid 1:3
    echo "Applied experimental 3-band prio+fq_codel on $NETNS:$dev"
  fi
done
