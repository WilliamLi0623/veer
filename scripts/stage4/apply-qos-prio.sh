#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Optional Stage 4 QoS priority queueing on WAN WireGuard links inside netns: srv6-lab.
# Closes Mythos Stage 3 Test 1 observation (7% EF ping loss under saturated shared uplink).
#
# Places fwmark 10 (Color 10) + UDP 52010/52030 control traffic in Band 1 (strict priority)
# and fwmark 20 (Color 20 bulk) in Band 2 with fq_codel leaves.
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
    continue
  fi
  if [[ "$ACTION" == "clear" ]]; then
    tc -n "$NETNS" qdisc del dev "$dev" root 2>/dev/null || true
    echo "Cleared QoS qdisc on $NETNS:$dev"
  elif [[ "$ACTION" == "apply" ]]; then
    tc -n "$NETNS" qdisc del dev "$dev" root 2>/dev/null || true
    tc -n "$NETNS" qdisc add dev "$dev" root handle 1: prio bands 3 priomap 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1
    tc -n "$NETNS" qdisc add dev "$dev" parent 1:1 handle 10: fq_codel
    tc -n "$NETNS" qdisc add dev "$dev" parent 1:2 handle 20: fq_codel
    tc -n "$NETNS" qdisc add dev "$dev" parent 1:3 handle 30: fq_codel
    # Priority Band 1 (1:1): Color 10 (fwmark 10), Color 30 (fwmark 30), and UDP 52010/52030 control plane
    tc -n "$NETNS" filter add dev "$dev" parent 1: protocol all prio 1 handle 10 fw flowid 1:1
    tc -n "$NETNS" filter add dev "$dev" parent 1: protocol all prio 2 handle 30 fw flowid 1:1
    tc -n "$NETNS" filter add dev "$dev" parent 1: protocol ip prio 3 u32 match ip protocol 17 0xff match ip dport 52010 0xffff flowid 1:1
    tc -n "$NETNS" filter add dev "$dev" parent 1: protocol ip prio 4 u32 match ip protocol 17 0xff match ip dport 52030 0xffff flowid 1:1
    # Band 3 (1:3): bulk Color 20 (fwmark 20)
    tc -n "$NETNS" filter add dev "$dev" parent 1: protocol all prio 5 handle 20 fw flowid 1:3
    echo "Applied 3-band prio+fq_codel QoS on $NETNS:$dev"
  else
    echo "ERROR: unknown action '$ACTION' (expected apply|clear)" >&2
    exit 1
  fi
done
