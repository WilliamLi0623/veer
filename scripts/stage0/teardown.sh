#!/usr/bin/env bash
# Atomic rollback / teardown for Stage 0 netns srv6-lab (hardened per Mythos review).
# Never touches root routing tables, netns: prod-net, Tailscale, or host services.
set -euo pipefail

if [[ "${1:-}" == "--env" ]]; then
  ENV_FILE="${2:?missing env file}"
  # shellcheck disable=SC1090
  source "$ENV_FILE"
fi

NETNS="${NETNS:-srv6-lab}"
ROUTE_PROTO="${ROUTE_PROTO:-186}"

# Strict NETNS safety check (C2)
if [[ ! "$NETNS" =~ ^srv6-lab[a-z0-9-]*$ ]]; then
  echo "ERROR: refusing unsafe NETNS='$NETNS' (must match ^srv6-lab[a-z0-9-]*$)" >&2
  exit 1
fi

if [[ -e "/run/netns/${NETNS}" ]]; then
  # Terminate any processes still holding NETNS open (prevents silent fake-delete).
  PIDS="$(ip netns pids "$NETNS" 2>/dev/null || true)"
  if [[ -n "$PIDS" ]]; then
    echo "Stopping processes inside $NETNS: $PIDS"
    # shellcheck disable=SC2086
    kill $PIDS 2>/dev/null || true
    sleep 1
    PIDS="$(ip netns pids "$NETNS" 2>/dev/null || true)"
    if [[ -n "$PIDS" ]]; then
      # shellcheck disable=SC2086
      kill -9 $PIDS 2>/dev/null || true
    fi
  fi

  # Atomic proto cleanup across ALL tables, both families, MPLS, and policy rules (M5).
  ip -n "$NETNS" route flush table all proto "$ROUTE_PROTO" 2>/dev/null || true
  ip -n "$NETNS" -6 route flush table all proto "$ROUTE_PROTO" 2>/dev/null || true
  ip -n "$NETNS" -f mpls route flush proto "$ROUTE_PROTO" 2>/dev/null || true
  while ip -n "$NETNS" rule del protocol "$ROUTE_PROTO" 2>/dev/null; do :; done
  while ip -n "$NETNS" -6 rule del protocol "$ROUTE_PROTO" 2>/dev/null; do :; done

  ip netns del "$NETNS"
  echo "Deleted netns: $NETNS"
  echo "NOTE: dormant kernel fallback devices (gre0/gretap0/erspan0) remain until module unload/reboot."
  echo "NOTE: WireGuard key directory (/etc/srv6-lab) is preserved; remove manually if no longer needed."
else
  echo "netns $NETNS does not exist (nothing to clean)"
fi
