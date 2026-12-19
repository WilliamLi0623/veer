#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Hardened idempotent Stage 3 client veth, Multi-VRF (vrf-c20), and Service Chaining (vrf-sc) setup.
# Hardened per Mythos Stage 3 review (closes C3, M11):
#   - Whitelist regex checks on NETNS, CLI_NS, and SC_NS.
#   - Checks net.netfilter.nf_hooks_lwtunnel == 0 BEFORE making any changes.
#   - Creates veth pairs directly across target netns (never lands in root netns).
#   - Disables seg6_enabled on tenant-facing veth-te (C3).
#
# Usage: ./setup-client-veth.sh <wat|sjc|tyo|kix>
set -euo pipefail

ROLE="${1:-}"
NETNS="${NETNS:-srv6-lab}"
CLI_NS="${CLI_NS:-srv6-client}"
SC_NS="${SC_NS:-srv6-sc}"
USID_PREFIX="${USID_PREFIX:-fd7e:7e00}"
FULL_PREFIX="${FULL_PREFIX:-fd7e:7e0f}"
SVC6_PREFIX="${SVC6_PREFIX:-fd7e:7e99}"

if [[ ! "$NETNS" =~ ^srv6-lab[a-z0-9-]*$ ]]; then
  echo "ERROR: refusing unsafe NETNS='$NETNS'" >&2
  exit 1
fi
if [[ ! "$CLI_NS" =~ ^srv6-client[a-z0-9-]*$ ]]; then
  echo "ERROR: refusing unsafe CLI_NS='$CLI_NS'" >&2
  exit 1
fi
if [[ ! "$SC_NS" =~ ^srv6-sc[a-z0-9-]*$ ]]; then
  echo "ERROR: refusing unsafe SC_NS='$SC_NS'" >&2
  exit 1
fi
if [[ "$(sysctl -n net.netfilter.nf_hooks_lwtunnel 2>/dev/null || echo 0)" != "0" ]]; then
  echo "ERROR: net.netfilter.nf_hooks_lwtunnel is non-zero; refusing to proceed" >&2
  exit 1
fi

case "$ROLE" in
  wat) NODE_ID=1 ;;
  sjc) NODE_ID=2 ;;
  tyo) NODE_ID=3 ;;
  kix) NODE_ID=4 ;;
  *)
    echo "Usage: $0 <wat|sjc|tyo|kix>" >&2
    exit 1
    ;;
esac

if [[ ! -e "/run/netns/${NETNS}" ]]; then
  echo "ERROR: netns ${NETNS} does not exist" >&2
  exit 1
fi

# 1) Isolated client netns <-> veth-te inside vrf-c10 (created directly across netns!)
if [[ ! -e "/run/netns/${CLI_NS}" ]]; then
  ip netns add "$CLI_NS"
fi
ip -n "$CLI_NS" link set lo up

if ! ip -n "$NETNS" link show veth-te >/dev/null 2>&1; then
  ip -n "$NETNS" link add veth-te type veth peer name veth-cli netns "$CLI_NS"
fi

ip -n "$NETNS" link set veth-te master vrf-c10 mtu 1500 up
ip -n "$NETNS" addr replace "10.97.${NODE_ID}.1/24" dev veth-te
ip -n "$NETNS" addr replace "${SVC6_PREFIX}:${NODE_ID}0::1/64" dev veth-te
# C3: NEVER enable seg6 processing on tenant-facing interface!
ip netns exec "$NETNS" sysctl -q -w \
  net.ipv4.conf.veth-te.rp_filter=0 \
  net.ipv6.conf.veth-te.seg6_enabled=0

ip -n "$CLI_NS" link set veth-cli mtu 1500 up
ip -n "$CLI_NS" addr replace "10.97.${NODE_ID}.2/24" dev veth-cli
# Cap client path MTU to inner SRv6-uSID-over-WG MTU (1420 - 40 = 1380) to avoid PMTU blackhole.
ip -n "$CLI_NS" route replace default via "10.97.${NODE_ID}.1" dev veth-cli mtu 1380

# 2) Ensure kernel `count` attribute is enabled on vrf-c10 End.DT46 routes
ip -n "$NETNS" -6 route replace "${USID_PREFIX}:${NODE_ID}:d010::/64" \
  encap seg6local action End.DT46 vrftable 110 count dev vrf-c10 metric 1024
ip -n "$NETNS" -6 route replace "${FULL_PREFIX}:${NODE_ID}::d010" \
  encap seg6local action End.DT46 vrftable 110 count dev vrf-c10 metric 1024

# 3) Multi-VRF: vrf-c20 (table 120, function 0xD020)
ip -n "$NETNS" link add vrf-c20 type vrf table 120 2>/dev/null || true
ip -n "$NETNS" link set vrf-c20 up
ip -n "$NETNS" link add svc20 type dummy 2>/dev/null || true
ip -n "$NETNS" link set svc20 master vrf-c20 up
ip -n "$NETNS" addr replace "10.96.${NODE_ID}.1/24" dev svc20
ip -n "$NETNS" addr replace "${SVC6_PREFIX}:${NODE_ID}2::1/64" dev svc20
ip netns exec "$NETNS" sysctl -q -w net.ipv4.conf.svc20.rp_filter=0

ip -n "$NETNS" -6 route replace "${USID_PREFIX}:${NODE_ID}:d020::/64" \
  encap seg6local action End.DT46 vrftable 120 count dev vrf-c20 metric 1024
ip -n "$NETNS" -6 route replace "${FULL_PREFIX}:${NODE_ID}::d020" \
  encap seg6local action End.DT46 vrftable 120 count dev vrf-c20 metric 1024

# 4) Service Chaining transit VRF on SJC (node 2)
if [[ "$ROLE" == "sjc" ]]; then
  if [[ ! -e "/run/netns/${SC_NS}" ]]; then
    ip netns add "$SC_NS"
  fi
  ip -n "$SC_NS" link set lo up

  ip -n "$NETNS" link add vrf-sc type vrf table 150 2>/dev/null || true
  ip -n "$NETNS" link set vrf-sc up

  if ! ip -n "$NETNS" link show veth-sc-a >/dev/null 2>&1; then
    ip -n "$NETNS" link add veth-sc-a type veth peer name veth-sc-b netns "$SC_NS"
  fi
  if ! ip -n "$NETNS" link show veth-sc-d >/dev/null 2>&1; then
    ip -n "$NETNS" link add veth-sc-d type veth peer name veth-sc-c netns "$SC_NS"
  fi

  ip -n "$NETNS" link set veth-sc-a master vrf-sc mtu 9000 up
  ip -n "$NETNS" addr replace "fd7e:7e5c:1::1/64" dev veth-sc-a
  ip -n "$NETNS" link set veth-sc-d mtu 9000 up
  ip -n "$NETNS" addr replace "fd7e:7e5c:2::1/64" dev veth-sc-d

  ip -n "$SC_NS" link set veth-sc-b mtu 9000 up
  ip -n "$SC_NS" link set veth-sc-c mtu 9000 up
  ip -n "$SC_NS" addr replace "fd7e:7e5c:1::2/64" dev veth-sc-b
  ip -n "$SC_NS" addr replace "fd7e:7e5c:2::2/64" dev veth-sc-c
  ip netns exec "$SC_NS" sysctl -q -w \
    net.ipv6.conf.all.forwarding=1 \
    net.ipv6.conf.veth-sc-b.seg6_enabled=1 \
    net.ipv6.conf.veth-sc-c.seg6_enabled=1
  ip -n "$SC_NS" -6 route replace "${FULL_PREFIX}::/32" via "fd7e:7e5c:2::1" dev veth-sc-c

  ip netns exec "$NETNS" sysctl -q -w \
    net.ipv6.conf.veth-sc-a.seg6_enabled=1 \
    net.ipv6.conf.veth-sc-d.seg6_enabled=1
  ip -n "$NETNS" -6 route replace table 150 "${FULL_PREFIX}::/32" via "fd7e:7e5c:1::2" dev veth-sc-a
  ip -n "$NETNS" -6 route replace "${FULL_PREFIX}:2::d050" \
    encap seg6local action End.T table 150 count dev vrf-sc metric 1024
fi

echo "Stage 3 client/multi-VRF/SC setup complete on $ROLE (node_id=$NODE_ID)"
