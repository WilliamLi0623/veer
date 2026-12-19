#!/usr/bin/env bash
# Idempotent Stage 0 node bootstrap for sr-asymmetric-te (hardened per Mythos Stage 0 review).
# Sets up isolated netns srv6-lab, underlay links (WG 51900+ range and DRG GRE),
# and all three pluggable data-plane backends (srv6-usid, srv6-full, sr-mpls).
#
# Guardrails:
#   - Strictly validates NETNS matches ^srv6-lab[a-z0-9-]*$ (never root or prod-net).
#   - Prefixes new underlay interfaces with IF_PREFIX (default "s0-") and REFUSES to
#     delete any pre-existing interface in root netns.
#   - Never chmods shared directories (only script-dedicated key dir ending in srv6-lab).
#   - Never modifies netns: prod-net, Tailscale, host firewall, or physical NICs.
#   - Never enables net.netfilter.nf_hooks_lwtunnel.
#   - Marks routes, MPLS routes, and policy rules with protocol ROUTE_PROTO (default 186;
#     note 186 is aliased as "bgp" in Debian/Proxmox rt_protos; Stage 2 uses unassigned 199).
#
# Usage:
#   ./setup-node.sh --keygen-only [path/to/stage0.env]
#   ./setup-node.sh <wat|sjc|tyo|kix> <path/to/stage0.env>
set -euo pipefail

KEYGEN_ONLY=0
if [[ "${1:-}" == "--keygen-only" ]]; then
  KEYGEN_ONLY=1
  ROLE="keygen"
  ENV_FILE="${2:-}"
else
  ROLE="${1:-}"
  ENV_FILE="${2:-}"
fi

if [[ -z "$ROLE" || -z "$ENV_FILE" ]]; then
  echo "Usage: $0 <wat|sjc|tyo|kix|--keygen-only> <path/to/stage0.env>" >&2
  exit 1
fi

if [[ ! -f "$ENV_FILE" ]]; then
  echo "ERROR: env file not found: $ENV_FILE" >&2
  exit 1
fi

# Strip accidental CRLF when invoked from Windows checkouts
if grep -q $'\r' "$ENV_FILE"; then
  echo "ERROR: $ENV_FILE contains CRLF line endings; convert to LF first" >&2
  exit 1
fi

if [[ "$(id -u)" -ne 0 ]]; then
  echo "ERROR: must run as root" >&2
  exit 1
fi

for cmd in ip wg sysctl modprobe awk grep; do
  if ! command -v "$cmd" >/dev/null 2>&1; then
    echo "ERROR: missing required command: $cmd" >&2
    exit 1
  fi
done

# shellcheck disable=SC1090
source "$ENV_FILE"

# Strict NETNS safety check (C2)
NETNS="${NETNS:-}"
if [[ ! "$NETNS" =~ ^srv6-lab[a-z0-9-]*$ ]]; then
  echo "ERROR: refusing unsafe NETNS='$NETNS' (must match ^srv6-lab[a-z0-9-]*$)" >&2
  exit 1
fi

# Dedicated key dir guard (C2)
WG_KEY_FILE="${WG_KEY_FILE:-/etc/srv6-lab/wg.key}"
WG_PUB_FILE="${WG_PUB_FILE:-/etc/srv6-lab/wg.pub}"
KEY_DIR="$(dirname "$WG_KEY_FILE")"
case "$KEY_DIR" in
  /etc/srv6-lab|/etc/srv6-lab/*|/var/lib/srv6-lab|/var/lib/srv6-lab/*) ;;
  *)
    echo "ERROR: refusing WG_KEY_FILE directory '$KEY_DIR' (must be under /etc/srv6-lab or /var/lib/srv6-lab)" >&2
    exit 1
    ;;
esac

# Key generation mode (avoids deadlock before peer pubkeys are known)
ensure_keys() {
  mkdir -p "$KEY_DIR"
  chmod 700 "$KEY_DIR"
  if [[ -f "$WG_KEY_FILE" && ! -s "$WG_KEY_FILE" ]]; then
    rm -f "$WG_KEY_FILE" "$WG_PUB_FILE"
  fi
  if [[ ! -f "$WG_KEY_FILE" ]]; then
    (
      umask 077
      tmp_key="$(mktemp "${KEY_DIR}/.wg.key.XXXXXX")"
      trap 'rm -f "$tmp_key"' EXIT
      wg genkey > "$tmp_key"
      wg pubkey < "$tmp_key" > "$WG_PUB_FILE"
      mv "$tmp_key" "$WG_KEY_FILE"
      chmod 600 "$WG_KEY_FILE"
      chmod 644 "$WG_PUB_FILE"
    )
  fi
}

if [[ "$KEYGEN_ONLY" -eq 1 ]]; then
  ensure_keys
  echo "PUB=$(cat "$WG_PUB_FILE")"
  exit 0
fi

case "$ROLE" in
  wat) NODE_ID=1 ;;
  sjc) NODE_ID=2 ;;
  tyo) NODE_ID=3 ;;
  kix) NODE_ID=4 ;;
  *)
    echo "ERROR: unknown role '$ROLE' (expected wat|sjc|tyo|kix)" >&2
    exit 1
    ;;
esac

# Enforce NodeID space (M8: 0x0001..0xCFFF reserved for nodes, 0xD000..0xFFFF for functions)
if (( NODE_ID < 1 || NODE_ID > 0xCFFF )); then
  echo "ERROR: NODE_ID=$NODE_ID out of reserved range 0x0001..0xCFFF" >&2
  exit 1
fi

IF_PREFIX="${IF_PREFIX:-s0-}"
if (( ${#IF_PREFIX} > 6 )); then
  echo "ERROR: IF_PREFIX='$IF_PREFIX' too long (max 6 chars so interface names stay <=15 chars)" >&2
  exit 1
fi

# Comprehensive validation of required env vars (M9)
require_real() {
  local name="$1" val="${!1:-}"
  if [[ -z "$val" || "$val" == \<* || "$val" == *".x" || "$val" == *".y" || "$val" == *".z" ]]; then
    echo "ERROR: $name is unset or still a placeholder in $ENV_FILE" >&2
    exit 1
  fi
}
for v in VRF_NAME VRF_TABLE ROUTE_PROTO \
         WAT_WG_SJC_PORT WAT_WG_TYO_PORT SJC_WG_WAT_PORT TYO_WG_WAT_PORT \
         WG_MTU GRE_DRG_MTU GRE_OVER_WG_MTU SR_DUMMY_MTU MPLS_PLATFORM_LABELS \
         USID_PREFIX FULL_PREFIX SVC6_PREFIX \
         SJC_PUBLIC_IP TYO_PUBLIC_IP SJC_LOCAL_IP TYO_LOCAL_IP KIX_LOCAL_IP \
         SJC_DRG_IP TYO_DRG_IP KIX_DRG_IP WAT_WG_PUB SJC_WG_PUB TYO_WG_PUB; do
  require_real "$v"
done

# 1) Load only required kernel modules one by one (M10: drop unused fou/fou6/ip6_gre).
# Note: loading ip_gre creates dormant fallback devices (gre0/gretap0/erspan0) in all netns.
for m in gre ip_gre wireguard vrf dummy mpls_router mpls_iptunnel mpls_gso; do
  modprobe "$m"
done

if [[ "$(sysctl -n net.netfilter.nf_hooks_lwtunnel 2>/dev/null || echo 0)" != "0" ]]; then
  echo "ERROR: net.netfilter.nf_hooks_lwtunnel is non-zero; refusing to proceed" >&2
  exit 1
fi

ensure_keys

# 2) Create isolated netns and set netns-scoped sysctls
if [[ ! -e "/run/netns/${NETNS}" ]]; then
  ip netns add "$NETNS"
fi
ip -n "$NETNS" link set lo up

ip netns exec "$NETNS" sysctl -q -w \
  net.ipv4.ip_forward=1 \
  net.ipv4.conf.all.rp_filter=0 \
  net.ipv4.conf.default.rp_filter=0 \
  net.ipv6.conf.all.forwarding=1 \
  net.ipv6.conf.all.seg6_enabled=1 \
  net.ipv6.conf.default.seg6_enabled=1 \
  net.ipv6.seg6_flowlabel=1 \
  net.vrf.strict_mode=1 \
  "net.mpls.platform_labels=${MPLS_PLATFORM_LABELS}"

apply_if_sysctls() {
  local dev
  for dev in $(ip -n "$NETNS" -o link show | awk -F': ' '{print $2}' | cut -d@ -f1); do
    case "$dev" in
      lo|gre0|gretap0|erspan0|ip6gre0|ip6tnl0) continue ;;
    esac
    ip netns exec "$NETNS" sysctl -q -w \
      "net.ipv6.conf.${dev}.seg6_enabled=1" \
      "net.ipv4.conf.${dev}.rp_filter=0" 2>/dev/null || true
    ip netns exec "$NETNS" sysctl -q -w \
      "net.mpls.conf.${dev}.input=1" 2>/dev/null || true
  done
}

# Refuse to clobber any pre-existing interface in root netns (C2)
assert_root_if_absent() {
  local name="$1"
  if ip link show "$name" >/dev/null 2>&1; then
    echo "ERROR: interface '$name' already exists in root netns; refusing to delete or move it" >&2
    exit 1
  fi
}

ensure_wg() {
  local name="${IF_PREFIX}$1" port="$2" peer_pub="$3" endpoint="$4" addr4="$5" addr6="$6"
  if ! ip -n "$NETNS" link show "$name" >/dev/null 2>&1; then
    assert_root_if_absent "$name"
    ip link add "$name" type wireguard
    ip link set "$name" netns "$NETNS"
  fi
  if [[ -n "$endpoint" ]]; then
    ip netns exec "$NETNS" wg set "$name" listen-port "$port" private-key "$WG_KEY_FILE" \
      peer "$peer_pub" allowed-ips ::/0,0.0.0.0/0 \
      endpoint "$endpoint" persistent-keepalive 25
  else
    ip netns exec "$NETNS" wg set "$name" listen-port "$port" private-key "$WG_KEY_FILE" \
      peer "$peer_pub" allowed-ips ::/0,0.0.0.0/0
  fi
  ip -n "$NETNS" link set "$name" mtu "$WG_MTU" up
  ip -n "$NETNS" addr replace "$addr4" dev "$name"
  ip -n "$NETNS" addr replace "$addr6" dev "$name"
}

ensure_drg_gre() {
  local name="${IF_PREFIX}$1" local_ip="$2" remote_ip="$3" addr4="$4" addr6="$5"
  if ! ip -n "$NETNS" link show "$name" >/dev/null 2>&1; then
    assert_root_if_absent "$name"
    ip link add "$name" type gre local "$local_ip" remote "$remote_ip" ttl 64
    ip link set "$name" netns "$NETNS"
  fi
  ip -n "$NETNS" link set "$name" mtu "$GRE_DRG_MTU" up
  ip -n "$NETNS" addr replace "$addr4" dev "$name"
  ip -n "$NETNS" addr replace "$addr6" dev "$name"
}

ensure_mgre() {
  local name="${IF_PREFIX}$1" local_ip="$2" remote_ip="$3" addr4="$4"
  if ! ip -n "$NETNS" link show "$name" >/dev/null 2>&1; then
    ip -n "$NETNS" link add "$name" type gre local "$local_ip" remote "$remote_ip" ttl 64
  fi
  ip -n "$NETNS" link set "$name" mtu "$GRE_OVER_WG_MTU" up
  ip -n "$NETNS" addr replace "$addr4" dev "$name"
}

# 3) Underlay interfaces (note: ensure_wg creates UDP socket in root only on initial creation
# before moving to NETNS; wg set inside NETNS preserves the bound root netns socket).
case "$ROLE" in
  wat)
    ensure_wg wg-sjc "$WAT_WG_SJC_PORT" "$SJC_WG_PUB" "${SJC_PUBLIC_IP}:${SJC_WG_WAT_PORT}" "10.98.12.1/30" "fd7e:7e01:12::1/64"
    ensure_wg wg-tyo "$WAT_WG_TYO_PORT" "$TYO_WG_PUB" "${TYO_PUBLIC_IP}:${TYO_WG_WAT_PORT}" "10.98.13.1/30" "fd7e:7e01:13::1/64"
    ensure_mgre mgre-sjc "10.98.12.1" "10.98.12.2" "10.98.112.1/30"
    ensure_mgre mgre-tyo "10.98.13.1" "10.98.13.2" "10.98.113.1/30"
    ;;
  sjc)
    ensure_wg wg-wat "$SJC_WG_WAT_PORT" "$WAT_WG_PUB" "" "10.98.12.2/30" "fd7e:7e01:12::2/64"
    ensure_drg_gre gre-tyo "$SJC_LOCAL_IP" "$TYO_DRG_IP" "10.98.23.1/30" "fd7e:7e01:23::1/64"
    ensure_drg_gre gre-kix "$SJC_LOCAL_IP" "$KIX_DRG_IP" "10.98.24.1/30" "fd7e:7e01:24::1/64"
    ensure_mgre mgre-wat "10.98.12.2" "10.98.12.1" "10.98.112.2/30"
    ;;
  tyo)
    ensure_wg wg-wat "$TYO_WG_WAT_PORT" "$WAT_WG_PUB" "" "10.98.13.2/30" "fd7e:7e01:13::2/64"
    ensure_drg_gre gre-sjc "$TYO_LOCAL_IP" "$SJC_DRG_IP" "10.98.23.2/30" "fd7e:7e01:23::2/64"
    ensure_drg_gre gre-kix "$TYO_LOCAL_IP" "$KIX_DRG_IP" "10.98.34.1/30" "fd7e:7e01:34::1/64"
    ensure_mgre mgre-wat "10.98.13.2" "10.98.13.1" "10.98.113.2/30"
    ;;
  kix)
    ensure_drg_gre gre-sjc "$KIX_LOCAL_IP" "$SJC_DRG_IP" "10.98.24.2/30" "fd7e:7e01:24::2/64"
    ensure_drg_gre gre-tyo "$KIX_LOCAL_IP" "$TYO_DRG_IP" "10.98.34.2/30" "fd7e:7e01:34::2/64"
    ;;
esac

# 4) Dummy SID carrier sr0 (MTU 9000 so DRG jumbo paths are not capped at 1500)
ip -n "$NETNS" link add sr0 type dummy 2>/dev/null || true
ip -n "$NETNS" link set sr0 mtu "$SR_DUMMY_MTU" up
ip -n "$NETNS" addr replace "${USID_PREFIX}:${NODE_ID}::1/128" dev sr0
ip -n "$NETNS" sr tunsrc set "${USID_PREFIX}:${NODE_ID}::1"

# 5) VRF and test overlay addresses
ip -n "$NETNS" link add "$VRF_NAME" type vrf table "$VRF_TABLE" 2>/dev/null || true
ip -n "$NETNS" link set "$VRF_NAME" up
ip -n "$NETNS" link add svc10 type dummy 2>/dev/null || true
ip -n "$NETNS" link set svc10 master "$VRF_NAME" up
ip -n "$NETNS" addr replace "10.99.${NODE_ID}.1/24" dev svc10
ip -n "$NETNS" addr replace "${SVC6_PREFIX}:${NODE_ID}::1/64" dev svc10
ip -n "$NETNS" addr replace "10.99.${NODE_ID}.2/32" dev svc10
ip -n "$NETNS" addr replace "10.99.${NODE_ID}.3/32" dev svc10

apply_if_sysctls

# 6) Protect SID blocks so inner skb->mark never hijacks outer SID lookup (M1)
ensure_rule() {
  local family="$1"; shift
  if [[ "$family" == "6" ]]; then
    ip -n "$NETNS" -6 rule del "$@" 2>/dev/null || true
    ip -n "$NETNS" -6 rule add "$@" protocol "$ROUTE_PROTO"
  else
    ip -n "$NETNS" rule del "$@" 2>/dev/null || true
    ip -n "$NETNS" rule add "$@" protocol "$ROUTE_PROTO"
  fi
}

ensure_rule 6 pref 100 to "${USID_PREFIX}::/32" lookup main
ensure_rule 6 pref 101 to "${FULL_PREFIX}::/32" lookup main

# 7) Local SRv6 endpoints (srv6-usid & srv6-full), blackhole guard, and MPLS decap (all tagged proto ROUTE_PROTO)
ip -n "$NETNS" -6 route replace blackhole "${USID_PREFIX}::/32" proto "$ROUTE_PROTO" metric 4096
ip -n "$NETNS" -6 route replace blackhole "${FULL_PREFIX}::/32" proto "$ROUTE_PROTO" metric 4096

ip -n "$NETNS" -6 route replace "${USID_PREFIX}:${NODE_ID}::/48" proto "$ROUTE_PROTO" \
  encap seg6local action End flavors next-csid lblen 32 nflen 16 count dev sr0
ip -n "$NETNS" -6 route replace "${USID_PREFIX}:${NODE_ID}:d010::/64" proto "$ROUTE_PROTO" \
  encap seg6local action End.DT46 vrftable "$VRF_TABLE" count dev "$VRF_NAME"

ip -n "$NETNS" -6 route replace "${FULL_PREFIX}:${NODE_ID}::1/128" proto "$ROUTE_PROTO" \
  encap seg6local action End count dev sr0
ip -n "$NETNS" -6 route replace "${FULL_PREFIX}:${NODE_ID}::d010/128" proto "$ROUTE_PROTO" \
  encap seg6local action End.DT46 vrftable "$VRF_TABLE" count dev "$VRF_NAME"

ip -n "$NETNS" -f mpls route replace "110${NODE_ID}" proto "$ROUTE_PROTO" dev "$VRF_NAME"

# 8) Strictly neighbor-only locator routes + headend policies with COMPENSATED seg6 route mtu (C1):
#    route_mtu = min_path_underlay_mtu - real_overhead + kernel_lwtunnel_headroom
#    - usid encap.red single carrier on WG 1420: 1420 - 40 + 64 = 1444 (inner MTU = 1380)
#    - full 2-SID encap on WG 1420:             1420 - 80 + 80 = 1420 (inner MTU = 1340)
#    - full 2-SID encap.red on WG 1420:         1420 - 64 + 80 = 1436 (inner MTU = 1356)
#    - usid encap.red single carrier on GRE 8976: 8976 - 40 + 64 = 9000 (inner MTU = 8936)
USID_WG_ROUTE_MTU=$(( WG_MTU - 40 + 64 ))
FULL2_ENCAP_WG_ROUTE_MTU=$(( WG_MTU - 80 + 80 ))

case "$ROLE" in
  wat)
    ip -n "$NETNS" -6 route replace "${USID_PREFIX}:2::/48" proto "$ROUTE_PROTO" dev "${IF_PREFIX}wg-sjc"
    ip -n "$NETNS" -6 route replace "${USID_PREFIX}:3::/48" proto "$ROUTE_PROTO" dev "${IF_PREFIX}wg-tyo"
    ip -n "$NETNS" -6 route replace "${FULL_PREFIX}:2::/48" proto "$ROUTE_PROTO" dev "${IF_PREFIX}wg-sjc"
    ip -n "$NETNS" -6 route replace "${FULL_PREFIX}:3::/48" proto "$ROUTE_PROTO" dev "${IF_PREFIX}wg-tyo"

    ensure_rule 4 pref 900 from 10.99.1.1 to 10.99.4.0/24 lookup 1010
    ensure_rule 4 pref 901 fwmark 10 to 10.99.4.0/24 lookup 1010
    ensure_rule 6 pref 900 from "${SVC6_PREFIX}:1::1" to "${SVC6_PREFIX}:4::/64" lookup 1010
    ensure_rule 4 pref 900 from 10.99.1.2 to 10.99.4.2/32 lookup 1011
    ensure_rule 4 pref 900 from 10.99.1.3 to 10.99.4.3/32 lookup 1012

    ip -n "$NETNS" route replace 10.99.4.0/24 table 1010 proto "$ROUTE_PROTO" mtu "$USID_WG_ROUTE_MTU" \
      encap seg6 mode encap.red segs "${USID_PREFIX}:2:4:d010::" dev sr0
    ip -n "$NETNS" -6 route replace "${SVC6_PREFIX}:4::/64" table 1010 proto "$ROUTE_PROTO" mtu "$USID_WG_ROUTE_MTU" \
      encap seg6 mode encap.red segs "${USID_PREFIX}:2:4:d010::" dev sr0
    ip -n "$NETNS" route replace 10.99.4.2/32 table 1011 proto "$ROUTE_PROTO" mtu "$FULL2_ENCAP_WG_ROUTE_MTU" \
      encap seg6 mode encap segs "${FULL_PREFIX}:2::1,${FULL_PREFIX}:4::d010" dev sr0
    ip -n "$NETNS" route replace 10.99.4.3/32 table 1012 proto "$ROUTE_PROTO" \
      encap mpls 2024/1104 via 10.98.112.2 dev "${IF_PREFIX}mgre-sjc"
    ;;
  sjc)
    ip -n "$NETNS" -6 route replace "${USID_PREFIX}:1::/48" proto "$ROUTE_PROTO" dev "${IF_PREFIX}wg-wat"
    ip -n "$NETNS" -6 route replace "${USID_PREFIX}:3::/48" proto "$ROUTE_PROTO" via fd7e:7e01:23::2 dev "${IF_PREFIX}gre-tyo"
    ip -n "$NETNS" -6 route replace "${USID_PREFIX}:4::/48" proto "$ROUTE_PROTO" via fd7e:7e01:24::2 dev "${IF_PREFIX}gre-kix"
    ip -n "$NETNS" -6 route replace "${FULL_PREFIX}:1::/48" proto "$ROUTE_PROTO" dev "${IF_PREFIX}wg-wat"
    ip -n "$NETNS" -6 route replace "${FULL_PREFIX}:3::/48" proto "$ROUTE_PROTO" via fd7e:7e01:23::2 dev "${IF_PREFIX}gre-tyo"
    ip -n "$NETNS" -6 route replace "${FULL_PREFIX}:4::/48" proto "$ROUTE_PROTO" via fd7e:7e01:24::2 dev "${IF_PREFIX}gre-kix"
    ip -n "$NETNS" -f mpls route replace 2024 proto "$ROUTE_PROTO" via inet 10.98.24.2 dev "${IF_PREFIX}gre-kix"
    ;;
  tyo)
    ip -n "$NETNS" -6 route replace "${USID_PREFIX}:1::/48" proto "$ROUTE_PROTO" dev "${IF_PREFIX}wg-wat"
    ip -n "$NETNS" -6 route replace "${USID_PREFIX}:2::/48" proto "$ROUTE_PROTO" via fd7e:7e01:23::1 dev "${IF_PREFIX}gre-sjc"
    ip -n "$NETNS" -6 route replace "${USID_PREFIX}:4::/48" proto "$ROUTE_PROTO" via fd7e:7e01:34::2 dev "${IF_PREFIX}gre-kix"
    ip -n "$NETNS" -6 route replace "${FULL_PREFIX}:1::/48" proto "$ROUTE_PROTO" dev "${IF_PREFIX}wg-wat"
    ip -n "$NETNS" -6 route replace "${FULL_PREFIX}:2::/48" proto "$ROUTE_PROTO" via fd7e:7e01:23::1 dev "${IF_PREFIX}gre-sjc"
    ip -n "$NETNS" -6 route replace "${FULL_PREFIX}:4::/48" proto "$ROUTE_PROTO" via fd7e:7e01:34::2 dev "${IF_PREFIX}gre-kix"
    ip -n "$NETNS" -f mpls route replace 2031 proto "$ROUTE_PROTO" via inet 10.98.113.1 dev "${IF_PREFIX}mgre-wat"
    ;;
  kix)
    ip -n "$NETNS" -6 route replace "${USID_PREFIX}:2::/48" proto "$ROUTE_PROTO" via fd7e:7e01:24::1 dev "${IF_PREFIX}gre-sjc"
    ip -n "$NETNS" -6 route replace "${USID_PREFIX}:3::/48" proto "$ROUTE_PROTO" via fd7e:7e01:34::1 dev "${IF_PREFIX}gre-tyo"
    ip -n "$NETNS" -6 route replace "${FULL_PREFIX}:2::/48" proto "$ROUTE_PROTO" via fd7e:7e01:24::1 dev "${IF_PREFIX}gre-sjc"
    ip -n "$NETNS" -6 route replace "${FULL_PREFIX}:3::/48" proto "$ROUTE_PROTO" via fd7e:7e01:34::1 dev "${IF_PREFIX}gre-tyo"

    ensure_rule 4 pref 900 from 10.99.4.1 to 10.99.1.0/24 lookup 1010
    ensure_rule 4 pref 901 fwmark 10 to 10.99.1.0/24 lookup 1010
    ensure_rule 6 pref 900 from "${SVC6_PREFIX}:4::1" to "${SVC6_PREFIX}:1::/64" lookup 1010
    ensure_rule 4 pref 900 from 10.99.4.2 to 10.99.1.2/32 lookup 1011
    ensure_rule 4 pref 900 from 10.99.4.3 to 10.99.1.3/32 lookup 1012

    ip -n "$NETNS" route replace 10.99.1.0/24 table 1010 proto "$ROUTE_PROTO" mtu "$USID_WG_ROUTE_MTU" \
      encap seg6 mode encap.red segs "${USID_PREFIX}:3:1:d010::" dev sr0
    ip -n "$NETNS" -6 route replace "${SVC6_PREFIX}:1::/64" table 1010 proto "$ROUTE_PROTO" mtu "$USID_WG_ROUTE_MTU" \
      encap seg6 mode encap.red segs "${USID_PREFIX}:3:1:d010::" dev sr0
    ip -n "$NETNS" route replace 10.99.1.2/32 table 1011 proto "$ROUTE_PROTO" mtu "$FULL2_ENCAP_WG_ROUTE_MTU" \
      encap seg6 mode encap segs "${FULL_PREFIX}:3::1,${FULL_PREFIX}:1::d010" dev sr0
    ip -n "$NETNS" route replace 10.99.1.3/32 table 1012 proto "$ROUTE_PROTO" \
      encap mpls 2031/1101 via 10.98.34.1 dev "${IF_PREFIX}gre-tyo"
    ;;
esac

echo "Stage 0 setup complete for role=${ROLE} (node_id=${NODE_ID}, netns=${NETNS}, prefix=${IF_PREFIX})"
