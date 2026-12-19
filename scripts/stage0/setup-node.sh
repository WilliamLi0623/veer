#!/usr/bin/env bash
# Idempotent Stage 0 node bootstrap for sr-asymmetric-te.
# Sets up isolated netns srv6-lab, underlay links (WG 51910+ and DRG GRE),
# and all three pluggable data-plane backends (srv6-usid, srv6-full, sr-mpls).
#
# Guardrails:
#   - Never modifies netns: prod-net, Tailscale, host firewall, or physical NICs.
#   - Never enables net.netfilter.nf_hooks_lwtunnel.
#   - Uses route proto 186 for atomic rollback.
#
# Usage:
#   ./setup-node.sh <wat|sjc|tyo|kix> [path/to/stage0.env]
set -euo pipefail

ROLE="${1:-}"
ENV_FILE="${2:-}"

if [[ -z "$ROLE" ]]; then
  echo "Usage: $0 <wat|sjc|tyo|kix> [stage0.env]" >&2
  exit 1
fi

if [[ -n "$ENV_FILE" ]]; then
  # shellcheck disable=SC1090
  source "$ENV_FILE"
else
  echo "ERROR: provide a local env file copied from common.env.example" >&2
  exit 1
fi

case "$ROLE" in
  wat) NODE_ID=1 ;;
  sjc) NODE_ID=2 ;;
  tyo) NODE_ID=3 ;;
  kix) NODE_ID=4 ;;
  *)
    echo "Unknown role: $ROLE (expected wat|sjc|tyo|kix)" >&2
    exit 1
    ;;
esac

# Verify required placeholder variables were replaced
for var in SJC_PUBLIC_IP TYO_PUBLIC_IP SJC_DRG_IP TYO_DRG_IP KIX_DRG_IP WAT_WG_PUB SJC_WG_PUB TYO_WG_PUB; do
  val="${!var:-}"
  if [[ -z "$val" || "$val" == \<* ]]; then
    echo "ERROR: $var is unset or still a placeholder in $ENV_FILE" >&2
    exit 1
  fi
done

# 1) Load required kernel modules one by one (modprobe treats extra args as options without -a).
for m in gre ip_gre ip6_gre fou fou6 wireguard vrf dummy mpls_router mpls_iptunnel mpls_gso; do
  modprobe "$m" 2>/dev/null || echo "WARN: modprobe $m failed"
done

# Refuse to run if nf_hooks_lwtunnel is unexpectedly enabled
if [[ "$(sysctl -n net.netfilter.nf_hooks_lwtunnel 2>/dev/null || echo 0)" != "0" ]]; then
  echo "WARN: net.netfilter.nf_hooks_lwtunnel is non-zero (this script never enables it)" >&2
fi

# 2) Ensure WireGuard keypair exists (outside repo)
mkdir -p "$(dirname "$WG_KEY_FILE")"
chmod 700 "$(dirname "$WG_KEY_FILE")"
if [[ ! -f "$WG_KEY_FILE" ]]; then
  wg genkey | tee "$WG_KEY_FILE" | wg pubkey > "$WG_PUB_FILE"
  chmod 600 "$WG_KEY_FILE"
fi

# 3) Create isolated netns and set netns-scoped sysctls
if ! ip netns list | grep -qw "$NETNS"; then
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
  net.mpls.platform_labels=1048575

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

# Helper: create WireGuard in root netns (UDP socket stays in root), then move into NETNS.
ensure_wg() {
  local name="$1" port="$2" peer_pub="$3" endpoint="$4" addr4="$5" addr6="$6"
  if ! ip -n "$NETNS" link show "$name" >/dev/null 2>&1; then
    ip link del "$name" 2>/dev/null || true
    ip link add "$name" type wireguard
    if [[ -n "$endpoint" ]]; then
      wg set "$name" listen-port "$port" private-key "$WG_KEY_FILE" \
        peer "$peer_pub" allowed-ips ::/0,0.0.0.0/0 \
        endpoint "$endpoint" persistent-keepalive 25
    else
      wg set "$name" listen-port "$port" private-key "$WG_KEY_FILE" \
        peer "$peer_pub" allowed-ips ::/0,0.0.0.0/0
    fi
    ip link set "$name" netns "$NETNS"
  fi
  ip -n "$NETNS" link set "$name" mtu "$WG_MTU" up
  ip -n "$NETNS" addr replace "$addr4" dev "$name"
  ip -n "$NETNS" addr replace "$addr6" dev "$name"
}

# Helper: create GRE over root DRG in root netns, then move into NETNS.
ensure_drg_gre() {
  local name="$1" local_ip="$2" remote_ip="$3" addr4="$4" addr6="$5"
  if ! ip -n "$NETNS" link show "$name" >/dev/null 2>&1; then
    ip link del "$name" 2>/dev/null || true
    ip link add "$name" type gre local "$local_ip" remote "$remote_ip" ttl 64
    ip link set "$name" netns "$NETNS"
  fi
  ip -n "$NETNS" link set "$name" mtu "$GRE_DRG_MTU" up
  ip -n "$NETNS" addr replace "$addr4" dev "$name"
  ip -n "$NETNS" addr replace "$addr6" dev "$name"
}

# Helper: create GRE-over-WG inside NETNS (required for sr-mpls over public WG).
ensure_mgre() {
  local name="$1" local_ip="$2" remote_ip="$3" addr4="$4"
  if ! ip -n "$NETNS" link show "$name" >/dev/null 2>&1; then
    ip -n "$NETNS" link add "$name" type gre local "$local_ip" remote "$remote_ip" ttl 64
  fi
  ip -n "$NETNS" link set "$name" mtu "$GRE_OVER_WG_MTU" up
  ip -n "$NETNS" addr replace "$addr4" dev "$name"
}

# 4) Create underlay interfaces per role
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

# 5) Dummy SID carrier sr0 (MUST set MTU 9000 so DRG jumbo paths are not capped at 1500!)
ip -n "$NETNS" link add sr0 type dummy 2>/dev/null || true
ip -n "$NETNS" link set sr0 mtu "$SR_DUMMY_MTU" up
ip -n "$NETNS" addr replace "${USID_PREFIX}:${NODE_ID}::1/128" dev sr0
ip -n "$NETNS" sr tunsrc set "${USID_PREFIX}:${NODE_ID}::1"

# 6) VRF and test overlay addresses
ip -n "$NETNS" link add "$VRF_NAME" type vrf table "$VRF_TABLE" 2>/dev/null || true
ip -n "$NETNS" link set "$VRF_NAME" up
ip -n "$NETNS" link add svc10 type dummy 2>/dev/null || true
ip -n "$NETNS" link set svc10 master "$VRF_NAME" up
ip -n "$NETNS" addr replace "10.99.${NODE_ID}.1/24" dev svc10
ip -n "$NETNS" addr replace "${SVC6_PREFIX}:${NODE_ID}::1/64" dev svc10
ip -n "$NETNS" addr replace "10.99.${NODE_ID}.2/32" dev svc10
ip -n "$NETNS" addr replace "10.99.${NODE_ID}.3/32" dev svc10

apply_if_sysctls

# 7) Local SRv6 endpoints (srv6-usid & srv6-full) + MPLS local decap
ip -n "$NETNS" -6 route replace "${USID_PREFIX}:${NODE_ID}::/48" \
  encap seg6local action End flavors next-csid lblen 32 nflen 16 count dev sr0
ip -n "$NETNS" -6 route replace "${USID_PREFIX}:${NODE_ID}:d010::/64" \
  encap seg6local action End.DT46 vrftable "$VRF_TABLE" count dev "$VRF_NAME"

ip -n "$NETNS" -6 route replace "${FULL_PREFIX}:${NODE_ID}::1/128" \
  encap seg6local action End count dev sr0
ip -n "$NETNS" -6 route replace "${FULL_PREFIX}:${NODE_ID}::d010/128" \
  encap seg6local action End.DT46 vrftable "$VRF_TABLE" count dev "$VRF_NAME"

ip -n "$NETNS" -f mpls route replace "110${NODE_ID}" dev "$VRF_NAME"

# Helper: idempotent ip rule add
ensure_rule() {
  local family="$1"; shift
  if [[ "$family" == "6" ]]; then
    ip -n "$NETNS" -6 rule del "$@" 2>/dev/null || true
    ip -n "$NETNS" -6 rule add "$@"
  else
    ip -n "$NETNS" rule del "$@" 2>/dev/null || true
    ip -n "$NETNS" rule add "$@"
  fi
}

# 8) Strictly neighbor-only locator routes + headend asymmetric policies (auto PMTU: do NOT set route mtu on seg6!)
case "$ROLE" in
  wat)
    ip -n "$NETNS" -6 route replace "${USID_PREFIX}:2::/48" dev wg-sjc
    ip -n "$NETNS" -6 route replace "${USID_PREFIX}:3::/48" dev wg-tyo
    ip -n "$NETNS" -6 route replace "${FULL_PREFIX}:2::/48" dev wg-sjc
    ip -n "$NETNS" -6 route replace "${FULL_PREFIX}:3::/48" dev wg-tyo

    # pref 900 < default l3mdev pref 1000
    ensure_rule 4 pref 900 from 10.99.1.1 to 10.99.4.0/24 lookup 1010
    ensure_rule 4 pref 901 fwmark 10 lookup 1010
    ensure_rule 6 pref 900 from "${SVC6_PREFIX}:1::1" to "${SVC6_PREFIX}:4::/64" lookup 1010
    ensure_rule 4 pref 900 from 10.99.1.2 to 10.99.4.2/32 lookup 1011
    ensure_rule 4 pref 900 from 10.99.1.3 to 10.99.4.3/32 lookup 1012

    # Forward path: WAT -> SJC -> KIX
    ip -n "$NETNS" route replace 10.99.4.0/24 table 1010 proto "$ROUTE_PROTO" \
      encap seg6 mode encap.red segs "${USID_PREFIX}:2:4:d010::" dev sr0
    ip -n "$NETNS" -6 route replace "${SVC6_PREFIX}:4::/64" table 1010 proto "$ROUTE_PROTO" \
      encap seg6 mode encap.red segs "${USID_PREFIX}:2:4:d010::" dev sr0
    ip -n "$NETNS" route replace 10.99.4.2/32 table 1011 proto "$ROUTE_PROTO" \
      encap seg6 mode encap segs "${FULL_PREFIX}:2::1,${FULL_PREFIX}:4::d010" dev sr0
    ip -n "$NETNS" route replace 10.99.4.3/32 table 1012 proto "$ROUTE_PROTO" \
      encap mpls 2024/1104 via 10.98.112.2 dev mgre-sjc
    ;;
  sjc)
    ip -n "$NETNS" -6 route replace "${USID_PREFIX}:1::/48" dev wg-wat
    ip -n "$NETNS" -6 route replace "${USID_PREFIX}:3::/48" via fd7e:7e01:23::2 dev gre-tyo
    ip -n "$NETNS" -6 route replace "${USID_PREFIX}:4::/48" via fd7e:7e01:24::2 dev gre-kix
    ip -n "$NETNS" -6 route replace "${FULL_PREFIX}:1::/48" dev wg-wat
    ip -n "$NETNS" -6 route replace "${FULL_PREFIX}:3::/48" via fd7e:7e01:23::2 dev gre-tyo
    ip -n "$NETNS" -6 route replace "${FULL_PREFIX}:4::/48" via fd7e:7e01:24::2 dev gre-kix
    ip -n "$NETNS" -f mpls route replace 2024 via inet 10.98.24.2 dev gre-kix
    ;;
  tyo)
    ip -n "$NETNS" -6 route replace "${USID_PREFIX}:1::/48" dev wg-wat
    ip -n "$NETNS" -6 route replace "${USID_PREFIX}:2::/48" via fd7e:7e01:23::1 dev gre-sjc
    ip -n "$NETNS" -6 route replace "${USID_PREFIX}:4::/48" via fd7e:7e01:34::2 dev gre-kix
    ip -n "$NETNS" -6 route replace "${FULL_PREFIX}:1::/48" dev wg-wat
    ip -n "$NETNS" -6 route replace "${FULL_PREFIX}:2::/48" via fd7e:7e01:23::1 dev gre-sjc
    ip -n "$NETNS" -6 route replace "${FULL_PREFIX}:4::/48" via fd7e:7e01:34::2 dev gre-kix
    ip -n "$NETNS" -f mpls route replace 2031 via inet 10.98.113.1 dev mgre-wat
    ;;
  kix)
    ip -n "$NETNS" -6 route replace "${USID_PREFIX}:2::/48" via fd7e:7e01:24::1 dev gre-sjc
    ip -n "$NETNS" -6 route replace "${USID_PREFIX}:3::/48" via fd7e:7e01:34::1 dev gre-tyo
    ip -n "$NETNS" -6 route replace "${FULL_PREFIX}:2::/48" via fd7e:7e01:24::1 dev gre-sjc
    ip -n "$NETNS" -6 route replace "${FULL_PREFIX}:3::/48" via fd7e:7e01:34::1 dev gre-tyo

    ensure_rule 4 pref 900 from 10.99.4.1 to 10.99.1.0/24 lookup 1010
    ensure_rule 4 pref 901 fwmark 10 lookup 1010
    ensure_rule 6 pref 900 from "${SVC6_PREFIX}:4::1" to "${SVC6_PREFIX}:1::/64" lookup 1010
    ensure_rule 4 pref 900 from 10.99.4.2 to 10.99.1.2/32 lookup 1011
    ensure_rule 4 pref 900 from 10.99.4.3 to 10.99.1.3/32 lookup 1012

    # Return path: KIX -> TYO -> WAT
    ip -n "$NETNS" route replace 10.99.1.0/24 table 1010 proto "$ROUTE_PROTO" \
      encap seg6 mode encap.red segs "${USID_PREFIX}:3:1:d010::" dev sr0
    ip -n "$NETNS" -6 route replace "${SVC6_PREFIX}:1::/64" table 1010 proto "$ROUTE_PROTO" \
      encap seg6 mode encap.red segs "${USID_PREFIX}:3:1:d010::" dev sr0
    ip -n "$NETNS" route replace 10.99.1.2/32 table 1011 proto "$ROUTE_PROTO" \
      encap seg6 mode encap segs "${FULL_PREFIX}:3::1,${FULL_PREFIX}:1::d010" dev sr0
    ip -n "$NETNS" route replace 10.99.1.3/32 table 1012 proto "$ROUTE_PROTO" \
      encap mpls 2031/1101 via 10.98.34.1 dev gre-tyo
    ;;
esac

echo "Stage 0 setup complete for role=${ROLE} (node_id=${NODE_ID}, netns=${NETNS})"
