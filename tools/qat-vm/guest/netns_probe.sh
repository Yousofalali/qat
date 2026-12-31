#!/bin/sh
# QAT VM guest probe — runs INSIDE the Alpine Linux guest as root.
#
# It creates a fresh Linux network namespace with `unshare -n` (BusyBox), then
# proves from inside that namespace:
#   * loopback is up and carries a real TCP round-trip (127.0.0.1);
#   * the only network interface is `lo`;
#   * outbound TCP to 1.1.1.1:443 fails and DNS via 1.1.1.1 fails;
# and, for comparison, whether the guest's root namespace still has outbound
# connectivity through QEMU's user-mode network.
#
# This is guest-internal isolation evidence. It says nothing about host-wide
# enforcement. Output is deterministic key=value lines between the BEGIN/END
# markers; the orchestrator parses them into receipt booleans.

set -u

PROBE_VERSION=1
LOCAL_PORT="${QAT_PROBE_LOCAL_PORT:-47823}"
TOKEN="QAT_NETNS_LOOPBACK_OK"

say() { printf '%s\n' "$*"; }

emit_fail() {
  say "QAT_NETNS_PROBE_BEGIN"
  say "probe_version=$PROBE_VERSION"
  say "probe_ok=0"
  say "probe_error=$1"
  say "QAT_NETNS_PROBE_END"
  exit 2
}

if [ "$(id -u)" != "0" ]; then
  emit_fail "must_run_as_root"
fi

have() { command -v "$1" >/dev/null 2>&1; }
iface_list() {
  # /proc/net/dev is per-network-namespace. (A sysfs mount made in the initial
  # namespace keeps showing the initial namespace's devices after unshare -n,
  # so /sys/class/net is NOT used here.)
  if [ -r /proc/net/dev ]; then
    sed -n 's/^ *\([^: ]*\):.*/\1/p' /proc/net/dev | LC_ALL=C sort | tr '\n' ',' | sed 's/,$//'
  else
    echo "unknown"
  fi
}

if ! have unshare; then
  emit_fail "unshare_missing"
fi
if ! have nc; then
  emit_fail "nc_missing"
fi

# ---- Root namespace context (comparison only) ------------------------------
# Bring up the SLIRP NIC and ask for a DHCP lease if the live ISO has not done
# so already. This happens OUTSIDE the isolated namespace.
ROOT_DHCP="skipped"
if [ -e /sys/class/net/eth0 ]; then
  if have ip; then
    ip link set eth0 up 2>/dev/null || true
  elif have ifconfig; then
    ifconfig eth0 up 2>/dev/null || true
  fi
  if have ip && ip route show 2>/dev/null | grep -q '^default'; then
    ROOT_DHCP="already_configured"
  elif have udhcpc; then
    if udhcpc -i eth0 -q -n -t 3 -T 2 >/dev/null 2>&1; then
      ROOT_DHCP="ok"
    else
      ROOT_DHCP="failed"
    fi
  else
    ROOT_DHCP="no_udhcpc"
  fi
fi
ROOT_IFACES=$(iface_list)
ROOT_TCP=0
if nc -w 3 1.1.1.1 443 </dev/null >/dev/null 2>&1; then
  ROOT_TCP=1
fi
ROOT_DNS=0
if timeout 6 nslookup example.com 1.1.1.1 >/dev/null 2>&1; then
  ROOT_DNS=1
fi

# ---- Fresh network namespace ------------------------------------------------
NS_OUT="/tmp/qat_netns_out.$$"
: > "$NS_OUT"
if have ip; then
  NS_TOOL="unshare -n (busybox; ip link set lo up)"
else
  NS_TOOL="unshare -n (busybox; ifconfig lo up)"
fi

unshare -n sh -c '
  TOKEN="$1"
  PORT="$2"
  have() { command -v "$1" >/dev/null 2>&1; }
  iface_list() {
    sed -n "s/^ *\\([^: ]*\\):.*/\\1/p" /proc/net/dev | LC_ALL=C sort | tr "\n" "," | sed "s/,$//"
  }
  up=0
  if have ip; then
    ip link set lo up 2>/dev/null || true
    if ip link show lo 2>/dev/null | grep -q "UP"; then up=1; fi
  elif have ifconfig; then
    ifconfig lo 127.0.0.1 up 2>/dev/null || true
    if ifconfig lo 2>/dev/null | grep -q "UP"; then up=1; fi
  fi

  ifaces=$(iface_list)
  routes=$( (ip route show 2>/dev/null || true) | tr "\n" ";" | sed "s/;$//")
  [ -n "$routes" ] || routes="none"

  # Real local TCP round-trip over loopback: background listener -> client.
  ( sleep 0.3; printf "%s\n" "$TOKEN" | nc -l -p "$PORT" >/dev/null 2>&1 ) &
  lpid=$!
  sleep 0.7
  reply=$(nc -w 3 127.0.0.1 "$PORT" 2>/dev/null | tr -d "\r" | head -n 1 || true)
  # Bound the listener wait; the namespace teardown reaps any straggler.
  i=0
  while kill -0 "$lpid" 2>/dev/null && [ "$i" -lt 30 ]; do
    sleep 0.1
    i=$((i + 1))
  done
  kill "$lpid" 2>/dev/null || true

  local_tcp=0
  if [ "$reply" = "$TOKEN" ]; then local_tcp=1; fi
  out_tcp=0
  if nc -w 3 1.1.1.1 443 </dev/null >/dev/null 2>&1; then out_tcp=1; fi
  out_dns=0
  if timeout 5 nslookup example.com 1.1.1.1 >/dev/null 2>&1; then out_dns=1; fi

  printf "netns_ifaces=%s\n" "$ifaces"
  printf "netns_lo_up=%s\n" "$up"
  printf "netns_routes=%s\n" "$routes"
  printf "netns_local_tcp=%s\n" "$local_tcp"
  printf "netns_loopback_payload=%s\n" "$reply"
  printf "netns_external_tcp_1_1_1_1_443=%s\n" "$out_tcp"
  printf "netns_external_dns_example_com=%s\n" "$out_dns"
' qat-netns "$TOKEN" "$LOCAL_PORT" > "$NS_OUT" 2>&1
NS_RC=$?

getkv() {
  sed -n "s/^$1=//p" "$NS_OUT" | head -n 1
}

NS_IFACES=$(getkv netns_ifaces)
NS_LO_UP=$(getkv netns_lo_up)
NS_ROUTES=$(getkv netns_routes)
NS_LOCAL_TCP=$(getkv netns_local_tcp)
NS_PAYLOAD=$(getkv netns_loopback_payload)
NS_EXT_TCP=$(getkv netns_external_tcp_1_1_1_1_443)
NS_EXT_DNS=$(getkv netns_external_dns_example_com)
[ -n "$NS_IFACES" ] || NS_IFACES="unknown"
[ -n "$NS_LO_UP" ] || NS_LO_UP=0
[ -n "$NS_ROUTES" ] || NS_ROUTES="unknown"
[ -n "$NS_LOCAL_TCP" ] || NS_LOCAL_TCP=0
[ -n "$NS_EXT_TCP" ] || NS_EXT_TCP=1
[ -n "$NS_EXT_DNS" ] || NS_EXT_DNS=1

ONLY_LO=0
if [ "$NS_IFACES" = "lo" ]; then ONLY_LO=1; fi

PROBE_OK=0
PROBE_ERROR="none"
if [ "$NS_RC" -ne 0 ]; then
  PROBE_ERROR="unshare_failed_rc_$NS_RC"
elif [ "$ONLY_LO" -ne 1 ]; then
  PROBE_ERROR="unexpected_interfaces_in_netns"
elif [ "$NS_LO_UP" -ne 1 ]; then
  PROBE_ERROR="loopback_not_up"
elif [ "$NS_LOCAL_TCP" -ne 1 ]; then
  PROBE_ERROR="loopback_tcp_failed"
elif [ "$NS_EXT_TCP" -ne 0 ]; then
  PROBE_ERROR="external_tcp_unexpectedly_succeeded"
elif [ "$NS_EXT_DNS" -ne 0 ]; then
  PROBE_ERROR="external_dns_unexpectedly_succeeded"
else
  PROBE_OK=1
fi

say "QAT_NETNS_PROBE_BEGIN"
say "probe_version=$PROBE_VERSION"
say "probe_ok=$PROBE_OK"
say "probe_error=$PROBE_ERROR"
say "netns_impl=$NS_TOOL"
say "netns_unshare_rc=$NS_RC"
say "netns_ifaces=$NS_IFACES"
say "netns_only_lo=$ONLY_LO"
say "netns_lo_up=$NS_LO_UP"
say "netns_routes=$NS_ROUTES"
say "netns_local_tcp=$NS_LOCAL_TCP"
say "netns_loopback_payload=$NS_PAYLOAD"
say "netns_external_tcp_1_1_1_1_443=$NS_EXT_TCP"
say "netns_external_dns_example_com=$NS_EXT_DNS"
say "root_ifaces=$ROOT_IFACES"
say "root_dhcp=$ROOT_DHCP"
say "root_external_tcp_1_1_1_1_443=$ROOT_TCP"
say "root_external_dns_example_com=$ROOT_DNS"
say "root_comparison_available=1"
if [ "$ROOT_TCP" -eq 1 ] || [ "$ROOT_DNS" -eq 1 ]; then
  say "root_external_connectivity=1"
else
  say "root_external_connectivity=0"
fi
say "QAT_NETNS_PROBE_END"

if [ "$PROBE_OK" -eq 1 ]; then
  exit 0
fi
exit 1
