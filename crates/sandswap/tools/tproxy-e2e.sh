#!/usr/bin/env bash
# Privileged TPROXY end-to-end test for the Sandswap egress runtime.
#
# Creates isolated network namespaces:
#   cli (source identity fd00:5341:4e01:1:1b2c:3d4e:abcd:ef01)
#     -> gw (egress gateway with nftables TPROXY rules)
#     -> srv (origin at 2001:db8::2, TCP HTTP + UDP echo)
# and runs sandswap-policyd + the standalone egress runtime inside gw.
#
# Requires: root, iproute2, nftables, python3, curl, and pre-built binaries:
#   cargo build -p sandswap --example egress-server
#   cargo build -p sandswap-policyd
set -euo pipefail

if [[ $(id -u) -ne 0 ]]; then
	echo "must run as root (needs CAP_NET_ADMIN)" >&2
	exit 1
fi

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)
BIN_DIR=${BIN_DIR:-"$ROOT/target/debug"}
EGRESS_BIN="$BIN_DIR/examples/egress-server"
POLICYD_BIN="$BIN_DIR/sandswap-policyd"
for bin in "$EGRESS_BIN" "$POLICYD_BIN"; do
	if [[ ! -x "$bin" ]]; then
		echo "missing binary $bin; run cargo build first" >&2
		exit 1
	fi
done

NS_CLI=sandswap-e2e-cli
NS_GW=sandswap-e2e-gw
NS_SRV=sandswap-e2e-srv
TMP=$(mktemp -d /tmp/sandswap-tproxy.XXXXXX)
PIDS=()

cleanup() {
	for pid in "${PIDS[@]:-}"; do
		kill "$pid" 2>/dev/null || true
	done
	ip netns del "$NS_CLI" 2>/dev/null || true
	ip netns del "$NS_GW" 2>/dev/null || true
	ip netns del "$NS_SRV" 2>/dev/null || true
	rm -rf "$TMP"
}
trap cleanup EXIT

for ns in "$NS_CLI" "$NS_GW" "$NS_SRV"; do
	ip netns del "$ns" 2>/dev/null || true
	ip netns add "$ns"
done

ip link add veth-cli type veth peer name veth-cli-gw
ip link set veth-cli netns "$NS_CLI"
ip link set veth-cli-gw netns "$NS_GW"
ip link add veth-gw-srv type veth peer name veth-srv
ip link set veth-gw-srv netns "$NS_GW"
ip link set veth-srv netns "$NS_SRV"

ip -n "$NS_CLI" link set lo up
ip -n "$NS_CLI" link set veth-cli up
ip -n "$NS_CLI" addr add fd00:5341:4e01:1:1b2c:3d4e:abcd:ef01/64 dev veth-cli nodad
ip -n "$NS_CLI" -6 route add default via fd00:5341:4e01:1::2 dev veth-cli

ip -n "$NS_GW" link set lo up
ip -n "$NS_GW" link set veth-cli-gw up
ip -n "$NS_GW" link set veth-gw-srv up
ip -n "$NS_GW" addr add fd00:5341:4e01:1::2/64 dev veth-cli-gw nodad
ip -n "$NS_GW" addr add fd00:5341:4e01:2::2/64 dev veth-gw-srv nodad
ip -n "$NS_GW" -6 route add 2001:db8::/32 via fd00:5341:4e01:2::3 dev veth-gw-srv

ip -n "$NS_SRV" link set lo up
ip -n "$NS_SRV" link set veth-srv up
ip -n "$NS_SRV" addr add fd00:5341:4e01:2::3/64 dev veth-srv nodad
ip -n "$NS_SRV" addr add 2001:db8::2/128 dev lo nodad
ip -n "$NS_SRV" -6 route add default via fd00:5341:4e01:2::2 dev veth-srv

ip netns exec "$NS_GW" sysctl -qw net.ipv6.conf.all.forwarding=1
sleep 0.3

# Origin: TCP HTTP on 2001:db8::2:8080 and UDP echo on 2001:db8::2:5353.
ip netns exec "$NS_SRV" python3 -m http.server 8080 --bind 2001:db8::2 >"$TMP/http.log" 2>&1 &
PIDS+=($!)
ip netns exec "$NS_SRV" python3 -c '
import socket
s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
s.bind(("2001:db8::2", 5353))
while True:
    data, addr = s.recvfrom(65535)
    s.sendto(b"echo:" + data, addr)
' >"$TMP/udp.log" 2>&1 &
PIDS+=($!)

cat >"$TMP/policy.yaml" <<'YAML'
default:
  policyId: default-deny
  rules: []
selectors:
  - agentId: agent-1b2c3d4e
    policy:
      policyId: e2e-agent
      ttlSeconds: 30
      rules:
        - id: allow-http
          action: allow
          protocols: [tcp]
          ports: [8080]
          destinationCidrs: ["2001:db8::2/128"]
        - id: allow-udp
          action: allow
          protocols: [udp]
          ports: [5353]
          destinationCidrs: ["2001:db8::2/128"]
YAML

cat >"$TMP/egress.json" <<'JSON'
{
  "deployments": [
    {"name": "e2e", "prefix": "fd00:5341:4e01::/48", "iidTemplate": "agent:32,sandfs:32"}
  ],
  "egress": {
    "tcpPort": 15080,
    "udpPort": 15081,
    "metricsPort": 15090,
    "policy": {"url": "http://127.0.0.1:18080"}
  }
}
JSON

ip netns exec "$NS_GW" "$POLICYD_BIN" --config "$TMP/policy.yaml" --listen 127.0.0.1:18080 >"$TMP/policyd.log" 2>&1 &
PIDS+=($!)
sleep 0.3
ip netns exec "$NS_GW" "$EGRESS_BIN" "$TMP/egress.json" >"$TMP/egress.log" 2>&1 &
PIDS+=($!)
sleep 0.5

# TPROXY rules in gw namespace.
ip -n "$NS_GW" -6 rule add fwmark 0x1 lookup 100
ip -n "$NS_GW" -6 route add local ::/0 dev lo table 100
ip netns exec "$NS_GW" nft add table inet sandswap_e2e
ip netns exec "$NS_GW" nft 'add chain inet sandswap_e2e prerouting { type filter hook prerouting priority mangle; policy accept; }'
ip netns exec "$NS_GW" nft 'add chain inet sandswap_e2e forward { type filter hook forward priority filter; policy accept; }'
ip netns exec "$NS_GW" nft 'add rule inet sandswap_e2e prerouting ip6 saddr fd00:5341:4e01::/48 meta l4proto tcp meta mark set 0x1 tproxy ip6 to :15080 accept'
ip netns exec "$NS_GW" nft 'add rule inet sandswap_e2e prerouting ip6 saddr fd00:5341:4e01::/48 meta l4proto udp meta mark set 0x1 tproxy ip6 to :15081 accept'
ip netns exec "$NS_GW" nft 'add rule inet sandswap_e2e forward ip6 saddr fd00:5341:4e01::/48 drop'

echo "== TCP allowed (identity -> 2001:db8::2:8080) =="
code=$(ip netns exec "$NS_CLI" curl -6 -sS --noproxy '*' -m 5 -o "$TMP/body" -w '%{http_code}' 'http://[2001:db8::2]:8080/' || true)
if [[ "$code" != "200" ]]; then
	echo "TCP allow test failed: HTTP code $code" >&2
	cat "$TMP/egress.log" "$TMP/policyd.log" "$TMP/http.log" >&2 || true
	exit 1
fi
echo "TCP allow OK (HTTP $code)"

echo "== TCP denied destination =="
if ip netns exec "$NS_CLI" curl -6 -sS --noproxy '*' -m 2 -o /dev/null 'http://[2001:db8::9]:8080/' 2>/dev/null; then
	echo "TCP deny test failed: unexpected response" >&2
	exit 1
fi
echo "TCP deny OK"

echo "== UDP allowed (identity -> 2001:db8::2:5353) =="
udp=$(ip netns exec "$NS_CLI" python3 -c '
import socket
s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
s.bind(("fd00:5341:4e01:1:1b2c:3d4e:abcd:ef01", 0))
s.settimeout(4)
s.sendto(b"hi", ("2001:db8::2", 5353))
print(s.recvfrom(100)[0].decode())
')
if [[ "$udp" != "echo:hi" ]]; then
	echo "UDP allow test failed: got '$udp'" >&2
	cat "$TMP/egress.log" "$TMP/policyd.log" "$TMP/udp.log" >&2 || true
	exit 1
fi
echo "UDP allow OK ($udp)"

echo "== metrics =="
metrics=$(ip netns exec "$NS_GW" curl -6 -sS -m 3 'http://[::1]:15090/metrics' || true)
if ! grep -q 'sandswap_egress_tcp_allowed_total 1' <<<"$metrics"; then
	echo "metrics test failed:" >&2
	echo "$metrics" >&2
	cat "$TMP/egress.log" >&2 || true
	exit 1
fi
echo "metrics OK"

echo "TPROXY e2e passed"
