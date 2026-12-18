#!/bin/bash
# End-to-end test of multi-user mode and per-user routing over real raw
# packets. Needs root, iproute2, iptables, wireguard-tools, python3, curl,
# iperf3, and an xray binary ($XRAY, used as an independent SOCKS5/HTTP proxy).
#
#   pqc (paqet clients) 10.77.0.1 ══ 10.77.0.2 pqs (paqet server)
#   pqs 10.88.0.2 ══ 10.88.0.1 inet                 direct exit: inet sees 10.88.0.2
#   pqs 10.55.0.2 ══ 10.55.0.1 vpn   (WireGuard underlay)
#   pqs wgp 10.66.0.2 ~~WireGuard~~ 10.66.0.1 vpn, NAT out 10.99.0.2 ══ 10.99.0.1 inet
#                                                   "Proton" exit: inet sees 10.99.0.2
#   inet: 10.200.0.1 — HTTP :8080 and UDP :9053 report the source IP they see
#
# Usage: PAQET=/path/paqet XRAY=/path/xray bash multiuser.sh
set -uo pipefail
PAQET=${PAQET:-/root/pqmu/paqet}
XRAY=${XRAY:-/root/pqmu/xray}
W=${W:-/root/pqmu/e2e}
PORT=9999
E=$(cd "$(dirname "$0")" && pwd)
pass=0 fail=0
ok() { echo "  PASS $*"; pass=$((pass + 1)); }
bad() { echo "  FAIL $*"; fail=$((fail + 1)); }
expect() { # name got want
  if [ "$2" = "$3" ]; then ok "$1 ($2)"; else bad "$1: got '$2', want '$3'"; fi
}
nsx() { ip netns exec "$@"; }

cleanup() {
  for p in $(cat "$W"/*.pid 2>/dev/null); do kill "$p" 2>/dev/null; done
  sleep 0.3
  for n in pqc pqs inet vpn; do ip netns del $n 2>/dev/null; done
  rm -rf /etc/netns/pqs
}
trap cleanup EXIT
cleanup
rm -rf "$W" && mkdir -p "$W"

# ---- network ----
for n in pqc pqs inet vpn; do ip netns add $n; ip -n $n link set lo up; done
link() { # ns1 dev1 addr1 ns2 dev2 addr2
  ip link add "$2" netns "$1" type veth peer name "$5" netns "$4"
  ip -n "$1" addr add "$3" dev "$2"; ip -n "$4" addr add "$6" dev "$5"
  ip -n "$1" link set "$2" up; ip -n "$4" link set "$5" up
}
link pqc vc 10.77.0.1/24 pqs vs 10.77.0.2/24
link pqs sn 10.88.0.2/24 inet ns 10.88.0.1/24
link pqs sv 10.55.0.2/24 vpn vv 10.55.0.1/24
link vpn vn 10.99.0.2/24 inet ni 10.99.0.1/24
ip -n inet addr add 10.200.0.1/32 dev lo
ip -n pqs route add default via 10.88.0.1
ip -n vpn route add default via 10.99.0.1
nsx vpn sysctl -qw net.ipv4.ip_forward=1
nsx vpn iptables -t nat -A POSTROUTING -o vn -j MASQUERADE

# WireGuard like Proton's config with Table = off: no routes, nothing
# uses it unless bound to it or marked into table 50.
wg genkey >"$W/k1"; wg pubkey <"$W/k1" >"$W/p1"
wg genkey >"$W/k2"; wg pubkey <"$W/k2" >"$W/p2"
ip -n pqs link add wgp type wireguard
nsx pqs wg set wgp private-key "$W/k1" peer "$(cat "$W/p2")" endpoint 10.55.0.1:51820 allowed-ips 0.0.0.0/0
ip -n pqs addr add 10.66.0.2/32 dev wgp; ip -n pqs link set wgp up
ip -n vpn link add wgv type wireguard
nsx vpn wg set wgv private-key "$W/k2" listen-port 51820 peer "$(cat "$W/p1")" allowed-ips 10.66.0.2/32
ip -n vpn addr add 10.66.0.1/32 dev wgv; ip -n vpn link set wgv up
ip -n vpn route add 10.66.0.2/32 dev wgv
ip -n pqs rule add fwmark 0x50 table 50
ip -n pqs route add default dev wgp table 50

# paqet firewall rules (README)
nsx pqs iptables -t raw -A PREROUTING -p tcp --dport $PORT -j NOTRACK
nsx pqs iptables -t raw -A OUTPUT -p tcp --sport $PORT -j NOTRACK
nsx pqs iptables -t mangle -A OUTPUT -p tcp --sport $PORT --tcp-flags RST RST -j DROP
nsx pqc iptables -t raw -A PREROUTING -p tcp --sport $PORT -j NOTRACK
nsx pqc iptables -t raw -A OUTPUT -p tcp --dport $PORT -j NOTRACK
nsx pqc iptables -t mangle -A OUTPUT -p tcp --dport $PORT --tcp-flags RST RST -j DROP

mkdir -p /etc/netns/pqs
printf '127.0.0.1 localhost\n10.200.0.1 target.test direct.test\n' >/etc/netns/pqs/hosts

# ---- targets ----
ip netns exec inet python3 "$E/whoami_server.py" 10.200.0.1 8080 9053 >"$W/target.log" 2>&1 &
echo $! >>"$W/srv.pid"

cat >"$W/xray.json" <<EOF
{"log": {"loglevel": "warning", "access": "$W/xray-access.log"},
 "inbounds": [
  {"tag": "socks-in", "listen": "127.0.0.1", "port": 10808, "protocol": "socks",
   "settings": {"auth": "password", "udp": true, "ip": "127.0.0.1",
                "accounts": [{"user": "nima", "pass": "pw-nima"}]}},
  {"tag": "http-in", "listen": "127.0.0.1", "port": 10809, "protocol": "http",
   "settings": {"accounts": [{"user": "omid", "pass": "pw-omid"}]}}],
 "outbounds": [{"tag": "out", "protocol": "freedom"}]}
EOF
ip netns exec pqs "$XRAY" run -c "$W/xray.json" >"$W/xray.log" 2>&1 &
echo $! >>"$W/srv.pid"

smac=$(ip -n pqs -j link show vs | python3 -c 'import json,sys;print(json.load(sys.stdin)[0]["address"])')
cmac=$(ip -n pqc -j link show vc | python3 -c 'import json,sys;print(json.load(sys.stdin)[0]["address"])')

write_access() { # users-yaml
  cat >"$W/access.yaml" <<EOF
users:
$1
outbounds:
  - {name: proton, type: direct, interface: wgp}
  - {name: protonmark, type: direct, mark: 0x50}
  - {name: xray, type: socks5, addr: "127.0.0.1:10808", username: "{user}", password: "pw-{user}"}
  - {name: xhttp, type: http, addr: "127.0.0.1:10809", username: "{user}", password: "pw-{user}"}
rules:
  - {port: 25, outbound: block}
  - {users: [reza], domain: [direct.test], outbound: direct}
  - {users: [omid], port: 8081, redirect: ":8080"}
EOF
}
USERS_A='  - {name: ali, outbound: direct}
  - {name: reza, key: reza-key, outbound: proton}
  - {name: sara, key: sara-key, outbound: protonmark}
  - {name: nima, key: nima-key, outbound: xray}
  - {name: omid, key: omid-key, outbound: xhttp}'
write_access "$USERS_A"

server_cfg() { # access_file line or empty
  cat <<EOF
role: server
log:
  level: info
  stats_interval: 2
listen:
  addr: ":$PORT"
network:
  interface: vs
  ipv4:
    addr: "10.77.0.2:$PORT"
    router_mac: "$cmac"
transport:
  protocol: kcp
  kcp:
    mode: fast
    block: aes-128-gcm
    key: owner-key
$1
EOF
}
server_cfg "access_file: $W/access.yaml" >"$W/server.yaml"

client_cfg() { # socks-port key [block]
  cat <<EOF
role: client
log:
  level: warn
socks5:
  - listen: "127.0.0.1:$1"
network:
  interface: vc
  ipv4:
    addr: "10.77.0.1:0"
    router_mac: "$smac"
server:
  addr: "10.77.0.2:$PORT"
transport:
  protocol: kcp
  conn: 1
  kcp:
    mode: fast
    block: ${3:-aes-128-gcm}
    key: $2
EOF
}
start_client() { # name port key
  client_cfg "$2" "$3" >"$W/c-$1.yaml"
  ip netns exec pqc "$PAQET" run -c "$W/c-$1.yaml" >"$W/c-$1.log" 2>&1 &
  echo $! >"$W/c-$1.pid"
}
start_server() {
  ip netns exec pqs "$PAQET" run -c "$W/server.yaml" >>"$W/server.log" 2>&1 &
  echo $! >"$W/server.pid"
  sleep 1
}

curl_ip() { # socks-port [host:port]
  nsx pqc curl -s --max-time 6 --socks5-hostname "127.0.0.1:$1" "http://${2:-target.test:8080}/" 2>/dev/null
}
udp_ip() { # socks-port
  nsx pqc python3 "$E/socks_udp.py" 127.0.0.1 "$1" 10.200.0.1 9053 2>/dev/null
}

echo "== start"
start_server
start_client ali 1081 owner-key
start_client reza 1082 reza-key
start_client sara 1083 sara-key
start_client nima 1084 nima-key
start_client omid 1085 omid-key
start_client eve 1086 wrong-key
sleep 3

echo "== users and their exits (inet sees the source address)"
expect "ali (main key) exits directly" "$(curl_ip 1081)" "10.88.0.2"
expect "reza exits through WireGuard (interface)" "$(curl_ip 1082)" "10.99.0.2"
expect "sara exits through WireGuard (fwmark table)" "$(curl_ip 1083)" "10.99.0.2"
expect "nima exits through xray SOCKS5" "$(curl_ip 1084)" "10.88.0.2"
# xray only accepts nima:pw-nima, so a logged socks-in connection proves the
# "{user}" credentials were sent.
grep -q "accepted tcp:target.test:8080 \[socks-in" "$W/xray-access.log" &&
  ok "xray accepted nima's credentials (socks-in)" || bad "xray did not log nima's connection: $(tail -3 "$W/xray-access.log")"
expect "omid exits through xray HTTP CONNECT" "$(curl_ip 1085)" "10.88.0.2"
grep -q "accepted //target.test:8080 \[http-in" "$W/xray-access.log" && ok "xray accepted omid's credentials (http-in)" || bad "xray did not log omid"
expect "wrong key gets nothing" "$(curl_ip 1086)" ""
grep -q "accepted new connection from 10.77.0.1:[0-9]* \[ali\]" "$W/server.log" && ok "server logs the user" || bad "no user in server log"

echo "== rules"
expect "reza: domain rule direct.test -> direct" "$(curl_ip 1082 direct.test:8080)" "10.88.0.2"
expect "sara: no domain rule for her" "$(curl_ip 1083 direct.test:8080)" "10.99.0.2"
expect "omid: redirect :8081 -> :8080" "$(curl_ip 1085 target.test:8081)" "10.88.0.2"
expect "ali: port 25 blocked" "$(curl_ip 1081 target.test:25)" ""
grep -q "blocked by outbound block" "$W/server.log" && ok "block logged" || bad "block not logged"

echo "== UDP"
expect "ali UDP direct" "$(udp_ip 1081)" "10.88.0.2"
expect "reza UDP through WireGuard" "$(udp_ip 1082)" "10.99.0.2"
expect "sara UDP through fwmark" "$(udp_ip 1083)" "10.99.0.2"
expect "nima UDP through xray SOCKS5 UDP" "$(udp_ip 1084)" "10.88.0.2"
expect "omid UDP via HTTP proxy is refused" "$(udp_ip 1085)" ""

echo "== bulk transfer per user (8 MiB each, all at once)"
bulk=()
for u in ali:1081 reza:1082 sara:1083 nima:1084 omid:1085; do
  (n=$(nsx pqc curl -s --max-time 30 --socks5-hostname "127.0.0.1:${u#*:}" "http://target.test:8080/bytes/8388608" | wc -c)
   echo "${u%%:*} $n" >"$W/bulk-${u%%:*}") &
  bulk+=($!)
done
wait "${bulk[@]}"
for u in ali reza sara nima omid; do expect "$u got 8 MiB" "$(cut -d' ' -f2 "$W/bulk-$u")" "8388608"; done
sleep 2.5
grep -q "users .*ali\[sessions=1" "$W/server.log" && ok "per-user stats logged" || bad "no per-user stats line"

echo "== live reload (SIGHUP): remove sara, add kian, move reza to direct"
# A slow download on ali's session must survive the reload.
(nsx pqc curl -s --max-time 40 --limit-rate 1M --socks5-hostname 127.0.0.1:1081 "http://target.test:8080/bytes/6291456" | wc -c >"$W/slow-ali") &
slow=$!
sleep 1
write_access '  - {name: ali, outbound: direct}
  - {name: reza, key: reza-key, outbound: direct}
  - {name: nima, key: nima-key, outbound: xray}
  - {name: omid, key: omid-key, outbound: xhttp}
  - {name: kian, key: kian-key, outbound: proton}'
kill -HUP "$(cat "$W/server.pid")"
sleep 1
grep -q "configuration reloaded" "$W/server.log" && ok "reload logged" || bad "reload not logged"
grep -q "reload closed 1 sessions" "$W/server.log" && ok "exactly sara's session closed" || bad "unexpected sessions closed: $(grep 'reload closed' "$W/server.log")"
start_client kian 1087 kian-key
sleep 2
expect "kian (added live) exits through WireGuard" "$(curl_ip 1087)" "10.99.0.2"
expect "reza now routed direct" "$(curl_ip 1082)" "10.88.0.2"
expect "sara (removed) is cut off" "$(curl_ip 1083)" ""
wait $slow
expect "ali's download kept going through the reload" "$(tr -d ' ' <"$W/slow-ali")" "6291456"
pid=$(cat "$W/server.pid")
kill -0 "$pid" 2>/dev/null && ok "server still running" || bad "server died"

echo "== invalid reload keeps the running config"
cp "$W/access.yaml" "$W/access.good"
python3 - "$W/access.yaml" <<'PY'
import sys
p=sys.argv[1]; s=open(p).read()
s=s.replace("outbounds:\n", "  - {name: broken, key: b, outbound: nope}\noutbounds:\n",1)
open(p,"w").write(s)
PY
kill -HUP "$pid"; sleep 1
grep -q "reload failed, keeping the running configuration" "$W/server.log" && ok "bad reload rejected" || bad "bad reload not reported"
expect "kian still works after the bad reload" "$(curl_ip 1087)" "10.99.0.2"
cp "$W/access.good" "$W/access.yaml"

echo "== throughput: single-key vs multi-user mode (iperf3 through a port forward)"
for p in $(cat "$W"/c-*.pid); do kill "$p" 2>/dev/null; done
kill "$pid"; sleep 1
fwd_client() { # key
  cat <<EOF
role: client
log:
  level: warn
forward:
  - listen: "127.0.0.1:5201"
    target: "127.0.0.1:5201"
    protocol: tcp
network:
  interface: vc
  ipv4:
    addr: "10.77.0.1:0"
    router_mac: "$smac"
server:
  addr: "10.77.0.2:$PORT"
transport:
  protocol: kcp
  conn: 1
  kcp:
    mode: fast
    block: aes-128-gcm
    key: $1
EOF
}
fwd_client owner-key >"$W/c-fwd.yaml"
iperf_run() { # label
  ip netns exec pqs "$PAQET" run -c "$W/server.yaml" >>"$W/server-$1.log" 2>&1 &
  local sp=$!
  sleep 1
  ip netns exec pqc "$PAQET" run -c "$W/c-fwd.yaml" >"$W/c-fwd-$1.log" 2>&1 &
  local cp=$!
  sleep 2
  local r=() d j cpu0 cpu1 bytes=0
  ip netns exec pqs iperf3 -s -B 127.0.0.1 -p 5201 >"$W/iperf-$1.log" 2>&1 &
  local ip3=$!
  sleep 0.5
  cpu0=$(awk '{print $14+$15}' /proc/$sp/stat)
  for dir in "" "-R"; do
    sleep 1
    j=$(nsx pqc iperf3 -c 127.0.0.1 -p 5201 -t 8 $dir -J 2>/dev/null)
    d=$(python3 -c 'import json,sys;print(round(json.loads(sys.argv[1])["end"]["sum_received"]["bits_per_second"]/1e6))' "$j" 2>/dev/null)
    bytes=$((bytes + $(python3 -c 'import json,sys;print(json.loads(sys.argv[1])["end"]["sum_received"]["bytes"])' "$j" 2>/dev/null || echo 0)))
    r+=("${d:-0}")
  done
  cpu1=$(awk '{print $14+$15}' /proc/$sp/stat)
  kill $cp $sp $ip3; wait $cp $sp $ip3 2>/dev/null
  local spg
  spg=$(awk -v t=$((cpu1 - cpu0)) -v hz="$(getconf CLK_TCK)" -v b=$bytes 'BEGIN { if (b > 0) printf "%.2f", t / hz / (b / 1e9); else print "n/a" }')
  echo "  $1: upload ${r[0]} Mbit/s, download ${r[1]} Mbit/s, server CPU ${spg} s/GB"
  echo "${r[0]} ${r[1]}" >>"$W/tp-$1"
}
for round in $(seq "${ROUNDS:-3}"); do
  server_cfg "" >"$W/server.yaml"
  iperf_run single-key
  server_cfg "access_file: $W/access.yaml" >"$W/server.yaml"
  iperf_run multi-user
done
if awk '$1 == 0 || $2 == 0 { bad = 1 } END { exit bad }' "$W/tp-multi-user"; then
  ok "multi-user mode carries bulk traffic both ways"
else
  bad "a multi-user iperf run failed"
fi

echo
echo "passed $pass, failed $fail   (logs in $W)"
[ "$fail" -eq 0 ]
