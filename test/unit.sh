#!/bin/sh
# Unit tests for rootfs/usr/local/lib/sebas-relay/lib.sh. POSIX sh; CI runs them
# under dash on the runner and under BusyBox ash inside the built image.
#   sh test/unit.sh [path/to/lib.sh]
# Checks are strings that `ok` evaluates, and the SR_* settings are read by
# sr_render_config, so:
# shellcheck disable=SC2016,SC2034
set -u
export LC_ALL=C

here=$(cd "$(dirname "$0")" && pwd)
lib=${1:-$here/../rootfs/usr/local/lib/sebas-relay/lib.sh}
# shellcheck source=rootfs/usr/local/lib/sebas-relay/lib.sh
. "$lib"

failures=0
checks=0

expect() {
    checks=$((checks + 1))
    if [ "$2" != "$3" ]; then
        failures=$((failures + 1))
        printf 'FAIL %s\n  expected: [%s]\n  actual:   [%s]\n' "$1" "$3" "$2"
    fi
}

ok() {
    checks=$((checks + 1))
    if ! eval "$2"; then
        failures=$((failures + 1))
        printf 'FAIL %s\n' "$1"
    fi
}

base64url_decode() {
    data=$(printf '%s' "$1" | tr -- '-_' '+/')
    case $((${#data} % 4)) in
        2) data="$data==" ;;
        3) data="$data=" ;;
    esac
    printf '%s' "$data" | base64 -d
}

# --- Secrets ---------------------------------------------------------------------
expect "short secret" "$(sr_secret_problem 'abcdefghij0123456789')" "it is shorter than 32 characters"
long=$(printf '%0300d' 0)
expect "long secret" "$(sr_secret_problem "$long")" "it is longer than 256 characters"
expect "secret with a space" "$(sr_secret_problem 'abcdefghij 0123456789ABCDEFGHIJKLMNOP')" \
    "it may only contain printable ASCII characters without spaces"
expect "placeholder secret" "$(sr_secret_problem 'xxchange_me0123456789ABCDEFGHIJKLMNOP')" \
    "it still contains the CHANGE_ME placeholder"
expect "repetitive secret" "$(sr_secret_problem 'abcdeabcdeabcdeabcdeabcdeabcdeabcde')" \
    "it has fewer than 10 different characters"
expect "good secret" "$(sr_secret_problem 'Zx8-q3Lr_Vt0mPa9Kd2sWb7Hy1Nf4Ec6G')" ""
expect "secret with quotes" "$(sr_secret_problem 'Zx8-q3Lr"Vt0mPa9Kd2s\Wb7Hy1Nf4Ec6G')" ""
first=$(sr_generate_secret)
second=$(sr_generate_secret)
expect "generated length" "${#first}" "43"
expect "generated secret passes" "$(sr_secret_problem "$first")" ""
ok "generated secrets differ" '[ "$first" != "$second" ]'
ok "generated secret is base64url" 'case $first in *[!A-Za-z0-9_-]*) false ;; *) true ;; esac'

# --- Addresses -------------------------------------------------------------------
for good in 1.2.3.4 0.0.0.0 255.255.255.255 192.168.1.20; do
    ok "ipv4 $good" "sr_is_ipv4 $good"
done
for bad in '' 1.2.3 1.2.3.4.5 256.1.1.1 1..2.3 a.b.c.d 1.2.3.4. .1.2.3 1234.1.1.1 ::1; do
    ok "not ipv4 [$bad]" "! sr_is_ipv4 '$bad'"
done
expect "kind 10/8" "$(sr_ipv4_kind 10.1.2.3)" private
expect "kind 172.31" "$(sr_ipv4_kind 172.31.255.255)" private
expect "kind 172.32" "$(sr_ipv4_kind 172.32.0.1)" ""
expect "kind 192.168" "$(sr_ipv4_kind 192.168.1.1)" private
expect "kind cgnat" "$(sr_ipv4_kind 100.64.0.1)" cgnat
expect "kind after cgnat" "$(sr_ipv4_kind 100.128.0.1)" ""
expect "kind loopback" "$(sr_ipv4_kind 127.0.0.1)" loopback
expect "kind link-local" "$(sr_ipv4_kind 169.254.169.254)" link-local
expect "kind unspecified" "$(sr_ipv4_kind 0.0.0.0)" unspecified
expect "kind multicast" "$(sr_ipv4_kind 224.0.0.1)" multicast
expect "kind broadcast" "$(sr_ipv4_kind 255.255.255.255)" reserved
expect "kind public" "$(sr_ipv4_kind 8.8.8.8)" ""
expect "kind documentation" "$(sr_ipv4_kind 198.51.100.7)" ""

# --- Ports and names ---------------------------------------------------------------
expect "port ok" "$(sr_port_problem 3478)" ""
expect "port text" "$(sr_port_problem 34a)" "it is not a number"
expect "port zero" "$(sr_port_problem 0)" "it is not between 1 and 65535"
expect "port too big" "$(sr_port_problem 65536)" "it is not between 1 and 65535"
expect "range ok" "$(sr_port_range_problem 49152-49251)" ""
expect "range form" "$(sr_port_range_problem 49152)" "it is not written as first-last, for example 49152-49251"
expect "range low" "$(sr_port_range_problem 80-90)" "it starts below 1024"
expect "range order" "$(sr_port_range_problem 50000-49000)" "its first port is after its last"
expect "range size" "$(sr_port_range_problem 1024-20000)" "it has more than 10000 ports"
expect "range text" "$(sr_port_range_problem 1x-2000)" "1x: it is not a number"
expect "hostname ok" "$(sr_hostname_problem relay.example.com)" ""
expect "hostname case" "$(sr_hostname_problem Relay.Example.COM)" ""
expect "hostname local" "$(sr_hostname_problem nas.local)" "it is a local name that devices outside your network can't look up"
expect "hostname home.arpa" "$(sr_hostname_problem relay.home.arpa)" "it is a local name that devices outside your network can't look up"
expect "hostname bare" "$(sr_hostname_problem relay)" "it needs a domain, for example relay.example.com"
expect "hostname chars" "$(sr_hostname_problem 'relay_1.example.com')" "it may only contain letters, digits, dots and hyphens"
expect "hostname dots" "$(sr_hostname_problem 'relay..example.com')" "it is not a valid DNS name"

# --- URLs and link code -------------------------------------------------------------
expect "urls without tls" "$(sr_relay_urls relay.example.com 3478 '' | tr '\n' ' ')" \
    "turn:relay.example.com:3478 turn:relay.example.com:3478?transport=tcp "
expect "urls with tls" "$(sr_relay_urls 203.0.113.9 3478 443 | tr '\n' ' ')" \
    "turn:203.0.113.9:3478 turns:203.0.113.9:443 turn:203.0.113.9:3478?transport=tcp "
code=$(sr_link_code 'Zx8-q3Lr"Vt0mPa9Kd2s\Wb7Hy1Nf4Ec6G' turn:relay.example.com:3478 turns:relay.example.com:443)
ok "link code prefix" 'case $code in sebas-relay:1:*) true ;; *) false ;; esac'
ok "link code is base64url" 'case ${code#sebas-relay:1:} in *[!A-Za-z0-9_-]*) false ;; *) true ;; esac'
expect "link code payload" "$(base64url_decode "${code#sebas-relay:1:}")" \
    '{"urls":["turn:relay.example.com:3478","turns:relay.example.com:443"],"secret":"Zx8-q3Lr\"Vt0mPa9Kd2s\\Wb7Hy1Nf4Ec6G"}'

# --- coturn configuration --------------------------------------------------------------
SR_PORT=3478 SR_LAN_IP=192.168.1.20 SR_PUBLIC_IP=203.0.113.9 SR_PORTS=49152-49251
SR_RUN_DIR=/run/sebas-relay SR_SECRET=secret-value-0123456789abcdefghij SR_REALM=relay.example.com
SR_MAX_SESSIONS=50 SR_TLS='' SR_TLS_PORT=5349 SR_CERT_FILE=/certs/c.pem SR_KEY_FILE=/certs/k.pem
SR_LOG=normal SR_METRICS=''
config=$(sr_render_config)
has() { printf '%s\n' "$config" | grep -qx -- "$1"; }
ok "config relay-ip" 'has relay-ip=192.168.1.20'
ok "config listening-ip" 'has listening-ip=192.168.1.20'
ok "config external-ip behind NAT" 'has external-ip=203.0.113.9/192.168.1.20'
ok "config relay range" 'has min-port=49152 && has max-port=49251'
ok "config secret" 'has "static-auth-secret=\"secret-value-0123456789abcdefghij\"" && has use-auth-secret'
ok "config hardening" 'has no-tcp-relay && has no-multicast-peers && has no-rfc5780 && has no-software-attribute && has fingerprint'
ok "config denies 10/8" 'has denied-peer-ip=10.0.0.0-10.255.255.255'
ok "config denies cgnat" 'has denied-peer-ip=100.64.0.0-100.127.255.255'
ok "config denies metadata" 'has denied-peer-ip=169.254.0.0-169.254.255.255'
ok "config denies ipv4-mapped" 'has "denied-peer-ip=::ffff:0.0.0.0-::ffff:255.255.255.255"'
ok "config denies own public" 'has denied-peer-ip=203.0.113.9'
ok "config denies own lan" 'has denied-peer-ip=192.168.1.20'
ok "config tls off" 'has no-tls'
ok "config no cli, dtls or allowed peers" '! printf "%s\n" "$config" | grep -Eq "^(cli|dtls|allowed-peer-ip|server-relay|allow-loopback-peers)"'
ok "config no range starting at ::" '! printf "%s\n" "$config" | grep -q "^denied-peer-ip=::-"'
ok "config quota" 'has total-quota=50 && has user-quota=8'
SR_PUBLIC_IP=192.168.1.20
config=$(sr_render_config)
ok "config without NAT has no external-ip" '! printf "%s\n" "$config" | grep -q "^external-ip="'
ok "config without NAT denies own address once" '[ "$(printf "%s\n" "$config" | grep -cx denied-peer-ip=192.168.1.20)" = 1 ]'
SR_TLS=1 SR_LOG=quiet SR_METRICS=127.0.0.1:9641
config=$(sr_render_config)
ok "config tls on" 'has tls-listening-port=5349 && has cert=/certs/c.pem && has pkey=/certs/k.pem && ! has no-tls'
ok "config quiet" 'has log-min-level=warning'
ok "config metrics" 'has prometheus && has prometheus-address=127.0.0.1 && has prometheus-port=9641'

# --- Other UDP services ---------------------------------------------------------------
proc=$(mktemp -d)
cat >"$proc/udp" <<'EOF'
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops
   1: 00000000:0035 00000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 1 2 0 0
   2: 1401A8C0:14E9 00000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 1 2 0 0
   3: 0100007F:0143 00000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 1 2 0 0
   4: 00000000:0D96 00000000:0000 07 00000000:00000000 00:00000000 00000000  3478        0 1 2 0 0
   5: 1401A8C0:C028 00000000:0000 07 00000000:00000000 00:00000000 00000000  3478        0 1 2 0 0
   6: 1501A8C0:0BB8 00000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 1 2 0 0
EOF
cat >"$proc/udp6" <<'EOF'
  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops
   1: 00000000000000000000000000000000:CA6C 00000000000000000000000000000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 1 2 0 0
   2: 00000000000000000000000001000000:0222 00000000000000000000000000000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 1 2 0 0
EOF
expect "other udp ports" "$(sr_other_udp_ports 192.168.1.20 3478 49152 49251 "$proc")" "53 5353 51820"
rm -rf "$proc"

echo "$checks checks, $failures failed"
[ "$failures" -eq 0 ]
