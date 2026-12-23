# shellcheck shell=sh
# Helpers for the sebas-relay entrypoint. POSIX sh: runs under BusyBox ash in
# the image and under dash in the unit tests. Functions print their result on
# stdout and return non-zero (with a reason on stdout for *_problem helpers)
# when the input is unusable.

# The private and reserved IPv4 ranges the relay never relays to, as coturn
# first-last ranges. Kept in step with Sebas's own-relay URL checks and Test
# relay probes. The detected public and LAN addresses are added at run time.
SR_DENIED_IPV4='0.0.0.0-0.255.255.255
10.0.0.0-10.255.255.255
100.64.0.0-100.127.255.255
127.0.0.0-127.255.255.255
169.254.0.0-169.254.255.255
172.16.0.0-172.31.255.255
192.0.0.0-192.0.0.255
192.0.2.0-192.0.2.255
192.88.99.0-192.88.99.255
192.168.0.0-192.168.255.255
198.18.0.0-198.19.255.255
198.51.100.0-198.51.100.255
203.0.113.0-203.0.113.255
224.0.0.0-239.255.255.255
240.0.0.0-255.255.255.255'

# IPv6 ranges. Relaying is IPv4-only (relay-ip is IPv4), so these are defence
# in depth. Never start a range at "::": coturn reads that as "any address"
# and would refuse every IPv4 peer.
SR_DENIED_IPV6='::1
::ffff:0.0.0.0-::ffff:255.255.255.255
64:ff9b::-64:ff9b::ffff:ffff
64:ff9b:1::-64:ff9b:1:ffff:ffff:ffff:ffff:ffff
100::-100::ffff:ffff:ffff:ffff
2001::-2001:1ff:ffff:ffff:ffff:ffff:ffff:ffff
2001:db8::-2001:db8:ffff:ffff:ffff:ffff:ffff:ffff
2002::-2002:ffff:ffff:ffff:ffff:ffff:ffff:ffff
3fff::-3fff:fff:ffff:ffff:ffff:ffff:ffff:ffff
5f00::-5f00:ffff:ffff:ffff:ffff:ffff:ffff:ffff
fc00::-fdff:ffff:ffff:ffff:ffff:ffff:ffff:ffff
fe80::-feff:ffff:ffff:ffff:ffff:ffff:ffff:ffff
ff00::-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff'

SR_LINK_PREFIX='sebas-relay:1:'

# Prints why a shared secret is unusable, or nothing when it is fine. The rule
# matches Sebas's RelaySecretSchema: 32-256 printable ASCII characters without
# spaces, at least 10 different ones, and no CHANGE_ME placeholder.
sr_secret_problem() {
    secret=$1
    length=${#secret}
    if [ "$length" -lt 32 ]; then
        echo "it is shorter than 32 characters"
        return
    fi
    if [ "$length" -gt 256 ]; then
        echo "it is longer than 256 characters"
        return
    fi
    case $secret in
        *[!!-~]*)
            echo "it may only contain printable ASCII characters without spaces"
            return
            ;;
    esac
    upper=$(printf '%s' "$secret" | tr '[:lower:]' '[:upper:]')
    case $upper in
        *CHANGE_ME*)
            echo "it still contains the CHANGE_ME placeholder"
            return
            ;;
    esac
    distinct=$(printf '%s' "$secret" | fold -w1 | sort -u | wc -l | tr -d ' ')
    if [ "$distinct" -lt 10 ]; then
        echo "it has fewer than 10 different characters"
    fi
}

# A new secret: 32 random bytes as base64url (43 characters).
sr_generate_secret() {
    head -c 32 /dev/urandom | base64 | tr '+/' '-_' | tr -d '=\n'
}

# Succeeds when $1 is a dotted-quad IPv4 address.
sr_is_ipv4() {
    case $1 in
        *[!0-9.]* | .* | *. | *..*) return 1 ;;
    esac
    old_ifs=$IFS
    IFS=.
    # shellcheck disable=SC2086 # split on dots on purpose
    set -- $1
    IFS=$old_ifs
    [ $# -eq 4 ] || return 1
    for octet in "$@"; do
        [ ${#octet} -le 3 ] || return 1
        [ "$octet" -le 255 ] || return 1
    done
}

# The IPv4 address as one integer, for range checks.
sr_ipv4_number() {
    old_ifs=$IFS
    IFS=.
    # shellcheck disable=SC2086 # split on dots on purpose
    set -- $1
    IFS=$old_ifs
    echo $(( ($1 << 24) + ($2 << 16) + ($3 << 8) + $4 ))
}

# Prints the kind of a non-public IPv4 address (private, cgnat, loopback,
# link-local, unspecified, multicast or reserved); prints nothing for an
# address the internet can reach. Documentation ranges count as public here:
# they never appear on real networks and the tests use them.
sr_ipv4_kind() {
    n=$(sr_ipv4_number "$1")
    in_range() { [ "$n" -ge "$(sr_ipv4_number "$1")" ] && [ "$n" -le "$(sr_ipv4_number "$2")" ]; }
    if in_range 0.0.0.0 0.255.255.255; then echo unspecified
    elif in_range 10.0.0.0 10.255.255.255; then echo private
    elif in_range 100.64.0.0 100.127.255.255; then echo cgnat
    elif in_range 127.0.0.0 127.255.255.255; then echo loopback
    elif in_range 169.254.0.0 169.254.255.255; then echo link-local
    elif in_range 172.16.0.0 172.31.255.255; then echo private
    elif in_range 192.168.0.0 192.168.255.255; then echo private
    elif in_range 224.0.0.0 239.255.255.255; then echo multicast
    elif in_range 240.0.0.0 255.255.255.255; then echo reserved
    fi
}

# Prints why a TCP/UDP port is unusable, or nothing.
sr_port_problem() {
    case $1 in
        '' | *[!0-9]*) echo "it is not a number"; return ;;
    esac
    if [ "${#1}" -gt 5 ] || [ "$1" -lt 1 ] || [ "$1" -gt 65535 ]; then
        echo "it is not between 1 and 65535"
    fi
}

# Prints why a relay port range "first-last" is unusable, or nothing.
sr_port_range_problem() {
    case $1 in
        *-*) ;;
        *) echo "it is not written as first-last, for example 49152-49251"; return ;;
    esac
    first=${1%%-*}
    last=${1#*-}
    for port in "$first" "$last"; do
        problem=$(sr_port_problem "$port")
        if [ -n "$problem" ]; then
            echo "$port: $problem"
            return
        fi
    done
    if [ "$first" -lt 1024 ]; then
        echo "it starts below 1024"
    elif [ "$first" -gt "$last" ]; then
        echo "its first port is after its last"
    elif [ $(( last - first + 1 )) -gt 10000 ]; then
        echo "it has more than 10000 ports"
    fi
}

# Prints why a DNS name can't be the relay's public name, or nothing. Sebas
# refuses the same local-only names.
sr_hostname_problem() {
    name=$(printf '%s' "$1" | tr '[:upper:]' '[:lower:]')
    case $name in
        '' ) echo "it is empty"; return ;;
        *[!a-z0-9.-]* ) echo "it may only contain letters, digits, dots and hyphens"; return ;;
        .* | *. | *..* | -* | *-) echo "it is not a valid DNS name"; return ;;
        *.*) ;;
        *) echo "it needs a domain, for example relay.example.com"; return ;;
    esac
    if [ ${#name} -gt 253 ]; then
        echo "it is longer than 253 characters"
        return
    fi
    case $name in
        localhost | *.localhost | *.local | *.lan | *.internal | *.home.arpa | *.localdomain | *.invalid | *.test | *.example)
            echo "it is a local name that devices outside your network can't look up"
            ;;
    esac
}

# The value as a JSON string literal.
sr_json_string() {
    printf '"%s"' "$(printf '%s' "$1" | sed -e 's/\\/\\\\/g' -e 's/"/\\"/g')"
}

# stdin as base64url without padding.
sr_base64url() {
    base64 | tr -d '\n=' | tr '+/' '-_'
}

# The URLs Sebas should use for this relay, one per line, in the order Sebas
# tries them: UDP, TLS (when on), then TCP for the browser viewer.
# Arguments: host port tls_public_port (empty when TLS is off).
sr_relay_urls() {
    echo "turn:$1:$2"
    if [ -n "$3" ]; then
        echo "turns:$1:$3"
    fi
    echo "turn:$1:$2?transport=tcp"
}

# The link code users paste into Sebas (Settings -> Network -> Your relay):
# "sebas-relay:1:" + base64url of {"urls":[...],"secret":"..."}.
# Arguments: secret, then the URLs.
sr_link_code() {
    secret=$1
    shift
    urls=''
    for url in "$@"; do
        urls="$urls${urls:+,}$(sr_json_string "$url")"
    done
    json="{\"urls\":[$urls],\"secret\":$(sr_json_string "$secret")}"
    printf '%s%s\n' "$SR_LINK_PREFIX" "$(printf '%s' "$json" | sr_base64url)"
}

# The public IPv4 address as a STUN server sees it, from one Binding request.
# Arguments: server port.
sr_stun_public_ip() {
    timeout 5 turnutils_stunclient -p "$2" "$1" 2>&1 |
        sed -n 's/.*UDP reflexive addr: \([0-9.]*\):[0-9]*.*/\1/p' | head -n 1
}

# This machine's address on the interface that holds the default route.
sr_default_route_ipv4() {
    ip -4 route get 1.1.1.1 2>/dev/null | sed -n 's/.* src \([0-9.]*\).*/\1/p' | head -n 1
}

# Hex digits to a decimal number.
sr_hex() {
    printf '%d' "0x$1"
}

# UDP ports other services listen on at the LAN address (or every address),
# from /proc/net/udp and udp6, sorted, space-separated. coturn always lets a
# relay reach its own addresses, so these are reachable through the relay.
# Arguments: lan_ip turn_port relay_first relay_last [proc_net_dir].
sr_other_udp_ports() {
    lan_hex=$(printf '%s' "$1" | awk -F. '{ printf "%02X%02X%02X%02X", $4, $3, $2, $1 }')
    dir=${5:-/proc/net}
    {
        for file in "$dir/udp" "$dir/udp6"; do
            [ -r "$file" ] && tail -n +2 "$file"
        done
    } | while read -r _ local _; do
        address=${local%:*}
        port=$(sr_hex "${local##*:}")
        case $address in
            00000000 | "$lan_hex" | 00000000000000000000000000000000 | 0000000000000000FFFF0000"$lan_hex") ;;
            *) continue ;;
        esac
        if [ "$port" -eq "$2" ] || { [ "$port" -ge "$3" ] && [ "$port" -le "$4" ]; }; then
            continue
        fi
        echo "$port"
    done | sort -n -u | tr '\n' ' ' | sed 's/ $//'
}

# coturn's configuration. Reads the SR_* variables set by the entrypoint. The
# secret is quoted because coturn otherwise drops a leading "=" or quote from
# it, and logs the whole line when it ends with ";".
sr_render_config() {
    cat <<EOF
# Written by sebas-relay at start; don't edit (it is rewritten every start).
listening-port=$SR_PORT
listening-ip=$SR_LAN_IP
relay-ip=$SR_LAN_IP
min-port=${SR_PORTS%%-*}
max-port=${SR_PORTS#*-}
pidfile=$SR_RUN_DIR/turnserver.pid
use-auth-secret
static-auth-secret="$SR_SECRET"
realm=$SR_REALM
server-name=$SR_REALM
stale-nonce=600
fingerprint
no-tcp-relay
no-multicast-peers
no-rfc5780
response-origin-only-with-rfc5780
no-software-attribute
user-quota=8
total-quota=$SR_MAX_SESSIONS
max-bps=12500000
log-file=stdout
EOF
    if [ "$SR_PUBLIC_IP" != "$SR_LAN_IP" ]; then
        echo "external-ip=$SR_PUBLIC_IP/$SR_LAN_IP"
    fi
    if [ -n "$SR_TLS" ]; then
        echo "tls-listening-port=$SR_TLS_PORT"
        echo "cert=$SR_CERT_FILE"
        echo "pkey=$SR_KEY_FILE"
    else
        echo "no-tls"
    fi
    if [ "$SR_LOG" = quiet ]; then
        echo "log-min-level=warning"
    fi
    if [ -n "$SR_METRICS" ]; then
        echo "prometheus"
        echo "prometheus-address=${SR_METRICS%:*}"
        echo "prometheus-port=${SR_METRICS##*:}"
    fi
    printf '%s\n' "$SR_DENIED_IPV4" "$SR_DENIED_IPV6" | sed 's/^/denied-peer-ip=/'
    echo "denied-peer-ip=$SR_PUBLIC_IP"
    if [ "$SR_LAN_IP" != "$SR_PUBLIC_IP" ]; then
        echo "denied-peer-ip=$SR_LAN_IP"
    fi
}
