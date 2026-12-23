#!/bin/sh
# Integration tests: runs the image the way compose.yml does (read-only, all
# capabilities dropped, uid 3478) on a throwaway Docker network and checks it
# from a second container with test/turn_check.py.
#   sh test/integration.sh IMAGE
# Set INTEGRATION_INTERNET=0 to skip the checks that need the internet (public
# address detection over STUN, DNS through the relay).
set -eu
export LC_ALL=C

image=${1:?usage: test/integration.sh IMAGE}
internet=${INTEGRATION_INTERNET:-1}
here=$(cd "$(dirname "$0")" && pwd)
python_image=python:3.13-alpine@sha256:2dafa4c95926379dcc636436837cce19e084c7c42cf65f141e011529febca06e
id=$$
net=sebas-relay-test-$id
subnet_prefix=172.29.77
work=$(mktemp -d)
containers=''
volumes=''

cleanup() {
    for c in $containers; do docker rm -f "$c" >/dev/null 2>&1 || true; done
    for v in $volumes; do docker volume rm "$v" >/dev/null 2>&1 || true; done
    docker network rm "$net" >/dev/null 2>&1 || true
    rm -rf "$work"
}
trap cleanup EXIT INT TERM

step() { printf '\n== %s\n' "$*"; }
fail() {
    printf 'FAIL: %s\n' "$*" >&2
    exit 1
}

docker network create --subnet "$subnet_prefix.0/24" "$net" >/dev/null

# A relay container with compose.yml's hardening. Arguments: name, last octet,
# then extra docker run arguments (environment, mounts).
start_relay() {
    container=$1-$id
    ip=$subnet_prefix.$2
    shift 2
    containers="$containers $container"
    docker run -d --name "$container" --network "$net" --ip "$ip" \
        --read-only --tmpfs /run/sebas-relay:uid=3478,gid=3478,mode=0700 \
        --tmpfs /tmp:uid=3478,gid=3478,mode=0700 \
        --cap-drop ALL --cap-add NET_BIND_SERVICE --security-opt no-new-privileges:true \
        --init "$@" "$image" >/dev/null
}

wait_ready() {
    waited=0
    until docker logs "$1-$id" 2>&1 | grep -q '^sebas-relay: ready$'; do
        if [ "$(docker inspect -f '{{.State.Running}}' "$1-$id")" != true ]; then
            docker logs "$1-$id" >&2 || true
            fail "$1 exited before it was ready"
        fi
        waited=$((waited + 1))
        [ $waited -le 60 ] || { docker logs "$1-$id" >&2; fail "$1 wasn't ready after 30s"; }
        sleep 0.5
    done
}

# A relay that must refuse to start. Arguments: name, expected log text, then
# extra docker run arguments.
expect_refusal() {
    name=$1
    text=$2
    shift 2
    start_relay "$name" 99 "$@"
    docker wait "$name-$id" >/dev/null
    status=$(docker inspect -f '{{.State.ExitCode}}' "$name-$id")
    [ "$status" != 0 ] || fail "$name started; it should have refused"
    docker logs "$name-$id" 2>&1 | grep -qF "$text" ||
        { docker logs "$name-$id" >&2; fail "$name didn't say: $text"; }
    docker rm -f "$name-$id" >/dev/null
    echo "ok   $name: refused to start ($text)"
}

turn_check() {
    docker run --rm --network "$net" -v "$here:/test:ro" -v "$work:/work:ro" \
        "$python_image" python /test/turn_check.py "$@"
}

# The link code's JSON, decoded in Python (base64url without padding).
link_json() {
    docker run --rm "$python_image" python -c '
import base64, json, sys
code = sys.argv[1]
prefix = "sebas-relay:1:"
assert code.startswith(prefix), code
data = code[len(prefix):]
print(json.dumps(json.loads(base64.urlsafe_b64decode(data + "=" * (-len(data) % 4))), sort_keys=True))
' "$1"
}

# A new certificate for relay.example.org in $work/certs, put in place the way
# the README's deploy hook does it: as new files.
issue_certificate() {
    openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
        -keyout "$work/privkey.new" -out "$work/leaf.csr" -subj "/CN=relay.example.org" 2>/dev/null
    openssl x509 -req -in "$work/leaf.csr" -CA "$work/ca.pem" -CAkey "$work/ca.key" -CAcreateserial \
        -days 1 -out "$work/leaf.pem" -extfile "$work/ext.cnf" 2>/dev/null
    cat "$work/leaf.pem" "$work/ca.pem" >"$work/fullchain.new"
    chmod 644 "$work/fullchain.new" "$work/privkey.new"
    mv "$work/fullchain.new" "$work/certs/fullchain.pem"
    mv "$work/privkey.new" "$work/certs/privkey.pem"
}

# The serial number of the certificate a relay serves. Argument: address.
served_serial() {
    docker run --rm --network "$net" -v "$work:/work:ro" "$python_image" python -c '
import socket, ssl, sys
context = ssl.create_default_context(cafile="/work/ca.pem")
with context.wrap_socket(socket.create_connection((sys.argv[1], 5349), timeout=5), server_hostname="relay.example.org") as s:
    print("serial=" + s.getpeercert()["serialNumber"])
' "$1"
}

dns_flag=''
[ "$internet" = 1 ] && dns_flag=--dns

step "Image label"
label=$(docker image inspect -f '{{index .Config.Labels "zip.sebas.relay.coturn.version"}}' "$image")
actual=$(docker run --rm --entrypoint turnserver "$image" --version)
[ "$label" = "$actual" ] || fail "the image's label says coturn $label, but it runs $actual; update the label in the Dockerfile"
echo "ok   the label names the coturn version in the image ($actual)"

step "TLS relay with a set secret, name and public address"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 \
    -keyout "$work/ca.key" -out "$work/ca.pem" -subj "/CN=sebas-relay test CA" \
    -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign 2>/dev/null
printf 'subjectAltName=DNS:relay.example.org\nbasicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid,issuer\n' >"$work/ext.cnf"
mkdir -m 755 "$work/certs"
issue_certificate
secret=Zx8-q3Lr_Vt0mPa9Kd2sWb7Hy1Nf4Ec6G
start_relay tls 10 \
    -e SEBAS_RELAY_SECRET="$secret" -e SEBAS_RELAY_PUBLIC_IP=198.51.100.7 \
    -e SEBAS_RELAY_HOSTNAME=relay.example.org -e SEBAS_RELAY_TLS_PUBLIC_PORT=443 \
    -v "$work/certs:/certs:ro"
wait_ready tls
turn_check --host "$subnet_prefix.10" --secret "$secret" --relayed-ip 198.51.100.7 \
    --tls-host relay.example.org --tls-port 5349 --ca /work/ca.pem $dns_flag
turn_check --host "$subnet_prefix.10" --secret "wrong-0123456789abcdefghijklmnopqrstuv" --expect-auth-failure
expected='{"secret": "Zx8-q3Lr_Vt0mPa9Kd2sWb7Hy1Nf4Ec6G", "urls": ["turn:relay.example.org:3478", "turns:relay.example.org:443", "turn:relay.example.org:3478?transport=tcp"]}'
actual=$(link_json "$(docker exec "tls-$id" sebas-relay link)")
[ "$actual" = "$expected" ] || fail "link code: $actual"
echo "ok   link code names the TLS URL on the public port 443"
docker exec "tls-$id" sebas-relay healthcheck || fail "healthcheck failed"
echo "ok   healthcheck"
docker logs "tls-$id" 2>&1 | grep -q 'TCP 443 -> 5349 (TURN over TLS)' || fail "the port list doesn't mention 443 -> 5349"
echo "ok   start-up log lists the ports to forward"
[ "$(docker exec "tls-$id" id -u)" = 3478 ] || fail "not running as uid 3478"
echo "ok   runs as uid 3478"
issue_certificate
renewed=$(openssl x509 -noout -serial -in "$work/certs/fullchain.pem")
waited=0
until [ "$(served_serial "$subnet_prefix.10")" = "$renewed" ]; do
    waited=$((waited + 1))
    [ $waited -le 20 ] || { docker logs "tls-$id" >&2; fail "a renewed certificate isn't served"; }
    sleep 1
done
echo "ok   a renewed certificate is served without a restart"

step "A secret with characters coturn's configuration treats specially"
special='="Zx8-q3Lr#Vt0mPa9Kd2s\Wb7Hy1Nf4Ec6;'
start_relay special 13 -e SEBAS_RELAY_SECRET="$special" -e SEBAS_RELAY_PUBLIC_IP=198.51.100.10
wait_ready special
turn_check --host "$subnet_prefix.13" --secret "$special"
if docker logs "special-$id" 2>&1 | grep -qF 'static-auth-secret'; then fail "the log contains the secret"; fi
echo "ok   the secret works and isn't logged"

step "Generated secret, kept in the data volume, and rotated"
volume=sebas-relay-test-data-$id
volumes="$volumes $volume"
start_relay gen 11 -e SEBAS_RELAY_PUBLIC_IP=198.51.100.8 -v "$volume:/data"
wait_ready gen
generated=$(docker exec "gen-$id" cat /data/secret)
[ ${#generated} = 43 ] || fail "generated secret has ${#generated} characters"
turn_check --host "$subnet_prefix.11" --secret "$generated" --relayed-ip 198.51.100.8
expected="{\"secret\": \"$generated\", \"urls\": [\"turn:198.51.100.8:3478\", \"turn:198.51.100.8:3478?transport=tcp\"]}"
actual=$(link_json "$(docker exec "gen-$id" sebas-relay link)")
[ "$actual" = "$expected" ] || fail "link code without a name or TLS: $actual"
echo "ok   link code uses the public address without TLS"
manual=$(docker exec "gen-$id" sebas-relay link --manual)
printf '%s\n' "$manual" | grep -qx '  turn:198.51.100.8:3478' || fail "link --manual has no address: $manual"
printf '%s\n' "$manual" | grep -qxF "  $generated" || fail "link --manual has no secret: $manual"
echo "ok   link --manual lists the addresses and the secret"
docker exec "gen-$id" sebas-relay rotate-secret >"$work/rotated" 2>/dev/null || fail "rotate-secret failed"
rotated=$(docker exec "gen-$id" cat /data/secret)
[ "$rotated" != "$generated" ] || fail "rotate-secret kept the secret"
actual=$(link_json "$(cat "$work/rotated")")
case $actual in *"$rotated"*) ;; *) fail "rotate-secret printed a link code without the new secret" ;; esac
turn_check --host "$subnet_prefix.11" --secret "$generated" --expect-auth-failure
turn_check --host "$subnet_prefix.11" --secret "$rotated"
echo "ok   rotate-secret: old secret refused, new one works"
docker restart "gen-$id" >/dev/null
wait_ready gen
[ "$(docker exec "gen-$id" cat /data/secret)" = "$rotated" ] || fail "the secret changed on restart"
echo "ok   the secret survives a restart"
if docker exec -e SEBAS_RELAY_SECRET="$secret" "gen-$id" sebas-relay rotate-secret >/dev/null 2>&1; then
    fail "rotate-secret worked although the secret comes from the environment"
fi
echo "ok   rotate-secret refuses a secret set in the environment"

step "Settings it refuses"
expect_refusal weak "the shared secret is unusable: it has fewer than 10 different characters" \
    -e SEBAS_RELAY_SECRET=abababababababababababababababababab -e SEBAS_RELAY_PUBLIC_IP=198.51.100.9
expect_refusal placeholder "it still contains the CHANGE_ME placeholder" \
    -e SEBAS_RELAY_SECRET=CHANGE_ME_0123456789abcdefghijklmnop -e SEBAS_RELAY_PUBLIC_IP=198.51.100.9
expect_refusal private-public "is a private address" \
    -e SEBAS_RELAY_SECRET="$secret" -e SEBAS_RELAY_PUBLIC_IP=192.168.1.1
expect_refusal local-name "it is a local name" \
    -e SEBAS_RELAY_SECRET="$secret" -e SEBAS_RELAY_PUBLIC_IP=198.51.100.9 -e SEBAS_RELAY_HOSTNAME=nas.local
expect_refusal tls-without-name "TLS needs SEBAS_RELAY_HOSTNAME" \
    -e SEBAS_RELAY_SECRET="$secret" -e SEBAS_RELAY_PUBLIC_IP=198.51.100.9 \
    -v "$work/certs:/certs:ro"
expect_refusal sessions "SEBAS_RELAY_MAX_SESSIONS (500) must be between 1 and the number of relay ports (100)" \
    -e SEBAS_RELAY_SECRET="$secret" -e SEBAS_RELAY_PUBLIC_IP=198.51.100.9 -e SEBAS_RELAY_MAX_SESSIONS=500

if [ "$internet" = 1 ]; then
    step "Public address detected over STUN"
    start_relay auto 12 -e SEBAS_RELAY_SECRET="$secret"
    wait_ready auto
    docker logs "auto-$id" 2>&1 | grep -q '(detected, re-checked every 300s)' || fail "no detected address in the log"
    detected=$(docker logs "auto-$id" 2>&1 | sed -n 's/.*public address \([0-9.]*\) (detected.*/\1/p')
    echo "ok   detected public address $detected"
fi

printf '\nAll integration checks passed.\n'
