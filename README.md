# sebas-relay

Your own TURN relay for [Sebas](https://sebas.zip), the remote desktop app.

> [!NOTE]
> **Preview.** Sebas doesn't accept your own relay yet, and no image is
> published yet. This README will say when both are ready.

Sebas connects your devices directly whenever it can. Some networks block that:
mobile carriers, hotel and event Wi-Fi, strict firewalls. Sebas then relays the
session. With your own relay, those sessions go through a machine you run
instead of the Sebas relay. The session stays end-to-end encrypted between your
devices: the relay forwards ciphertext and can't see the screen, input,
clipboard, files or audio.

This is the [coturn](https://github.com/coturn/coturn) TURN server, set up for
Sebas: it configures itself, makes its own shared secret, and prints a link code
you paste into Sebas once.

## Can I host a relay?

You need a machine that the internet can reach:

- **A home server** (Linux with Docker; a Raspberry Pi 4 or 5 works) on a
  connection with a public IPv4 address and a router you can forward ports on.
  Many mobile, fixed-wireless, fiber and cable providers share one public
  address between customers (carrier-grade NAT). Then nothing from outside
  reaches your router, whatever you forward. If your router's WAN address is
  in `100.64.0.0`–`100.127.255.255`, is a private address, or differs from what
  <https://ifconfig.me> shows, you're behind it: ask your provider for a public
  IPv4 address, or use a VPS.
- **Or a small VPS.** 1 vCPU and 512 MB of memory are plenty. A relayed Sebas
  session moves up to about 3.6 GB an hour; pick a plan whose monthly transfer
  covers how much you'll relay.

Docker Desktop on a Mac or Windows PC can run it for trying out, but not as a
relay other networks reach: it needs Linux host networking.

## Start it

1. Get [`compose.yml`](compose.yml) into a folder on the machine:

   ```sh
   mkdir sebas-relay && cd sebas-relay
   curl -fsSLO https://raw.githubusercontent.com/sebas-dot-zip/sebas-relay/main/compose.yml
   docker compose up -d
   docker compose logs relay
   ```

2. The log lists the ports to forward on your router (at home) or to open in the
   server's firewall (VPS). By default:

   | Port | Protocol | What |
   |---|---|---|
   | 3478 | UDP and TCP | TURN |
   | 49152–49251 | UDP | relayed traffic |
   | 5349 (or 443 → 5349) | TCP | TURN over TLS, only with a certificate (see [TLS](#tls)) |

3. The log ends with a **link code**, `sebas-relay:1:…`. In Sebas, open
   **Settings → Network → Your relay**, choose **Paste link code**, paste it and
   save. Then press **Test relay** in the Sebas desktop app.

   `docker compose exec relay sebas-relay link` prints the code again. If your
   Sebas app has no **Paste link code** yet, `docker compose exec relay
   sebas-relay link --manual` prints the addresses and the secret to type in.

The link code contains the relay's shared secret: treat it like a password.
Sebas keeps the secret encrypted and gives your devices only short-lived
credentials made from it.

## Settings

Everything is optional. Put settings in a `.env` file next to `compose.yml`
([`.env.example`](.env.example) lists them all), then `docker compose up -d`.

| Variable | Default | What |
|---|---|---|
| `SEBAS_RELAY_HOSTNAME` | none | Your relay's DNS name, e.g. a dynamic DNS name at home. Needed for TLS. Without it, the link code uses your public IP address. |
| `SEBAS_RELAY_PUBLIC_IP` | `auto` | Your public IPv4 address. `auto` asks `stun.cloudflare.com` at start and every 5 minutes, and restarts the relay when it changes. |
| `SEBAS_RELAY_LAN_IP` | detected | This machine's address on the network the relay uses (the default route's interface). |
| `SEBAS_RELAY_SECRET`, `SEBAS_RELAY_SECRET_FILE` | generated | The shared secret. Generated on first start and kept in the `data` volume. If you set one: 32–256 printable characters without spaces, at least 10 different. |
| `SEBAS_RELAY_PORT` | `3478` | TURN port, UDP and TCP. |
| `SEBAS_RELAY_PORTS` | `49152-49251` | Relayed traffic, UDP. |
| `SEBAS_RELAY_MAX_SESSIONS` | `50` | Relayed connections at once (at most one per relay port). |
| `SEBAS_RELAY_TLS_PORT` | `5349` | TURN over TLS, on when a certificate is mounted. |
| `SEBAS_RELAY_TLS_PUBLIC_PORT` | the TLS port | The TLS port devices use, when your router forwards another one (443 → 5349). |
| `SEBAS_RELAY_CERT_FILE`, `SEBAS_RELAY_KEY_FILE` | `/certs/fullchain.pem`, `/certs/privkey.pem` | Certificate chain and key. |
| `SEBAS_RELAY_LOG` | `normal` | `quiet` logs only warnings and errors, with fewer client addresses. |
| `SEBAS_RELAY_METRICS` | off | Prometheus metrics on `address:port`, e.g. `127.0.0.1:9641`. Keep it off the internet. |

Without `SEBAS_RELAY_HOSTNAME`, a new public address at home means a new link
code to paste (the log says so). A dynamic DNS name avoids that: your router's
DDNS client or a tool like `ddclient` keeps the name current, and Sebas devices
look it up each time.

## TLS

Plain TURN on 3478 works on most networks. TURN over TLS on port 443 also gets
through networks that block everything but web traffic. It needs a DNS name and
a certificate for it (Let's Encrypt via certbot, Caddy or acme.sh is fine):

1. Set `SEBAS_RELAY_HOSTNAME`.
2. Put the certificate chain and key in a `certs` folder next to `compose.yml`,
   as `fullchain.pem` and `privkey.pem`, and uncomment the `./certs` line in
   `compose.yml`. The relay runs as uid 3478 and must be able to read them.
   certbot's own files are readable by root only, so let a deploy hook copy them
   after every renewal, for example
   `/etc/letsencrypt/renewal-hooks/deploy/sebas-relay.sh` (`chmod 755`):

   ```sh
   #!/bin/sh
   set -e
   [ "$RENEWED_LINEAGE" = /etc/letsencrypt/live/relay.example.com ] || exit 0
   cd /path/to/sebas-relay/certs
   install -m 644 "$RENEWED_LINEAGE/fullchain.pem" fullchain.pem
   install -m 600 -o 3478 -g 3478 "$RENEWED_LINEAGE/privkey.pem" privkey.pem
   ```

   Run it once by hand for the certificate you already have, with
   `RENEWED_LINEAGE=/etc/letsencrypt/live/relay.example.com` set.
3. At home, forward the router's TCP 443 to the relay's 5349 and set
   `SEBAS_RELAY_TLS_PUBLIC_PORT=443`. On a VPS with nothing else on 443, set
   `SEBAS_RELAY_TLS_PORT=443` and remove `security_opt: no-new-privileges` from
   `compose.yml`, which otherwise stops the relay binding a port below 1024.

The relay reloads the certificate when the files change, so renewals need no
restart. Mount the folder, not the two files: Docker keeps showing a replaced
file's old contents. Link again after turning TLS on: the link code now includes
the `turns:` address.

Without TLS, coturn logs warnings at start ("Certificate file not found …").
They're expected and harmless.

## Commands

```sh
docker compose exec relay sebas-relay link            # the link code
docker compose exec relay sebas-relay link --manual   # addresses and secret, to type in
docker compose exec relay sebas-relay rotate-secret   # a new secret and link code
docker compose exec relay sebas-relay version
```

After `rotate-secret` the old link code stops working: paste the new one in
Sebas. To update, run `docker compose pull && docker compose up -d`; the `:1`
tag gets every compatible release, including security fixes.

## Security

- **Only your Sebas devices can use it.** Sebas makes short-lived credentials
  from the shared secret for your own devices only, never for other accounts'
  devices. Anyone with the secret or the link code can use the relay until you
  rotate it.
- **It never relays into private networks.** Private, loopback, link-local,
  carrier-grade NAT, multicast and reserved addresses (IPv4 and IPv6) are
  refused, and this can't be turned off. Relaying is IPv4 only.
- **Its own address is the exception.** coturn always lets a relay reach its own
  addresses (so two clients of the same relay can reach each other), whatever
  the deny list says. With host networking, that means other UDP services on the
  relay machine (a DNS server, for example) are reachable through the relay by
  the devices that hold credentials. The relay lists such services at start. If
  that matters to you, run it on a machine or VPS without other UDP services.
- **Hardened container.** It runs as uid 3478 with a read-only file system, all
  capabilities dropped except the one coturn's binary needs, and
  `no-new-privileges`. No telemetry: the only outside contact besides relayed
  traffic is the STUN request that finds your public address
  (`SEBAS_RELAY_PUBLIC_IP=auto`).
- **Verify the image.** Releases are signed with cosign (keyless) and carry
  build provenance and an SBOM:

  ```sh
  cosign verify ghcr.io/sebas-dot-zip/sebas-relay:1 \
    --certificate-identity-regexp '^https://github.com/sebas-dot-zip/sebas-relay/\.github/workflows/release\.yml@refs/tags/v' \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com
  ```

Report vulnerabilities as described in [SECURITY.md](SECURITY.md).

## Troubleshooting

**Test relay** in the Sebas desktop app tries every address of your relay:

| Result | Check |
|---|---|
| *No answer* | The container runs (`docker compose ps`); the ports are forwarded and open in every firewall; the DNS name points at your current address; you're not behind carrier-grade NAT. |
| *Refused* (401) | Paste the current link code again (after `rotate-secret` or a new volume, the secret changed). Check the server's clock. |
| *Failed* on `turns:` | The certificate matches `SEBAS_RELAY_HOSTNAME`, includes the full chain and hasn't expired. |
| *Your relay hands out a private address* | Set `SEBAS_RELAY_PUBLIC_IP` to your public address if detection got it wrong. |

The container also refuses to start, and says why in its log, when a setting
can't work: a weak secret, a private "public" address, a local DNS name such as
`nas.local`, TLS without a name, and so on.

## Development

```sh
docker build -t sebas-relay:dev .
sh test/unit.sh                        # entrypoint helpers (dash or any POSIX sh)
sh test/integration.sh sebas-relay:dev # runs the image and checks it from outside
```

CI runs shellcheck, both test suites on amd64 and arm64, and Trivy. A signed
`vX.Y.Z` tag on `main` with a matching `## [X.Y.Z]` section in
[CHANGELOG.md](CHANGELOG.md) publishes the image (`X.Y.Z`, `X.Y`, `X`), signs it
and creates the GitHub release.

## License

Apache License 2.0 ([LICENSE](LICENSE)). The image contains coturn (BSD 3-Clause)
and Alpine Linux packages under their own licenses; see
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
