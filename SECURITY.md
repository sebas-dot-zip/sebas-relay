# Security policy

## Reporting a vulnerability

Report vulnerabilities privately, through GitHub's **Report a vulnerability**
button on this repository's Security tab, or by email to
[security@sebas.zip](mailto:security@sebas.zip). Please don't open a public
issue. We acknowledge reports within a few days.

Vulnerabilities in coturn itself belong upstream:
<https://github.com/coturn/coturn/security>. We ship coturn's fixes in a new
release once they're out.

## Supported versions

Only the latest release of the current major version (the `:1` image tag) gets
fixes. Update with `docker compose pull && docker compose up -d`.

## How fixes ship

- Critical issues: a release within 24–48 hours of a fix being available.
- High: within 7 days.
- Everything else: with the next regular release.

Every image is scanned with Trivy before it's published and again every night;
a fixable high or critical finding blocks a release. Trivy sees the Alpine
packages but not coturn itself, which the coturn image builds from source, so
maintainers also follow coturn's security advisories (GitHub: Watch → Custom →
Security alerts on coturn/coturn) and Dependabot's coturn image updates.
