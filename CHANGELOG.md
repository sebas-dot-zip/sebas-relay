# Changelog

All notable changes to this project. Versions follow
[Semantic Versioning](https://semver.org); the image tags `X.Y.Z`, `X.Y` and `X`
come from these entries.

## [Unreleased]

### Added

- First version: coturn 4.18.0 (official Alpine image) configured from the
  environment, with a generated shared secret, public address detection over
  STUN with a re-check every 5 minutes, TLS when a certificate is mounted (with
  reload on renewal), a fixed deny list for private and reserved peers, and a
  link code for Sebas (`sebas-relay link`, `link --manual`, `rotate-secret`).
- Runs as uid 3478 with a read-only file system; `compose.yml` with host
  networking and dropped capabilities.
- CI on amd64 and arm64: shellcheck, unit tests, integration tests with a TURN
  client, Trivy. Signed multi-arch releases with provenance and an SBOM.
