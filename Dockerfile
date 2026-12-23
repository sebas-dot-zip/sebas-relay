# syntax=docker/dockerfile:1
# The official coturn image (Alpine), pinned by its multi-arch index digest.
# Dependabot proposes new versions; change the coturn label below with them
# (test/integration.sh compares it with the binary).
FROM coturn/coturn:4.19.2-r0-alpine@sha256:974824bdefa8759b7aa4508daf5066fdd9f5411e925055b6132fb2904aecca01

ARG VERSION=dev
ARG REVISION=unknown

USER root
COPY rootfs/ /
COPY LICENSE THIRD_PARTY_NOTICES.md /usr/share/doc/sebas-relay/
# Alpine security fixes released since the coturn image was built. Then a
# dedicated user and group (3478), not the image's nobody, which other
# containers on the host may share. /data keeps the generated secret; a named
# volume mounted there takes over this ownership on first use.
RUN apk upgrade --no-cache \
    && addgroup -S -g 3478 sebasrelay \
    && adduser -S -D -H -u 3478 -G sebasrelay -s /sbin/nologin sebasrelay \
    && mkdir -p /data /run/sebas-relay \
    && chown 3478:3478 /data /run/sebas-relay \
    && chmod 700 /data /run/sebas-relay \
    && chmod 755 /usr/local/bin/sebas-relay \
    && chmod 644 /usr/local/lib/sebas-relay/lib.sh \
    && printf '%s\n' "$VERSION" > /usr/local/lib/sebas-relay/VERSION

LABEL org.opencontainers.image.title="sebas-relay" \
      org.opencontainers.image.description="Your own TURN relay for Sebas, linked to your account with one paste" \
      org.opencontainers.image.url="https://sebas.zip/help/self-hosted-relay" \
      org.opencontainers.image.source="https://github.com/sebas-dot-zip/sebas-relay" \
      org.opencontainers.image.licenses="Apache-2.0 AND BSD-3-Clause" \
      org.opencontainers.image.version="$VERSION" \
      org.opencontainers.image.revision="$REVISION" \
      zip.sebas.relay.coturn.version="4.19.2"

USER 3478:3478
VOLUME ["/data"]
ENTRYPOINT ["/usr/local/bin/sebas-relay"]
CMD ["run"]
HEALTHCHECK --interval=30s --timeout=10s --start-period=30s --retries=3 \
    CMD ["/usr/local/bin/sebas-relay", "healthcheck"]
