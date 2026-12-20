# Image of the release artifact. It contains the exact binary that ci/release.sh built,
# checksummed and signed; it does not compile anything. Build context is dist/:
#   make release && make docker            (host architecture only)
#   ci/build-image.sh dist                 (linux/amd64 + linux/arm64 index, checked, never pushed)
# Base: Ubuntu 24.04. The release binary is static (musl) and does not need it; a scratch image is a follow-up.
# Pinned by digest; update the digest and the date together:
#   docker pull ubuntu:24.04 && docker image inspect ubuntu:24.04 --format '{{index .RepoDigests 0}}'
ARG BASE=ubuntu:24.04@sha256:008173c23f95b170204355c12626cb5a965d779a7e1283b09e9cffbb1bf33ca3

# One image per architecture: `docker buildx build --platform linux/amd64,linux/arm64`
# sets TARGETARCH per platform, and each platform takes the release tarball of its own arch.
# A build that does not set it (no BuildKit) takes amd64. No default on the ARG line: BuildKit
# keeps a declared default instead of the platform's value, and every platform got the amd64 binary.
# This stage runs on the build machine's own platform (BUILDPLATFORM), so it never needs QEMU:
# every RUN is here, and the final stage only copies files.
FROM --platform=$BUILDPLATFORM ${BASE} AS unpack
ARG VERSION
ARG TARGETARCH
WORKDIR /unpack
COPY xone-${VERSION}-linux-*-musl.tar.gz SHA256SUMS ./
# Refuse an artifact that does not match SHA256SUMS (the signature is checked by the operator
# on the host, see docs/ops/release.md), and an architecture with no release tarball.
RUN case "${TARGETARCH:-amd64}" in \
      amd64) arch=x86_64 ;; \
      arm64) arch=aarch64 ;; \
      *) echo "no xone release tarball for ${TARGETARCH}" >&2; exit 1 ;; \
    esac \
 && t="xone-${VERSION}-linux-${arch}-musl" \
 && grep " ${t}.tar.gz\$" SHA256SUMS | sha256sum -c - \
 && tar -xzf "${t}.tar.gz" \
 && mv "${t}" /opt-xone
# CA bundle, the xone user (uid/gid 10001) and its /data home, prepared here so the final stage
# runs no command. The files are architecture-independent text.
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates \
 && rm -rf /var/lib/apt/lists/* \
 && groupadd --system --gid 10001 xone \
 && useradd --system --uid 10001 --gid 10001 --home-dir /data --shell /usr/sbin/nologin xone \
 && install -d -o 10001 -g 10001 -m 0700 /rootfs/data \
 && install -d /rootfs/etc/ssl/certs \
 && cp /etc/passwd /etc/group /rootfs/etc/ \
 && cp /etc/ssl/certs/ca-certificates.crt /rootfs/etc/ssl/certs/

FROM ${BASE}
ARG VERSION
ARG REVISION=unknown
COPY --from=unpack /rootfs/ /
COPY --from=unpack /opt-xone /opt/xone
ENV XONE_BIN=/opt/xone/xone DATADIR=/data
USER 10001:10001
VOLUME /data
# P2P (tcp+udp), HTTP-RPC, Engine API. Secrets (ETHSTATS_SECRET) are passed with `docker run --env-file`.
EXPOSE 30303 30303/udp 8545 8551
# Licence: what LICENSE and Cargo.toml declare (xone is AGPL-3.0-or-later; the linked XDCx precompiles
# component is LGPL-3.0-or-later), copyright xOneSH, commercial licences from xOneSH. No source label.
LABEL org.opencontainers.image.title="xone" \
      org.opencontainers.image.description="xOneRS execution client for XDC Network and Ethereum (binary xone). Copyright (C) 2026 xOneSH. Commercial licences: hello@xone.sh" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${REVISION}" \
      org.opencontainers.image.vendor="xOneSH" \
      org.opencontainers.image.authors="xOneSH <hello@xone.sh>" \
      org.opencontainers.image.url="https://xone.sh" \
      org.opencontainers.image.documentation="https://xone.sh" \
      org.opencontainers.image.licenses="AGPL-3.0-or-later AND LGPL-3.0-or-later"
# healthy only when the node's RPC answers on the container's own loopback (no published
# RPC port needed) and it is not syncing; a dead or hung process fails the probe. The probe
# does not check the chain: `wait-ready` compares it only with --chain-id or --network.
# A syncing follower is reported unhealthy, never ready.
HEALTHCHECK --interval=30s --timeout=15s --start-period=60s --retries=3 \
  CMD /opt/xone/xone wait-ready --rpc "http://127.0.0.1:${HTTP_PORT:-8545}" --timeout 10 --interval 1 --json >/dev/null || exit 1
ENTRYPOINT ["/opt/xone/run-xone.sh"]
