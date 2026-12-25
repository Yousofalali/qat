# Canonical Dockerfile lives at the repository root so `docker build .` works.
# This copy stays here for the documented packaging path:
#   docker build --platform linux/amd64 -f packaging/docker/Dockerfile -t qat:2.5.0 .
#
# Keep this file identical to ../../Dockerfile.

# QAT CLI image. Downloads the official release for the target architecture and
# checks SHA-256 against CHECKSUMS.txt (or SHA256SUMS.txt) from the same release.
#
# Build from the repository root:
#   docker build -t qat:2.5.0 .
#   docker build --platform linux/amd64 -t qat:2.5.0 .
#   docker build --platform linux/arm64 -t qat:2.5.0 .
#
# Local tarball (no GitHub download):
#   docker build --build-arg QAT_LOCAL_ARCHIVE=dist/qat-v2.5.0-linux-x64.tar.gz -t qat:local .
#
# This image is the CLI only. It does not include the Flutter HUD.
# The published Linux binary currently requires glibc 2.39+, so the runtime
# base is Ubuntu 24.04. The process runs as the unprivileged `qat` user.

FROM ubuntu:24.04

ARG QAT_VERSION=2.5.0
ARG QAT_SHA256=ff9a065e3ff9a7fc47b22877d1de33a2298016dbcb166bf44ee54b0b7393662d
ARG QAT_LOCAL_ARCHIVE=
ARG TARGETARCH

LABEL org.opencontainers.image.title="QAT" \
      org.opencontainers.image.description="Open Agent Flight Recorder CLI" \
      org.opencontainers.image.authors="Yousof Al-Ali Al-Malkawi" \
      org.opencontainers.image.vendor="STEADYWRK" \
      org.opencontainers.image.url="https://qat.steadywrk.app" \
      org.opencontainers.image.source="https://github.com/Yousofalali/qat" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.version="${QAT_VERSION}"

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --home-dir /var/lib/qat --create-home --shell /usr/sbin/nologin qat \
    && mkdir -p /opt/qat /work \
    && chown qat:qat /var/lib/qat /work

COPY ${QAT_LOCAL_ARCHIVE:-packaging/docker/empty-archive} /tmp/qat-local-archive

RUN set -eux; \
    arch="${TARGETARCH:-}"; \
    if [ -z "${arch}" ]; then \
      case "$(uname -m)" in \
        x86_64|amd64) arch=amd64 ;; \
        aarch64|arm64) arch=arm64 ;; \
        *) echo "unsupported machine $(uname -m)" >&2; exit 1 ;; \
      esac; \
    fi; \
    case "${arch}" in \
      amd64) asset_platform="linux-x64"; pinned_sha="${QAT_SHA256}" ;; \
      arm64) asset_platform="linux-arm64"; pinned_sha="" ;; \
      *) echo "unsupported TARGETARCH=${arch}" >&2; exit 1 ;; \
    esac; \
    asset="qat-v${QAT_VERSION}-${asset_platform}.tar.gz"; \
    base="https://github.com/Yousofalali/qat/releases/download/v${QAT_VERSION}"; \
    if [ -s /tmp/qat-local-archive ]; then \
      cp /tmp/qat-local-archive "/tmp/${asset}"; \
    else \
      curl -fsSL --proto '=https' --retry 3 --retry-delay 2 -o "/tmp/${asset}" "${base}/${asset}"; \
      if curl -fsSL --proto '=https' --retry 3 --retry-delay 2 -o /tmp/CHECKSUMS.txt "${base}/CHECKSUMS.txt"; then \
        sums=/tmp/CHECKSUMS.txt; \
      else \
        curl -fsSL --proto '=https' --retry 3 --retry-delay 2 -o /tmp/SHA256SUMS.txt "${base}/SHA256SUMS.txt"; \
        sums=/tmp/SHA256SUMS.txt; \
      fi; \
      if [ -n "${pinned_sha}" ]; then \
        echo "${pinned_sha}  /tmp/${asset}" | sha256sum -c -; \
        grep -F "${asset}" "${sums}" | grep -F "${pinned_sha}"; \
      else \
        expected="$(awk -v asset="${asset}" '$2 == asset || $2 == "*" asset { print tolower($1); exit }' "${sums}")"; \
        echo "${expected}  /tmp/${asset}" | sha256sum -c -; \
      fi; \
    fi; \
    tar -xzf "/tmp/${asset}" -C /opt/qat; \
    if [ -x /opt/qat/qat/qat ]; then ln -s /opt/qat/qat/qat /usr/local/bin/qat; \
    elif [ -x /opt/qat/qat ]; then ln -s /opt/qat/qat /usr/local/bin/qat; \
    else echo "qat binary missing from ${asset}" >&2; exit 1; fi; \
    if [ -f /opt/qat/qat/SHA256SUMS.txt ]; then (cd /opt/qat/qat && sha256sum -c --quiet SHA256SUMS.txt); fi; \
    rm -f "/tmp/${asset}" /tmp/qat-local-archive /tmp/CHECKSUMS.txt /tmp/SHA256SUMS.txt; \
    apt-get purge -y curl; \
    apt-get autoremove -y; \
    rm -rf /var/lib/apt/lists/*; \
    chown -R qat:qat /opt/qat /var/lib/qat /work

ENV QAT_HOME=/var/lib/qat
USER qat
WORKDIR /work
ENTRYPOINT ["qat"]
CMD ["--help"]
HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
  CMD ["/usr/local/bin/qat", "--version"]
