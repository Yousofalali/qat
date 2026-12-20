# QAT CLI image. Downloads the official Linux x64 release and checks SHA256SUMS.txt.
# Build from the repository root:
#   docker build --platform linux/amd64 -f packaging/docker/Dockerfile -t qat:2.4.0 .
#
# This image does not include the Flutter HUD. It is the CLI only.
# The published binary is Linux x64, so the base image is pinned to amd64.

FROM --platform=linux/amd64 debian:bookworm-slim

ARG QAT_VERSION=2.4.0
ARG QAT_SHA256=ff9a065e3ff9a7fc47b22877d1de33a2298016dbcb166bf44ee54b0b7393662d

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl \
    && rm -rf /var/lib/apt/lists/*

RUN set -eux; \
    asset="qat-v${QAT_VERSION}-linux-x64.tar.gz"; \
    base="https://github.com/Yousofalali/qat/releases/download/v${QAT_VERSION}"; \
    curl -fsSL --proto '=https' -o "/tmp/${asset}" "${base}/${asset}"; \
    curl -fsSL --proto '=https' -o /tmp/SHA256SUMS.txt "${base}/SHA256SUMS.txt"; \
    echo "${QAT_SHA256}  /tmp/${asset}" | sha256sum -c -; \
    grep -F "${asset}" /tmp/SHA256SUMS.txt | grep -F "${QAT_SHA256}"; \
    mkdir -p /opt/qat; \
    tar -xzf "/tmp/${asset}" -C /opt/qat; \
    if [ -x /opt/qat/qat/qat ]; then ln -s /opt/qat/qat/qat /usr/local/bin/qat; \
    elif [ -x /opt/qat/qat ]; then ln -s /opt/qat/qat /usr/local/bin/qat; \
    else echo "qat binary missing from ${asset}" >&2; exit 1; fi; \
    rm -f "/tmp/${asset}" /tmp/SHA256SUMS.txt

ENV QAT_HOME=/var/lib/qat
RUN mkdir -p /var/lib/qat
WORKDIR /work
ENTRYPOINT ["qat"]
CMD ["--help"]
