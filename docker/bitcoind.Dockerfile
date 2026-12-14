# Bitcoin Core node built from the official release tarball.
# The tarball is checked against the SHA256SUMS file of the same release.
# For production, also verify the GPG signatures on SHA256SUMS.asc as
# described at https://bitcoincore.org/en/download/.

FROM debian:bookworm-slim
ARG BITCOIN_VERSION=31.1
ARG TARGETARCH
SHELL ["/bin/bash", "-o", "pipefail", "-c"]
# Debian stable security updates are preferred over pinned package versions.
# hadolint ignore=DL3008
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl \
    && rm -rf /var/lib/apt/lists/*
RUN case "${TARGETARCH:-amd64}" in \
      amd64) arch=x86_64-linux-gnu ;; \
      arm64) arch=aarch64-linux-gnu ;; \
      *) echo "unsupported architecture ${TARGETARCH}" && exit 1 ;; \
    esac \
    && file="bitcoin-${BITCOIN_VERSION}-${arch}.tar.gz" \
    && base="https://bitcoincore.org/bin/bitcoin-core-${BITCOIN_VERSION}" \
    && curl -fsSLO "${base}/${file}" \
    && curl -fsSLO "${base}/SHA256SUMS" \
    && grep " ${file}\$" SHA256SUMS | sha256sum -c - \
    && tar -xzf "${file}" -C /opt \
    && install -m 0755 /opt/bitcoin-${BITCOIN_VERSION}/bin/bitcoind /opt/bitcoin-${BITCOIN_VERSION}/bin/bitcoin-cli /usr/local/bin/ \
    && rm -rf "${file}" SHA256SUMS /opt/bitcoin-${BITCOIN_VERSION}
RUN useradd --create-home --uid 10001 bitcoin \
    && mkdir -p /data \
    && chown bitcoin:bitcoin /data
# Same numeric uid as the bho image, so the cookie can be shared read-only.
USER 10001
VOLUME ["/data"]
ENTRYPOINT ["bitcoind", "-datadir=/data", "-printtoconsole"]
