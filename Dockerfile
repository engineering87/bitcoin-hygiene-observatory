# Bitcoin Hygiene Observatory command line tool.
# Build: docker build -t bitcoin-hygiene-observatory .
# Run:   docker run --rm bitcoin-hygiene-observatory --version

FROM python:3.13-slim AS build
WORKDIR /src
COPY pyproject.toml README.md LICENSE NOTICE ./
COPY src ./src
RUN pip install --no-cache-dir build==1.2.2 \
    && python -m build --wheel --outdir /dist

FROM python:3.13-slim
LABEL org.opencontainers.image.title="Bitcoin Hygiene Observatory" \
      org.opencontainers.image.description="Open census of Bitcoin key and signature hygiene and quantum exposure" \
      org.opencontainers.image.source="https://github.com/engineering87/bitcoin-hygiene-observatory" \
      org.opencontainers.image.licenses="Apache-2.0"
COPY --from=build /dist/*.whl /tmp/
RUN pip install --no-cache-dir /tmp/*.whl \
    && rm /tmp/*.whl \
    && useradd --create-home --uid 10001 bho \
    && mkdir -p /db \
    && chown bho:bho /db
# Same numeric uid as the node image, so the node cookie is readable.
USER 10001
WORKDIR /db
ENTRYPOINT ["bho"]
CMD ["--help"]
