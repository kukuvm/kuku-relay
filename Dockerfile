FROM rust:1-bookworm AS builder
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src ./src
RUN cargo build --release --locked

FROM debian:bookworm-slim AS runtime
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --home /app --create-home kuku \
    && mkdir -p /data && chown kuku:kuku /data && chmod 0750 /data

WORKDIR /app
COPY --from=builder /src/target/release/kuku-relay /usr/local/bin/kuku-relay
USER kuku

# Private Self-Hosted Mode (default): set KUKU_RELAY_KEY (or RELAY_MODE=self-hosted)
# Community Contributed Mode: mount -v kuku-relay-state:/data and set:
#   KUKU_ENROLL_TOKEN=<single-use-token>
#   KUKU_CLOUD_URL=https://control-remote.kukuvm.com (optional; defaults to https://control-remote.kukuvm.com)
#   RELAY_STATE_FILE=/data/contributed-state.json
ENV RELAY_HOST=0.0.0.0 \
    RELAY_PORT=17690 \
    RELAY_PUBLIC_IP= \
    RELAY_MODE= \
    KUKU_RELAY_KEY= \
    KUKU_RELAY_PUBKEY= \
    KUKU_ENROLL_TOKEN= \
    KUKU_CLOUD_URL= \
    RELAY_STATE_FILE=

EXPOSE 17690/tcp 17690/udp
HEALTHCHECK --interval=15s --timeout=5s --start-period=5s --retries=3 \
    CMD curl -fsS "http://127.0.0.1:${RELAY_PORT:-17690}/healthz" || exit 1

ENTRYPOINT ["/usr/local/bin/kuku-relay"]
