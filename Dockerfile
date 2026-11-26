FROM rust:1.93-bookworm AS builder
WORKDIR /src
COPY . .
RUN cargo build --release --bin kuku-relay

FROM debian:bookworm-slim AS runtime
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --home /app --create-home kuku
WORKDIR /app
COPY --from=builder /src/target/release/kuku-relay /usr/local/bin/kuku-relay
USER kuku
ENV RELAY_MODE=self_hosted RELAY_HOST=0.0.0.0 RELAY_PORT=17690
EXPOSE 17690
HEALTHCHECK --interval=15s --timeout=5s --start-period=5s --retries=3 CMD curl -fsS http://127.0.0.1:17690/healthz || exit 1
ENTRYPOINT ["/usr/local/bin/kuku-relay"]
