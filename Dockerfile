FROM rust:1.85-slim AS builder

RUN apt-get update && apt-get install -y --no-install-recommends \
    pkg-config libssl-dev ca-certificates && rm -rf /var/lib/apt/lists/*

WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src ./src
COPY assets ./assets
COPY wallet ./wallet
RUN cargo build --release --locked --bin quantacore

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates curl && rm -rf /var/lib/apt/lists/*

COPY --from=builder /src/target/release/quantacore /usr/local/bin/quantacore
VOLUME ["/data"]
EXPOSE 9333

ENTRYPOINT ["/usr/local/bin/quantacore"]
CMD ["node", "--data-dir", "/data", "--bind", "0.0.0.0:9333", "--peer", "157.20.183.142:9333"]
