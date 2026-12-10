# syntax=docker/dockerfile:1

# Build a static-ish Linux binary. The runtime image only needs iproute2 and
# nftables so the container can create its TUN device and NAT rules; run it with
# --network host and --cap-add NET_ADMIN.
FROM rust:bookworm AS builder
WORKDIR /src

COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
COPY packaging ./packaging

ARG VERSION=dev
ENV OTAILROUTER_VERSION=${VERSION}

RUN cargo build --release --locked --bin otailrouter

FROM debian:bookworm-slim AS runtime
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates iproute2 nftables \
    && rm -rf /var/lib/apt/lists/*

COPY --from=builder /src/target/release/otailrouter /usr/local/bin/otailrouter

ENTRYPOINT ["otailrouter"]
CMD ["--help"]
