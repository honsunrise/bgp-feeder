# syntax=docker/dockerfile:1

FROM rust:1.100.1-alpine@sha256:b8769b1979dc43609b76fbdedeef1cf9eab05958d18dea18cf8a73e6f50a4ba8 AS builder
ARG TARGETARCH
RUN apk add --no-cache musl-dev cmake make
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src ./src
RUN case "${TARGETARCH}" in \
      amd64) target="x86_64-unknown-linux-musl" ;; \
      arm64) target="aarch64-unknown-linux-musl" ;; \
      *) echo "Unsupported TARGETARCH: ${TARGETARCH}" >&2; exit 1 ;; \
    esac && \
    RUSTFLAGS="-C target-feature=+crt-static" cargo build --release --locked --target "${target}" && \
    cp "/src/target/${target}/release/bgp-feeder" /bgp-feeder

FROM scratch
LABEL org.opencontainers.image.title="bgp-feeder" \
      org.opencontainers.image.description="Lightweight unidirectional BGP-4/MP-BGP route feeder in Rust" \
      org.opencontainers.image.source="https://github.com/honsunrise/bgp-feeder" \
      org.opencontainers.image.licenses="MIT OR Apache-2.0"
COPY --from=builder /bgp-feeder /bgp-feeder
ENTRYPOINT ["/bgp-feeder"]
CMD ["--config", "/config/config.toml"]
