# syntax=docker/dockerfile:1
FROM rust:1-bookworm AS builder
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
RUN cargo build --release --locked -p feral-cli \
    && strip target/release/feral

FROM debian:bookworm-slim
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --create-home --uid 10001 --home-dir /home/feral \
        --shell /usr/sbin/nologin feral
COPY --from=builder /src/target/release/feral /usr/local/bin/feral
WORKDIR /work
USER feral
ENTRYPOINT ["feral"]
CMD ["proxy", "--config", "/work/configs/engagement.toml", "--bind", "0.0.0.0:8888", "--allow-remote"]
