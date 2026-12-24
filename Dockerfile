# syntax=docker/dockerfile:1
#
# FERAL: one lean runtime image with FERAL, nuclei and semgrep.
#
# Three stages so nothing heavy lands in the final image:
#   1. builder  - compiles `feral` once, in release mode.
#   2. tools    - downloads the *prebuilt* pinned nuclei release (no Go
#                 toolchain, no `go install`) and installs semgrep into an
#                 isolated venv under /opt/semgrep.
#   3. runtime  - debian-slim plus three artifacts: feral, nuclei, /opt/semgrep.
#
# `docker compose up --build` therefore stays in the ~1 minute range instead of
# spending several minutes compiling nuclei from source into a >1.5 GB image.

# ---------------------------------------------------------------------------
# 1. Build FERAL.
# ---------------------------------------------------------------------------
FROM rust:1-bookworm AS builder
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
RUN cargo build --release --locked -p feral-cli \
    && strip target/release/feral

# ---------------------------------------------------------------------------
# 2. Fetch the pinned nuclei binary and build the semgrep venv.
# ---------------------------------------------------------------------------
FROM debian:bookworm-slim AS tools

# Pinned release + checksum of nuclei_<version>_linux_amd64.zip. Bump both
# together; the download is rejected if the digest does not match.
ARG NUCLEI_VERSION=3.11.1
ARG NUCLEI_SHA256=ea63d4ae232808cd7c6bc00d0142428e231fab59dae01042246097d195835ab6

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl unzip \
        python3 python3-venv \
    && rm -rf /var/lib/apt/lists/*

RUN curl -fsSL -o /tmp/nuclei.zip \
        "https://github.com/projectdiscovery/nuclei/releases/download/v${NUCLEI_VERSION}/nuclei_${NUCLEI_VERSION}_linux_amd64.zip" \
    && echo "${NUCLEI_SHA256}  /tmp/nuclei.zip" | sha256sum -c - \
    && mkdir -p /out \
    && unzip -q /tmp/nuclei.zip -d /out \
    && chmod +x /out/nuclei \
    && rm /tmp/nuclei.zip \
    && /out/nuclei -version

RUN python3 -m venv /opt/semgrep \
    && /opt/semgrep/bin/pip install --no-cache-dir --upgrade pip \
    && /opt/semgrep/bin/pip install --no-cache-dir semgrep==1.190.0 \
    && /opt/semgrep/bin/semgrep --version

# ---------------------------------------------------------------------------
# 3. Runtime: only the binaries and the semgrep venv.
# ---------------------------------------------------------------------------
FROM debian:bookworm-slim

# semgrep lives in a venv, so put its bin on PATH: Command::new("semgrep")
# must resolve for the non-root user without an ENOENT.
ENV PATH="/opt/semgrep/bin:${PATH}" \
    HOME=/home/feral \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_NO_CACHE_DIR=1

# python3 is the interpreter the copied venv points at; libgomp1 is a semgrep
# runtime dependency.
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates python3 libgomp1 \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --create-home --uid 10001 --home-dir /home/feral \
        --shell /usr/sbin/nologin feral \
    && mkdir -p /home/feral/.config /home/feral/.semgrep /work/reports /work/state \
    && chown -R feral:feral /home/feral /work

COPY --from=tools /out/nuclei /usr/local/bin/nuclei
COPY --from=tools /opt/semgrep /opt/semgrep
COPY --from=builder /src/target/release/feral /usr/local/bin/feral

# The entrypoint starts as root only long enough to chown the bind mounts and
# pick up the mounted docker socket's gid, then execs `feral`.
COPY entrypoint.sh /usr/local/bin/entrypoint.sh
RUN chmod 0755 /usr/local/bin/entrypoint.sh

WORKDIR /work
USER feral
ENTRYPOINT ["feral"]
