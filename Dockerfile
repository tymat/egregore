# Egregore container toolchain.
#
# Dev / test (everything runs in here — not on the host):
#   docker build -t egregore:dev --target dev .
#   docker run --rm \
#     -v egregore-cargo:/usr/local/cargo/registry \
#     -v egregore-target:/build/target \
#     egregore:dev cargo test --workspace
#   (same recipe for `cargo clippy --workspace --all-targets` etc.)
#
# Release image (hub or leaf; config via -c):
#   docker build -t egregore:latest .
#   docker run --rm egregore:latest --version
#   see docker-compose.yml for a full hub example

# ------------------------------------------------------------------
# Stage 1: dev — the toolchain plus sources for interactive use
# ------------------------------------------------------------------
FROM rust:1-bookworm AS dev
WORKDIR /build
COPY Cargo.toml Cargo.lock ./
COPY crates/ crates/
COPY src/ src/
# Bash + git for interactive digging; ca-certificates for any fetch.
RUN apt-get update \
    && apt-get install -y --no-install-recommends git ca-certificates \
    && rm -rf /var/lib/apt/lists/*
# Non-root builder: the config loader refuses to run as root by
# design, and tests exercise that. The pre-created cache dirs hand
# the named volumes (egregore-cargo / egregore-target) the right
# ownership on first mount.
RUN useradd --create-home --uid 1000 dev \
    && mkdir -p /usr/local/cargo/registry /build/target \
    && chown -R dev:dev /usr/local/cargo/registry /build
USER dev
CMD ["bash"]

# ------------------------------------------------------------------
# Stage 2: builder — release compile with cache mounts
# ------------------------------------------------------------------
FROM dev AS builder
# Cache mounts are created root-owned and shadow the chowned layer
# dirs, so they carry the dev uid/gid explicitly; the binary stages
# into the (dev-owned) workdir because /usr/local/bin is root land.
RUN --mount=type=cache,target=/usr/local/cargo/registry,uid=1000,gid=1000 \
    --mount=type=cache,target=/build/target,uid=1000,gid=1000 \
    cargo build --release --workspace \
    && cp target/release/egregore /build/egregore

# ------------------------------------------------------------------
# Stage 3: runtime — lean bot image
# ------------------------------------------------------------------
FROM debian:bookworm-slim AS runtime
# ca-certificates for IRC TLS (webpki-roots covers the IRC client,
# but apt/git/ops tooling may want system roots); openssh-client for
# key generation during enrollment on leaf containers.
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        ca-certificates openssh-client \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --create-home --shell /usr/sbin/nologin egregore
COPY --from=builder /build/egregore /usr/local/bin/egregore
# State, hostkeys, and configs live under /var/lib/egregore (mount a
# volume to persist them).
RUN mkdir -p /var/lib/egregore && chown egregore:egregore /var/lib/egregore
USER egregore
WORKDIR /var/lib/egregore
# Hub SSH (4488) and the TLS web plane (8443).
EXPOSE 4488 8443
ENTRYPOINT ["/usr/local/bin/egregore"]
CMD ["--help"]
