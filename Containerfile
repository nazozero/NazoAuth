# syntax=docker/dockerfile:1.29.0@sha256:572cebbc2b15e6f84c077742952674889cb63cd5e9b80abdffcbe587b6f19183

FROM docker.io/library/rust:1.100.0-slim@sha256:6f14b2b4b278ec0d50aa1d69541c304ce0f95e0f6268487aa9924af1c2e9aebe AS build-base

ENV RUSTUP_TOOLCHAIN=1.100.0

WORKDIR /app

RUN mkdir -p /usr/local/cargo \
    && printf '[registries.crates-io]\nprotocol = "sparse"\n' > /usr/local/cargo/config.toml \
    && apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates git make perl \
    && rm -rf /var/lib/apt/lists/*

COPY Cargo.toml Cargo.lock rust-toolchain.toml .env.yaml.example ./
COPY .cargo/config.toml ./.cargo/config.toml
COPY crates ./crates
COPY examples/hyper-embedding ./examples/hyper-embedding
COPY examples/axum-embedding ./examples/axum-embedding
COPY migrations ./migrations
COPY tests/contracts/migrations.sha256 ./tests/contracts/migrations.sha256

FROM build-base AS product-builder

# The cargo target cache mount is keyed by source identity: --no-cache does
# not clear BuildKit cache mounts, and a shared id lets cargo ship a binary
# fingerprinted from a previously built tree. Registry/git mounts stay
# shared — they are already content-addressed downloads.
ARG SOURCE_SHA=unknown

RUN --mount=type=cache,id=nazoauth-cargo-registry,target=/usr/local/cargo/registry,sharing=locked \
    --mount=type=cache,id=nazoauth-cargo-git,target=/usr/local/cargo/git,sharing=locked \
    --mount=type=cache,id=nazoauth-target-${SOURCE_SHA},target=/app/target,sharing=locked \
    cargo build --release --locked \
      --package nazo-server --bin nazoauth \
    && install -Dm755 target/release/nazoauth /out/nazoauth \
    && printf "%s" "${SOURCE_SHA}" > /out/source-sha

FROM docker.io/library/debian:trixie-slim@sha256:a72b4433de1cf7d6bae0c4cee74d0547f58601a643b3375f070c51600d63b6b2 AS runtime-base

# Security fixes not yet in the pinned base digest are installed at exact
# versions (Renovate-managed); never blanket-upgrade the runtime image.
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        ca-certificates \
        gzip=1.13-1+deb13u1 \
        libc-bin=2.41-12+deb13u6 \
        libc6=2.41-12+deb13u6 \
        libpcre2-8-0=10.46-1~deb13u3 \
        libsqlite3-0=3.46.1-7+deb13u2 \
        libzstd1=1.5.7+dfsg-1+deb13u1 \
        login.defs=1:4.17.5-0+deb13u1 \
        passwd=1:4.17.5-0+deb13u1 \
        perl-base=5.40.1-6+deb13u1 \
        zlib1g=1:1.3.dfsg+really1.3.1-1+deb13u1 \
    && groupadd --gid 10001 nazoauth \
    && useradd --uid 10001 --gid 10001 --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin nazoauth \
    && rm -rf /var/lib/apt/lists/*

COPY LICENSE NOTICE /usr/share/doc/nazoauth/

WORKDIR /app

FROM runtime-base AS runtime

ARG SOURCE_SHA=unknown
LABEL org.opencontainers.image.revision="${SOURCE_SHA}"

COPY --from=product-builder /out/nazoauth /usr/local/bin/nazoauth
COPY --from=product-builder /out/source-sha /etc/nazoauth-source-sha

USER 10001:10001

EXPOSE 8000

CMD ["nazoauth", "server"]

FROM runtime-base AS release-export

COPY --from=product-builder /out/nazoauth /usr/local/bin/nazoauth

FROM runtime AS development-runtime

COPY --from=product-builder /app/.env.yaml.example /app/.env.yaml

FROM docker.io/library/postgres:18.7@sha256:2ea8630df176ad090ec92136dee850397c5af8781e4bcf2e4162593691c61bbc AS compose-postgres

COPY --chmod=0555 deploy/compose/initialize-postgres.sh /docker-entrypoint-initdb.d/initialize-nazoauth-runtime.sh

FROM development-runtime AS perf-runtime

USER 0:0
RUN install -d -o 10001 -g 10001 /var/lib/nazo_oauth
USER 10001:10001

COPY perf/env.yaml /app/.env.yaml
