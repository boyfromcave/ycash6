# Copyright (c) 2026 The Ycash developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://www.opensource.org/licenses/mit-license.php .
#
# The official ycashd image, built from this tree. Build context = the repository root:
#   docker build -f contrib/docker/ycashd/Dockerfile -t ycash/ycashd:local .
# Stage 1 (ubuntu 22.04, the release matrix's tier-1 native host) runs zcutil/build.sh with the
# depends system; depends/built, depends/sources, ccache and the cargo registry live in BuildKit
# cache mounts, so the first build is 1-2 h on a laptop and a rebuild after a source change is
# minutes. Stage 2 carries only the three binaries. ycashd 6.x embeds the Sapling parameters
# (zcutil/fetch-params.sh only fetches the optional Sprout file), so nothing else is needed.
# Runs as uid 2001 with the datadir at /var/lib/ycash; contrib/docker/ycashd/entrypoint.sh
# turns YCASHD_* environment variables into ycash.conf (README.md there).
FROM ubuntu:22.04 AS builder
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
      build-essential pkg-config libc6-dev m4 autoconf libtool libncurses-dev unzip git \
      python3 python3-zmq zlib1g-dev curl bsdmainutils automake libtinfo5 ccache ca-certificates \
 && rm -rf /var/lib/apt/lists/*
# The Yugen helpers (src/Makefile.yugen.include) run bare `cargo` as the rustup proxy, each with its
# own rust-toolchain.toml, so the builder carries rustup with no default toolchain; RUSTUP_AUTO_INSTALL
# lets the proxy install each pinned toolchain on first use (ycashd's own Rust still comes from depends).
ENV RUSTUP_HOME=/opt/rustup CARGO_HOME=/root/.cargo PATH=/root/.cargo/bin:$PATH RUSTUP_AUTO_INSTALL=1
# rustup-init pinned by version and SHA-256 (no unverified curl | sh).
ARG RUSTUP_VERSION=1.28.2
ARG RUSTUP_SHA256=20a06e644b0d9bd2fbdbfd52d42540bdde820ea7df86e92e533c073da0cdd43c
RUN curl --proto '=https' --tlsv1.2 -sSfo /tmp/rustup-init \
      https://static.rust-lang.org/rustup/archive/${RUSTUP_VERSION}/x86_64-unknown-linux-gnu/rustup-init \
 && echo "${RUSTUP_SHA256}  /tmp/rustup-init" | sha256sum -c - \
 && chmod +x /tmp/rustup-init && /tmp/rustup-init -y --profile minimal --default-toolchain none && rm /tmp/rustup-init \
 && rustup --version
# b2verify is built from a copy outside /src: the tree's .cargo config replaces crates-io with
# depends' vendored sources, which lack b2verify's locked crates. The copy takes the helper's
# code-generation flags (contrib/yugen-leafverify/.cargo/config.toml: carry-less multiply on x86-64,
# AES/PMULL on aarch64 Linux), as the release build gets them by building inside that directory.
WORKDIR /src
COPY . .
ARG JOBS=4
ENV CCACHE_DIR=/root/.cache/ccache
RUN --mount=type=cache,id=ycash6-depends-built,target=/src/depends/built \
    --mount=type=cache,id=ycash6-depends-sources,target=/src/depends/sources \
    --mount=type=cache,id=ycash6-ccache,target=/root/.cache/ccache \
    --mount=type=cache,id=ycash6-cargo,target=/root/.cargo/registry \
    ./zcutil/build.sh -j${JOBS} \
 && mkdir -p /out && cp src/ycashd src/ycash-cli src/ycash-tx /out/ \
 && if [ -f src/yugen/leaf.cpp ]; then \
      for b in yugen-leafverify yugen-sendbuild yewd-yugen; do cp src/$b /out/ || { echo "missing Yugen helper $b"; exit 1; }; done \
   && sh contrib/yugen-leafverify/scripts/deps.sh >/dev/null \
   && d=contrib/yugen-leafverify/deps/yugen-proof-b2 \
   && want=$(awk '$1=="yugen-proof-b2"{print $3}' contrib/yugen-leafverify/PINS) \
   && [ "$(git -C "$d" rev-parse HEAD)" = "$want" ] \
   && rm -rf /tmp/b2 && cp -a "$d" /tmp/b2 \
   && mkdir -p /tmp/b2/.cargo && cp contrib/yugen-leafverify/.cargo/config.toml /tmp/b2/.cargo/config.toml \
   && (cd /tmp/b2 && env -u RUSTC -u RUSTFLAGS -u CARGO_ENCODED_RUSTFLAGS -u RUSTUP_TOOLCHAIN -u CARGO_TARGET_DIR \
        cargo build --release --locked --features cat1t,blake3 --bin b2verify --target-dir target) \
   && cp /tmp/b2/target/release/b2verify /out/; \
   fi \
 && strip /out/*

FROM ubuntu:22.04
# python3 and minisign: ycash-bootstrap (YCASHD_BOOTSTRAP, testnet plan §4.4) frames a bundle in Python and
# checks the owner's minisign signature on its SHA256SUMS. Ubuntu 22.04 has no minisign package
# (it arrived in 24.04), so the runtime stage installs the upstream static binary (0.11 or later).
ARG TARGETARCH
ARG MINISIGN_VERSION=0.12
ARG MINISIGN_SHA256=9a599b48ba6eb7b1e80f12f36b94ceca7c00b7a5173c95c3efc88d9822957e73
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates libtinfo5 curl jq netcat-openbsd python3 \
 && rm -rf /var/lib/apt/lists/* \
 && case "$TARGETARCH" in amd64) arch=x86_64 ;; arm64) arch=aarch64 ;; *) echo "unsupported TARGETARCH=$TARGETARCH" >&2; exit 1 ;; esac \
 && curl -fsSL -o /tmp/minisign.tar.gz "https://github.com/jedisct1/minisign/releases/download/${MINISIGN_VERSION}/minisign-${MINISIGN_VERSION}-linux.tar.gz" \
 && echo "${MINISIGN_SHA256}  /tmp/minisign.tar.gz" | sha256sum -c - \
 && tar -xzf /tmp/minisign.tar.gz -C /tmp \
 && install -m 0755 "/tmp/minisign-linux/${arch}/minisign" /usr/local/bin/minisign \
 && rm -rf /tmp/minisign.tar.gz /tmp/minisign-linux \
 && minisign -v \
 && useradd --home-dir /srv/ycash --create-home --uid 2001 --shell /bin/sh ycash \
 && mkdir -p /var/lib/ycash && chown -R ycash:ycash /srv/ycash /var/lib/ycash
COPY --from=builder /out/ /usr/local/bin/
COPY contrib/docker/ycashd/entrypoint.sh /usr/local/bin/ycashd-entrypoint
# ycash-bootstrap with the release key beside it, and the network profiles it reads (the same layout as the tree)
COPY contrib/bootstrap/ycash-bootstrap /usr/local/share/ycash/bootstrap/ycash-bootstrap
COPY contrib/bootstrap/keys/ /usr/local/share/ycash/bootstrap/keys/
COPY contrib/yellowback/profiles/ybprofile.py contrib/yellowback/profiles/*.toml /usr/local/share/ycash/yellowback/profiles/
RUN chmod +x /usr/local/bin/ycashd-entrypoint /usr/local/share/ycash/bootstrap/ycash-bootstrap \
 && ln -s /usr/local/share/ycash/bootstrap/ycash-bootstrap /usr/local/bin/ycash-bootstrap
USER ycash
ENV HOME=/srv/ycash
VOLUME ["/var/lib/ycash"]
EXPOSE 8832 8833 18832 18833
# Liveness: the RPC server answers getblockchaininfo. It answers while the node syncs, so a syncing
# node is healthy; it errors (-28) while the block index loads, which the start period covers on a
# mainnet datadir. ycash-cli takes its credentials and port from the same ycash.conf the entrypoint
# wrote (or the mounted YCASHD_CONF; with no rpcpassword there, the datadir's .cookie), so nothing
# secret is on a command line, and reaches ycashd on loopback, which ycashd always allows. Docker
# only reports the status; Kubernetes ignores it and uses its own probes (ycash-infra).
HEALTHCHECK --interval=60s --timeout=30s --start-period=30m --retries=3 \
  CMD d="${YCASHD_DATADIR:-/var/lib/ycash}"; \
      ycash-cli -datadir="$d" -conf="${YCASHD_CONF:-$d/ycash.conf}" -rpcclienttimeout=25 getblockchaininfo >/dev/null || exit 1
ENTRYPOINT ["ycashd-entrypoint"]
