# The headless holder's container image — the organization's credential
# custodian for the business wallet (the headless design v0.2's first
# milestone: engine-core embed + sealed store + softkey custody + policy
# consent + the WMP peer).
#
# Build from the repo root:
#
#   docker build -t sirosfoundation/headless-holder .
#
# The binary is static (musl), the image is FROM scratch, and the holder
# reads its configuration from HOLDER_* env vars (the admin API on
# HOLDER_API_ADDR, the engine's WMP surface on HOLDER_LISTEN_ADDR). The
# store and the WSCD keys persist under /data/holder (mount a volume for
# anything that survives a restart).
#
# The engine crates are git deps on siros-wallet-core, so this build needs
# network access to github.com to fetch them.

FROM rust:1.99.1-slim AS builder
WORKDIR /build

RUN rustup target add x86_64-unknown-linux-musl \
    && apt-get update \
    && apt-get install -y --no-install-recommends musl-tools git \
    && rm -rf /var/lib/apt/lists/*

COPY Cargo.toml Cargo.lock ./
COPY src/ src/
COPY tests/ tests/
RUN cargo build --release --locked --target x86_64-unknown-linux-musl

# Scratch has no loader: refuse a binary that needs one.
RUN bin=target/x86_64-unknown-linux-musl/release/engine-adapter-headless; \
    if readelf -d "$bin" | grep -q NEEDED || readelf -l "$bin" | grep -q 'program interpreter'; then \
      readelf -d "$bin"; echo "engine-adapter-headless is not statically linked" >&2; exit 1; \
    fi

# The image's whole filesystem besides the binary: the nonroot user
# (uid 65532) and a sticky /tmp. No CA bundle: the TLS clients build with
# webpki-roots compiled in and never read /etc/ssl.
RUN mkdir -p /rootfs/etc /rootfs/tmp /holder-data \
    && echo 'nonroot:x:65532:65532:nonroot:/nonexistent:/sbin/nologin' > /rootfs/etc/passwd \
    && echo 'nonroot:x:65532:' > /rootfs/etc/group \
    && chmod 1777 /rootfs/tmp

FROM scratch
COPY --from=builder /rootfs/ /
# The store's directory, owned by the nonroot user: the volumeless first
# boot has no /data/holder until the seal's open makes it, and the image
# has no mkdir for the binary to call. A production volume overlays this.
COPY --from=builder --chown=65532:65532 /holder-data /data/holder
COPY --from=builder /build/target/x86_64-unknown-linux-musl/release/engine-adapter-headless /usr/local/bin/headless-holder
USER 65532:65532

EXPOSE 8780 8781
ENV HOLDER_LISTEN_ADDR=0.0.0.0:8780
ENV HOLDER_API_ADDR=127.0.0.1:8781
ENV HOLDER_STORE_PATH=/data/holder/store.json
ENV HOLDER_WSCD_PATH=/data/holder/wscd-keys.json

ENTRYPOINT ["/usr/local/bin/headless-holder"]
