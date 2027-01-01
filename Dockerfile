# syntax=docker/dockerfile:1.7@sha256:a57df69d0ea827fb7266491f2813635de6f17269be881f696fbfdf2d83dda33e

# Pinned to the linux/amd64 manifest digest for rust:1.100.1-bookworm.
FROM rust:1.100.1-bookworm@sha256:0a933300da219c824fb1c34a4ffef9a6579eaab7ddbf175c3f8db68ddab345c6 AS builder

WORKDIR /app

# Copy only workspace and crate manifests first so dependency compilation is
# cached in a BuildKit image layer exported by type=gha across CI runs.
COPY Cargo.toml Cargo.lock ./
COPY crates/foundry-acp-normaliser/Cargo.toml crates/foundry-acp-normaliser/Cargo.toml
COPY crates/foundry-delivery/Cargo.toml crates/foundry-delivery/Cargo.toml
COPY crates/foundry-encrypted-sync/Cargo.toml crates/foundry-encrypted-sync/Cargo.toml
COPY crates/foundry-interaction-router/Cargo.toml crates/foundry-interaction-router/Cargo.toml
COPY crates/foundry-k8s-runtime/Cargo.toml crates/foundry-k8s-runtime/Cargo.toml
COPY crates/foundry-mcp/Cargo.toml crates/foundry-mcp/Cargo.toml
COPY crates/foundry-session/Cargo.toml crates/foundry-session/Cargo.toml
COPY crates/foundry-stop-hook/Cargo.toml crates/foundry-stop-hook/Cargo.toml
COPY crates/foundry-validator/Cargo.toml crates/foundry-validator/Cargo.toml

RUN for crate in foundry-acp-normaliser foundry-delivery foundry-encrypted-sync foundry-interaction-router foundry-k8s-runtime foundry-mcp foundry-session foundry-stop-hook foundry-validator; do \
      mkdir -p "crates/${crate}/src"; \
      echo 'pub fn _stub() {}' > "crates/${crate}/src/lib.rs"; \
    done && \
    mkdir -p crates/foundry-mcp/src/bin crates/foundry-k8s-runtime/src/bin && \
    echo 'fn main() {}' > crates/foundry-mcp/src/main.rs && \
    echo 'fn main() {}' > crates/foundry-k8s-runtime/src/bin/foundry-k8s-runtime.rs && \
    echo 'fn main() {}' > crates/foundry-k8s-runtime/src/bin/foundry-t3-shim.rs && \
    cargo build --release --locked --package foundry-k8s-runtime --bin foundry-k8s-runtime --bin foundry-t3-shim && \
    rm -rf crates/*/src

COPY crates/ crates/

# Touch workspace source files so Cargo never treats the earlier stub artifacts as fresh.
RUN find crates -name '*.rs' -exec touch {} + && \
    cargo build --release --locked --package foundry-k8s-runtime --bin foundry-k8s-runtime --bin foundry-t3-shim && \
    install -D -m 0755 target/release/foundry-k8s-runtime /out/foundry-k8s-runtime && \
    install -D -m 0755 target/release/foundry-t3-shim /out/foundry-t3-shim

FROM debian:bookworm-slim@sha256:8fc23199a66929a35c183c2592c022cd5a99f07fd512fc0e1b9cee4b7329fe2c AS runtime

RUN groupadd --system --gid 65532 nonroot && \
    useradd --system --uid 65532 --gid 65532 --home-dir /nonexistent --no-create-home --shell /usr/sbin/nologin nonroot

COPY --from=builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=builder /out/foundry-k8s-runtime /usr/local/bin/foundry-k8s-runtime
COPY --from=builder /out/foundry-t3-shim /usr/local/bin/foundry-t3-shim

# Pre-create T3 binaryPath provider symlinks. When copying from an initContainer,
# either copy both /usr/local/bin/foundry-t3-shim and /usr/local/bin/t3-providers,
# or dereference links with `cp -L`.
RUN mkdir -p /usr/local/bin/t3-providers && \
    for p in claude codex gemini agy antigravity opencode cursor cursor-agent kimi grok zcode; do \
      ln -s /usr/local/bin/foundry-t3-shim "/usr/local/bin/t3-providers/${p}"; \
    done

USER 65532:65532

STOPSIGNAL SIGTERM

ENTRYPOINT ["/usr/local/bin/foundry-k8s-runtime"]
