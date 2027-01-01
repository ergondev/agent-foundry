# syntax=docker/dockerfile:1.7@sha256:a57df69d0ea827fb7266491f2813635de6f17269be881f696fbfdf2d83dda33e

# Pinned to the linux/amd64 manifest digest (Docker Hub returns 404 when pulling the index digest directly for rust:1.100.1-bookworm).
FROM rust:1.100.1-bookworm@sha256:0a933300da219c824fb1c34a4ffef9a6579eaab7ddbf175c3f8db68ddab345c6 AS builder

WORKDIR /app
COPY Cargo.toml Cargo.lock ./
COPY crates/ crates/
COPY specs/ specs/
COPY schemas/ schemas/

RUN --mount=type=cache,target=/usr/local/cargo/registry,sharing=locked \
    --mount=type=cache,target=/usr/local/cargo/git,sharing=locked \
    --mount=type=cache,target=/app/target,sharing=locked \
    cargo build --release --locked --package foundry-k8s-runtime --bin foundry-k8s-runtime --bin foundry-t3-shim && \
    install -D -m 0755 target/release/foundry-k8s-runtime /out/foundry-k8s-runtime && \
    install -D -m 0755 target/release/foundry-t3-shim /out/foundry-t3-shim

FROM debian:bookworm-slim@sha256:8fc23199a66929a35c183c2592c022cd5a99f07fd512fc0e1b9cee4b7329fe2c AS runtime

RUN groupadd --system --gid 65532 nonroot && \
    useradd --system --uid 65532 --gid 65532 --home-dir /nonexistent --no-create-home --shell /usr/sbin/nologin nonroot

COPY --from=builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=builder /out/foundry-k8s-runtime /usr/local/bin/foundry-k8s-runtime
COPY --from=builder /out/foundry-t3-shim /usr/local/bin/foundry-t3-shim

# Pre-create T3 binaryPath provider symlinks so Kubernetes pods can either
# run this image directly or copy /usr/local/bin/t3-providers in an initContainer.
RUN mkdir -p /usr/local/bin/t3-providers && \
    for p in claude codex gemini agy antigravity opencode cursor cursor-agent; do \
      ln -s /usr/local/bin/foundry-t3-shim "/usr/local/bin/t3-providers/${p}"; \
    done

USER 65532:65532

STOPSIGNAL SIGTERM

ENTRYPOINT ["/usr/local/bin/foundry-k8s-runtime"]
