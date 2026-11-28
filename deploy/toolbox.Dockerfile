# Pulse toolbox: every tool the project needs (Go, Rust + wasm, Node, PostgreSQL 16,
# Redis 7), so a machine with only Docker can build, test and run Pulse.
# The source is bind-mounted at /work at run time (see `make docker-review`);
# nothing from the repository is copied into the image.
FROM node:22-bookworm-slim AS node

FROM ubuntu:24.04
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates curl git make build-essential pkg-config libssl-dev openssl \
      postgresql-16 redis-server procps iproute2 \
    && rm -rf /var/lib/apt/lists/*

COPY --from=node /usr/local/bin/node /usr/local/bin/node
COPY --from=node /usr/local/lib/node_modules /usr/local/lib/node_modules
RUN ln -s /usr/local/lib/node_modules/npm/bin/npm-cli.js /usr/local/bin/npm \
 && ln -s /usr/local/lib/node_modules/npm/bin/npx-cli.js /usr/local/bin/npx

ARG GO_VERSION=1.24.7
RUN curl -fsSL "https://go.dev/dl/go${GO_VERSION}.linux-$(dpkg --print-architecture).tar.gz" | tar -C /usr/local -xz
ENV PATH=/usr/local/go/bin:/root/go/bin:/root/.cargo/bin:$PATH

ARG RUST_VERSION=1.97.0
RUN curl -fsSL https://sh.rustup.rs | sh -s -- -y --profile minimal --default-toolchain "${RUST_VERSION}" \
 && rustup target add wasm32-unknown-unknown \
 && cargo install wasm-bindgen-cli --version 0.2.100 --locked \
 && rm -rf /root/.cargo/registry /root/.cargo/git

# Public review mode (scripts/review-public.sh): Cloudflare quick tunnel
# (default, no account) and the ngrok agent library for a stable static
# domain (NGROK_AUTHTOKEN + NGROK_DOMAIN). Both pinned to exact versions.
ARG CLOUDFLARED_VERSION=2025.8.1
RUN curl -fsSL -o /usr/local/bin/cloudflared \
      "https://github.com/cloudflare/cloudflared/releases/download/${CLOUDFLARED_VERSION}/cloudflared-linux-$(dpkg --print-architecture)" \
 && chmod +x /usr/local/bin/cloudflared && cloudflared --version
ARG NGROK_JS_VERSION=1.8.1
RUN mkdir -p /opt/pulse-tools && cd /opt/pulse-tools \
 && npm install --no-audit --no-fund --save-exact "@ngrok/ngrok@${NGROK_JS_VERSION}"

# The repository is bind-mounted from the host with the host's file owner.
RUN git config --system --add safe.directory /work

WORKDIR /work
CMD ["bash"]
