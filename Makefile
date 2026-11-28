# Pulse reference implementation — top-level build.
#
# Conventions: every component has test-<name> (and optionally build-<name>,
# lint-<name>). `make test` runs all unit + integration suites against the
# local data plane started by scripts/dev-up.sh.

SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
.DEFAULT_GOAL := help

export GOTOOLCHAIN := local
# make test treats missing Postgres/Redis as a failure, not a skip.
export PULSE_REQUIRE_INFRA := 1

GO_MODULES := ./services/... ./tests/acceptance/... ./tests/simdriver/...

.PHONY: help review docker-toolbox docker-review docker-test docker-shell setup dev-up dev-down keys build test acceptance lint secret-scan test-devices-a \
        build-rust test-rust lint-rust test-core test-sealed build-wasm test-wasm \
        build-go test-go lint-go \
        build-web test-web lint-web run stop \
        test-sim test-scripts test-platform test-bav test-bav-attest test-auth test-gateway test-e2ee test-messaging test-grace test-queue-lifecycle test-client-messaging test-grace-client test-social test-reactions-feed test-web-messaging test-web-ui test-review-public review-public docker-review-public demo-peer build-client build-bav clean

help: ## List targets
	@grep -hE '^[a-zA-Z0-9_-]+:.*## ' $(MAKEFILE_LIST) | awk -F':.*## ' '{printf "  %-16s %s\n", $$1, $$2}'

setup: ## Start Postgres/Redis, generate dev keys, fetch deps
	scripts/dev-up.sh
	scripts/gen-dev-keys.sh
	cargo fetch --quiet
	go mod download
	cd web && npm ci --no-audit --no-fund --silent

dev-up: ## Start local Postgres 16 + Redis 7 under .dev/
	scripts/dev-up.sh

dev-down: ## Stop local Postgres + Redis (keeps data)
	scripts/dev-down.sh

keys: ## Generate dev keys into .dev/keys (gitignored)
	scripts/gen-dev-keys.sh

build: build-rust build-go build-web ## Build everything

test: dev-up test-scripts build-bav build-client test-rust test-wasm test-sim test-go test-web ## All unit + integration tests
	@echo "make test: all suites passed"

acceptance: dev-up ## End-to-end scenario suite
	go test -count=1 -v -run 'TestAcceptance' ./tests/acceptance/...

lint: secret-scan lint-rust lint-go lint-web ## Static checks

secret-scan: ## Fail if key material is tracked in git
	scripts/secret-scan.sh

test-scripts: ## Self-test dev scripts (idempotence, key paths, secret-scan negative test)
	scripts/test-scripts.sh

# ---------- Rust (crates/) ----------
build-rust:
	cargo build --workspace --quiet
test-rust: ## Rust workspace tests
	cargo test --workspace --quiet
test-core: ## Rust core + CLI: JCS, ids, payloads, digests, signatures, vectors
	cargo test -p pulse-core -p pulse-cli --quiet
test-sealed: ## Sealed Content, capsule, evidence tuple, recipient checks, CLI seal/open, WASM smoke
	cargo test -p pulse-core --test sealed --quiet
	cargo test -p pulse-core --lib --quiet
	cargo test -p pulse-cli --quiet
	$(MAKE) --no-print-directory test-wasm
build-wasm: ## Build pulse-wasm for Node (pkg-node) and the web client (web/pkg)
	scripts/build-wasm.sh
test-wasm: build-wasm ## Node smoke test: WASM reproduces Rust vectors
	node crates/pulse-wasm/tests/smoke.mjs
test-sim: ## Device simulator: Rust unit tests + Go driver tests against the CLI
	scripts/gen-dev-keys.sh
	cargo test -p pulse-sim --quiet
	cargo build -p pulse-sim -p pulse-cli --quiet
	cd tests/simdriver && go test -count=1 ./...
build-bav: ## Build the BAV binary (target/debug/pulse-bav)
	cargo build -p pulse-bav --quiet
test-bav: dev-up build-bav ## BAV: challenge service + VerifyAndConsume (Rust) and the Go bavclient against the real binary
	scripts/gen-dev-keys.sh
	cargo test -p pulse-bav --quiet
	cd services && PULSE_REQUIRE_BAV=1 PULSE_BAV_BIN=$(CURDIR)/target/debug/pulse-bav \
		go test -count=1 ./internal/bavclient/ ./internal/jcs/ ./migrations/
test-auth: dev-up ## Auth/Device service: OTP onboarding, FIRST enrollment, device ledger (real BAV + simulator + pulse-cli)
	scripts/gen-dev-keys.sh
	cargo build -p pulse-bav -p pulse-sim -p pulse-cli --quiet
	cargo test -p pulse-core --lib --quiet ledger
	cd services && go vet ./internal/auth/... ./internal/bavtest/ ./internal/server/ ./cmd/... && \
		PULSE_REQUIRE_INFRA=1 PULSE_REQUIRE_BAV=1 PULSE_BAV_BIN=$(CURDIR)/target/debug/pulse-bav \
		go test -count=1 ./internal/auth/... ./internal/server/ ./migrations/
test-devices-a: dev-up ## Device model I: flow A link/transfer, caps, revoke, sessions, re-login
	scripts/gen-dev-keys.sh
	cargo build -p pulse-bav -p pulse-sim -p pulse-cli --quiet
	cd services && go vet ./internal/auth/... ./internal/stacktest/ ./cmd/... && \
		PULSE_REQUIRE_INFRA=1 PULSE_REQUIRE_BAV=1 PULSE_BAV_BIN=$(CURDIR)/target/debug/pulse-bav \
		go test -count=1 -run 'DevicesA' ./internal/auth/... && \
		PULSE_REQUIRE_INFRA=1 PULSE_REQUIRE_BAV=1 PULSE_BAV_BIN=$(CURDIR)/target/debug/pulse-bav \
		go test -count=1 ./internal/keydir/ ./migrations/
test-gateway: dev-up ## API/WS gateway, challenge endpoint, gated write path, rate limits, fail-closed chaos tests
	scripts/gen-dev-keys.sh
	cargo build -p pulse-bav -p pulse-sim -p pulse-cli --quiet
	cd services && go vet ./internal/gateway/... ./internal/gated/... ./internal/ratelimit/ ./internal/chaos/ \
		./internal/stacktest/ ./internal/bavtest/ ./internal/server/ ./cmd/... && \
		PULSE_REQUIRE_INFRA=1 PULSE_REQUIRE_BAV=1 PULSE_BAV_BIN=$(CURDIR)/target/debug/pulse-bav \
		go test -count=1 ./internal/gateway/... ./internal/gated/... ./internal/ratelimit/ ./internal/server/ ./migrations/
test-e2ee: dev-up ## E2EE Key Directory + X3DH/Double Ratchet session layer (core, simulator, directory with real BAV)
	scripts/gen-dev-keys.sh
	cargo test -p pulse-core --quiet --test ratchet
	cargo test -p pulse-sim --quiet --test e2ee
	cargo build -p pulse-bav -p pulse-sim -p pulse-cli --quiet
	cd tests/simdriver && go vet ./...
	cd services && go vet ./internal/keydir/ ./internal/server/ ./internal/stacktest/ ./cmd/... && \
		PULSE_REQUIRE_INFRA=1 PULSE_REQUIRE_BAV=1 PULSE_BAV_BIN=$(CURDIR)/target/debug/pulse-bav \
		go test -count=1 ./internal/keydir/ ./migrations/
test-messaging: dev-up ## Messaging: MESSAGE_SEND, store-and-forward queue, WS delivery (real BAV)
	scripts/gen-dev-keys.sh
	cargo build -p pulse-bav -p pulse-sim -p pulse-cli --quiet
	cd services && go vet ./internal/messaging/ ./internal/gateway/ ./internal/server/ ./internal/stacktest/ ./cmd/... && \
		PULSE_REQUIRE_INFRA=1 PULSE_REQUIRE_BAV=1 PULSE_BAV_BIN=$(CURDIR)/target/debug/pulse-bav \
		go test -count=1 ./internal/messaging/ ./internal/gateway/ ./migrations/
test-grace: dev-up ## Grace period: policy, anchor grants, chain enforcement (BAV unit + real-stack WS tests)
	scripts/gen-dev-keys.sh
	cargo test -p pulse-bav --quiet --test grace
	cargo test -p pulse-bav --quiet --test webauthn webauthn_credential_never_anchors_grace
	cargo build -p pulse-bav -p pulse-sim -p pulse-cli --quiet
	cd services && go vet ./internal/grace/ ./internal/messaging/ ./internal/gated/ ./internal/bavclient/ && \
		PULSE_REQUIRE_INFRA=1 PULSE_REQUIRE_BAV=1 PULSE_BAV_BIN=$(CURDIR)/target/debug/pulse-bav \
		go test -count=1 ./internal/grace/ ./internal/messaging/ ./internal/gated/ ./migrations/
test-queue-lifecycle: dev-up ## Queue lifecycle: reaper, backstop, dormancy, retention, Merkle archive, reconciliation (real BAV)
	scripts/gen-dev-keys.sh
	cargo build -p pulse-bav -p pulse-sim -p pulse-cli --quiet
	cd services && gofmt -l internal/messaging | (! grep .) && \
		go vet ./internal/messaging/... ./internal/server/ ./internal/stacktest/ ./cmd/... && \
		PULSE_REQUIRE_INFRA=1 PULSE_REQUIRE_BAV=1 PULSE_BAV_BIN=$(CURDIR)/target/debug/pulse-bav \
		go test -count=1 ./internal/messaging/... ./migrations/
build-client: ## Build the client messaging engine CLI (target/debug/pulse-client)
	cargo build -p pulse-client --quiet
test-client-messaging: dev-up ## Client engine: §7.3 recipient checks, evidence store, badges, gaps, delete control; CLI end to end against the real stack
	scripts/gen-dev-keys.sh
	cargo test -p pulse-client --quiet
	cargo test -p pulse-core --quiet --test ratchet
	cargo build -p pulse-bav -p pulse-sim -p pulse-cli -p pulse-client --quiet
	cd services && gofmt -l internal/messaging | (! grep .) && go vet ./internal/messaging/ && \
		PULSE_REQUIRE_INFRA=1 PULSE_REQUIRE_BAV=1 PULSE_REQUIRE_CLIENT=1 PULSE_BAV_BIN=$(CURDIR)/target/debug/pulse-bav \
		go test -count=1 ./internal/messaging/ ./migrations/
test-grace-client: dev-up ## Grace client: quick-send state machine, fallback, recipient chain checks (+ real-stack grace tests)
	scripts/gen-dev-keys.sh
	cargo test -p pulse-client --quiet
	cargo build -p pulse-bav -p pulse-sim -p pulse-cli -p pulse-client --quiet
	cd services && gofmt -l internal/grace internal/messaging | (! grep .) && go vet ./internal/grace/ ./internal/messaging/ && \
		PULSE_REQUIRE_INFRA=1 PULSE_REQUIRE_BAV=1 PULSE_REQUIRE_CLIENT=1 PULSE_BAV_BIN=$(CURDIR)/target/debug/pulse-bav \
		go test -count=1 ./internal/grace/ ./internal/messaging/
test-social: dev-up ## Social graph, posts, edits, comments (real BAV, schema guards, DB roles)
	scripts/gen-dev-keys.sh
	cargo build -p pulse-bav -p pulse-sim -p pulse-cli --quiet
	cd services && gofmt -l internal/social internal/graph internal/db | (! grep .) && \
		go vet ./internal/social/ ./internal/graph/ ./internal/db/ && \
		PULSE_REQUIRE_INFRA=1 PULSE_REQUIRE_BAV=1 PULSE_BAV_BIN=$(CURDIR)/target/debug/pulse-bav \
		go test -count=1 ./internal/social/ ./internal/graph/ ./migrations/ && \
		PULSE_REQUIRE_INFRA=1 PULSE_REQUIRE_BAV=1 PULSE_BAV_BIN=$(CURDIR)/target/debug/pulse-bav \
		go test -count=1 -run TestBlockKillSwitchEndFrameAndNewAnchor ./internal/messaging/
test-reactions-feed: dev-up ## Reactions (single+batch), feed, media blob store, notify sink, rate limits
	scripts/gen-dev-keys.sh
	cargo build -p pulse-bav -p pulse-sim -p pulse-cli --quiet
	cd services && gofmt -l internal/social internal/feed internal/media internal/notify internal/ratelimit | (! grep .) && \
		go vet ./internal/social/ ./internal/feed/ ./internal/media/ ./internal/notify/ ./internal/ratelimit/ && \
		PULSE_REQUIRE_INFRA=1 PULSE_REQUIRE_BAV=1 PULSE_BAV_BIN=$(CURDIR)/target/debug/pulse-bav \
		go test -count=1 ./internal/social/ ./internal/feed/ ./internal/media/ ./internal/notify/ ./internal/ratelimit/ ./migrations/
	cargo test -p pulse-sim --quiet
	go test -count=1 -run 'TestOfflineOutboxBatch|TestBatchOneSignatureAndLimits' ./tests/simdriver/
test-bav-attest: ## BAV: enrollment attestation, trust profiles and WebAuthn verification
	scripts/gen-dev-keys.sh
	cargo test -p pulse-bav --quiet --test attest --test webauthn
	cargo test -p pulse-bav --quiet --lib

lint-rust:
	cargo fmt --all -- --check
	cargo clippy --workspace --all-targets --quiet -- -D warnings

# ---------- Go (services/, tests/acceptance) ----------
build-go:
	go build $(GO_MODULES)
test-go: ## Go unit + integration tests (needs dev-up)
	go test -count=1 ./services/...
	go test -count=1 -run 'TestRunner' ./tests/acceptance/...
	scripts/pulsed-smoke.sh
test-platform: dev-up ## Go platform: migrations, schema constraints, sessions/DPoP, events, clock, dev endpoints
	cd services && go vet ./...
	cd services && go test -count=1 ./internal/... ./migrations/...
	scripts/pulsed-smoke.sh
lint-go:
	@out=$$(gofmt -l services tests); if [ -n "$$out" ]; then echo "gofmt needed:"; echo "$$out"; exit 1; fi
	go vet $(GO_MODULES)

# ---------- Web (web/) ----------
web/node_modules: web/package-lock.json
	cd web && npm ci --no-audit --no-fund --silent
	@touch web/node_modules
# web/src/core/wasm.ts imports ../../pkg/pulse_wasm.js. web/pkg is a gitignored
# build output, so every target that typechecks or bundles the app builds the
# WASM package first (a clean checkout after `make setup` has no web/pkg).
build-web: web/node_modules build-wasm
	cd web && npm run --silent build
test-web: web/node_modules build-wasm ## Web client unit tests + Playwright e2e (virtual authenticator)
	cd web && npm test --silent
	cd web && npx tsc -p tsconfig.app.json
	PULSE_RUN_BUILD_ONLY=1 scripts/run.sh
	scripts/dev-up.sh && scripts/gen-dev-keys.sh
	cargo build -p pulse-bav -p pulse-sim -p pulse-cli --quiet
	cargo test -p pulse-bav --quiet --test webauthn
	cd services && PULSE_REQUIRE_INFRA=1 PULSE_REQUIRE_BAV=1 PULSE_BAV_BIN=$(CURDIR)/target/debug/pulse-bav \
		go test -count=1 -run 'WebEnroll' ./internal/auth/
	cd web && PULSE_RUN_SKIP_BUILD=1 node --test --test-concurrency=1 e2e/*.test.mjs
test-web-ui: web/node_modules build-wasm ## UI1: shell navigation, Back, default route, screenshots (Playwright)
	cd web && npx tsc -p tsconfig.app.json
	PULSE_RUN_BUILD_ONLY=1 scripts/run.sh
	cd web && PULSE_RUN_SKIP_BUILD=1 node --test --test-concurrency=1 e2e/ui.test.mjs e2e/ui2.test.mjs

test-web-messaging: web/node_modules build-wasm ## M24: web chat, badges, settings vs simulator peers (Playwright)
	cd web && npm test --silent
	cd web && npx tsc -p tsconfig.app.json
	PULSE_RUN_BUILD_ONLY=1 scripts/run.sh
	cd web && PULSE_RUN_SKIP_BUILD=1 node --test --test-concurrency=1 e2e/messaging.test.mjs

test-review-public: web/node_modules build-wasm ## PUB1: public review mode (password gate, auto primaries, two phones, PWA) with a simulated public origin
	cd services && gofmt -l internal/review cmd/pulse-review | (! grep .) && go vet ./internal/review/ ./cmd/pulse-review/ && \
		go test -count=1 ./internal/review/
	bash -n scripts/review-public.sh
	cd web && npx tsc -p tsconfig.app.json
	PULSE_RUN_BUILD_ONLY=1 scripts/run.sh
	cd web && npm run --silent build
	cd web && PULSE_RUN_SKIP_BUILD=1 node --test --test-concurrency=1 e2e/review-public.test.mjs

review-public: ## Public review: HTTPS tunnel URL + password + QR, use Pulse from real phones (dev only)
	@scripts/review-public.sh

docker-review-public: docker-toolbox ## Public review inside Docker
	$(DOCKER_RUN) -e PULSE_REVIEW_PASSWORD -e PULSE_REVIEW_RESET -e NGROK_AUTHTOKEN -e NGROK_DOMAIN \
		pulse-toolbox bash -lc "make setup && scripts/review-public.sh"

DEMO_PEER_URL ?= http://127.0.0.1:8080
DEMO_PEER_STATE ?= .dev/demopeer/peer.json
DEMO_PEER_FROM ?=
demo-peer: ## Simulated user that accepts chats (from DEMO_PEER_FROM=usr_… if set) and replies with signed messages
	@test -x .dev/bin/pulse-devprimary || PULSE_RUN_BUILD_ONLY=1 scripts/run.sh
	@set -a; . .dev/env; set +a; exec .dev/bin/pulse-devprimary serve --url $(DEMO_PEER_URL) --state $(DEMO_PEER_STATE) \
		$(if $(DEMO_PEER_FROM),--from $(DEMO_PEER_FROM)) $(if $(DEMO_PEER_QUICK),--quick)

DOCKER_RUN = docker run --rm -it -w /work -v "$(CURDIR)":/work \
	-v pulse-dev:/work/.dev -v pulse-target:/work/target -v pulse-node-modules:/work/web/node_modules \
	-v pulse-go:/root/go -v pulse-cargo-registry:/root/.cargo/registry

docker-toolbox: ## Build the toolbox image (Go, Rust, Node, Postgres, Redis) used by the docker-* targets
	docker build -f deploy/toolbox.Dockerfile -t pulse-toolbox .

docker-review: docker-toolbox ## Guided review inside Docker (only Docker needed); open http://localhost:5173
	$(DOCKER_RUN) -p 127.0.0.1:5173:5173 -e PULSE_RUN_WEB_HOST=0.0.0.0 pulse-toolbox bash -lc "make setup && scripts/review.sh"

docker-test: docker-toolbox ## Run `make test` inside Docker
	$(DOCKER_RUN) pulse-toolbox bash -lc "make setup && make test"

docker-shell: docker-toolbox ## Open a shell inside the toolbox (every make target works there)
	$(DOCKER_RUN) -p 127.0.0.1:5173:5173 -e PULSE_RUN_WEB_HOST=0.0.0.0 pulse-toolbox bash

review: ## Guided review: start Pulse, a simulated phone and a demo chat partner, with step-by-step instructions
	@scripts/review.sh

run: ## Start Postgres/Redis, BAV, pulsed and the web dev server; prints the URL
	@scripts/run.sh
stop: ## Stop what `make run` started
	@scripts/stop.sh
lint-web: web/node_modules build-wasm
	cd web && npm run --silent typecheck

clean: ## Remove build outputs (not .dev data)
	cargo clean
	rm -rf web/dist web/pkg crates/pulse-wasm/pkg-node
