# Pulse

A social app that combines WhatsApp-style private and group messaging with a Facebook-style social network. Every message, post, comment and like must be authorized by on-device biometric verification (fingerprint or face).

- [System Design Document (Revision 2)](docs/DESIGN.md): threat model, the biometric Action Assertion protocol, UX, E2E encryption, architecture, data model, APIs, sequence diagrams, scaling, compliance and roadmap. Revision 2 adds E2EE audio/video calls, the Single Primary device model with OTP onboarding, store-and-forward message storage, a 1:1 chat grace period, and manual encrypted backup and import.
- [pulse-builder](builder/README.md): the automated routine that builds the reference implementation from the design, milestone by milestone.
- [Deviations](docs/DEVIATIONS.md): infrastructure and client substitutions used by this reference implementation.
- [Decisions](docs/DECISIONS.md): resolutions D-1..D-28 of ambiguities in the design.

## Reference implementation

### Layout

| Path | Contents |
|---|---|
| `crates/pulse-core` | Rust core: RFC 8785 JCS, prefixed ids <-> UUIDv7, `sha256:` hashes, single/batch/management/grace payloads, `PULSE-AA-v1`/`PULSE-GA-v1` digests, ECDSA P-256 (strict DER, low-S), `content_hash` builders, §11.2 envelope. Test vectors in `crates/pulse-core/testvectors/` |
| `crates/pulse-core` (M03) | `sealed` (padding, commitment, `C`, capsule), `evidence` (rebuild `C` from the §17.9 tuple), `verify` (§7.3 checks 1–4, grace-chain links) |
| `crates/pulse-cli` | `pulse-cli canonicalize \| digest \| verify \| verify-envelope \| content-hash \| seal \| open \| evidence-rebuild` over the core |
| `crates/pulse-wasm` | wasm-bindgen wrapper (built by `scripts/build-wasm.sh` into `crates/pulse-wasm/pkg-node` and `web/pkg`) |
| `crates/pulse-bav` | Rust Biometric Attestation Verifier (BAV) |
| `crates/pulse-devsim` | Rust device simulator (software P-256 keys, modelled biometric gate) |
| `services/` | Go module `pulse/services`: gateway, auth/device, messaging, posts, graph, feed, media, notifications, calls (see `services/README.md`) |
| `web/` | TypeScript web client (WebAuthn, `userVerification: "required"`) |
| `tests/acceptance/` | Go module `pulse/acceptance`: end-to-end scenario runner |
| `scripts/` | `dev-up.sh`, `dev-down.sh`, `gen-dev-keys.sh`, `secret-scan.sh`, `test-scripts.sh` |
| `.dev/` (gitignored) | Postgres data, Redis data, logs, `env` file, dev keys |

### Prerequisites

Go 1.24, Rust (stable), Node 22, PostgreSQL 16 binaries (`/usr/lib/postgresql/16/bin`), Redis 7, OpenSSL. No Docker.

### Set up, run and test

```sh
make setup        # start Postgres+Redis under .dev/, generate dev keys, fetch deps
make test         # all unit + integration tests (starts the data plane if needed)
make acceptance   # end-to-end scenario suite
make lint         # secret scan, cargo fmt/clippy, gofmt/go vet, tsc
make dev-down     # stop Postgres+Redis (scripts/dev-down.sh --purge deletes data)
make help         # all targets
```

Per-component targets follow `test-<name>` / `build-<name>` / `lint-<name>`:
`test-rust`, `test-core`, `test-sealed`, `test-wasm`, `test-go`, `test-web`, `test-scripts`.

### Core crate and CLI

```sh
make test-core                                   # pulse-core + pulse-cli tests
cargo run -q -p pulse-cli -- canonicalize < x.json
cargo run -q -p pulse-cli -- digest payload.json           # sha256:<hex> (AA or GA auto-detected)
cargo run -q -p pulse-cli -- verify --public-key <b64url SPKI> --signature <b64url DER> payload.json
make test-sealed                                 # sealed content, evidence, verify, CLI, WASM smoke
echo -n hi | cargo run -q -p pulse-cli -- seal --conversation cnv_… --credential cred_…
cargo run -q -p pulse-cli -- open --conversation cnv_… --credential cred_… --k-c <b64url> c.txt
```

The vectors in `crates/pulse-core/testvectors/` (`jcs.json`, `assertions.json`,
`content_hashes.json`) are the cross-language reference for the Go services
and the web client. `assertions.json` is checked byte-for-byte by
`cargo test`; regenerate only on an intentional format change with
`PULSE_REGEN_VECTORS=1 cargo test -p pulse-core --test vectors`.

`scripts/dev-up.sh` is idempotent. It runs PostgreSQL 16 on `127.0.0.1:54329`
(databases `pulse` and `pulse_test`, role `pulse`) and Redis 7 on
`127.0.0.1:63799`, and writes connection settings to `.dev/env`, which Go
services and tests load automatically (process env vars override it). Tests
use `pulse_test` and Redis DB 1. Under `make test`, `PULSE_REQUIRE_INFRA=1`
turns missing infrastructure into a failure instead of a skip.

### Dev keys and the test attestation root

`scripts/gen-dev-keys.sh` (run by `make setup`) creates the software keystore
in `.dev/keys/` (mode 0700, keys 0600, gitignored): BAV receipt and
verification-token keys, session-signing key, KT-log key, keystore master
secret, TURN HMAC secret, and the **dev test attestation root** CA
(`test-attestation-root.crt`, subject "… NOT FOR PRODUCTION"). The simulator's
device attestations chain to this root. It is trusted only when
`PULSE_ENV=dev` or `test`; an unset `PULSE_ENV` means `production`, which never
trusts it. `scripts/secret-scan.sh` (part of `make lint` and `make test`)
fails if any key material is tracked in git.
