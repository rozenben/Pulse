# Build constraints (shared by every stage)

You are building the **Pulse reference implementation**: a working, tested implementation of the system specified in `docs/DESIGN.md` (Revision 2). It is built and tested automatically inside one Linux container, milestone by milestone.

## Environment
- Linux x86-64, 4 CPUs, 15 GB RAM, running as root. Ephemeral: only what is committed to git survives.
- Installed: Go 1.24, Rust/cargo 1.97, Node 22 + npm, Python 3.13, PostgreSQL 16 (server and `psql`), Redis 7, Chromium + Playwright (`require('playwright')` works; never run `playwright install`).
- **No Docker daemon.** Databases run as local processes started by `scripts/dev-up.sh` (idempotent; e.g. `pg_ctlcluster 16 main start` or `initdb` into `.dev/pgdata`, `redis-server --daemonize yes`).
- Network: package registries (npm, PyPI, crates.io, Go proxy, apt mirrors) are reachable. Other hosts are not. No real SMS/email providers, app stores, push services or cloud services.

## Stack (from DESIGN §9, with mandatory substitutions)
- Backend services in **Go**. The **BAV** and the shared **canonicalization/assertion core** in **Rust** (the core crate is also used by tests and, via WASM or a CLI, by the web client).
- PostgreSQL 16 for relational data. Redis 7 for challenges (`GETDEL`), rate limits, presence and queues.
- Substitutions (document every one in `docs/DEVIATIONS.md` with the production component it stands in for): ScyllaDB → PostgreSQL tables; Kafka → Redis Streams; S3/CDN → local filesystem blob store; KMS/HSM → file-based software keystore; key-transparency log → append-only Merkle log in Postgres; SMS/email OTP → a dev "outbox" table/endpoint that tests read; APNs/FCM → an in-process notification sink; TURN/SFU media → signaling plus key schedule with a loopback media test (Pion is allowed).
- Keep component boundaries as in DESIGN §8 (separate Go packages or binaries behind interfaces), but a single `docker`-free dev process tree is fine.

## Clients and biometrics in this container
- Native iOS/Android apps **cannot** be built or tested here. Do not plan them. Instead build:
  1. a **device simulator** library + CLI (Rust or Go) that holds P-256 keys in software and models the biometric gate (an explicit `biometric_ok` input; UV flag; key invalidation on "biometric set change"); it produces exactly the Action Assertions a real device would;
  2. a **TypeScript web client** (React or plain TS) using WebAuthn with `userVerification: "required"`, tested with Playwright and Chromium's **virtual authenticator** (CDP `WebAuthn.addVirtualAuthenticator` with `hasUserVerification: true` and `isUserVerified: true/false`).
- The server must never be able to tell a simulator from a phone except by attestation policy; give the dev environment an explicit, documented "test attestation root" that production config does not trust.

## Engineering rules
- Repository layout is a monorepo; keep a top-level `Makefile` with at least: `make setup`, `make test` (all unit + integration tests), `make acceptance` (end-to-end scenario suite), and per-component targets.
- Every milestone adds automated tests, including **negative security tests** for the invariants it touches (e.g. write without assertion rejected, replayed challenge rejected, payload/content-hash mismatch rejected, UV=false rejected, expired challenge rejected, revoked credential rejected, grace limits exceeded rejected, tampered backup rejected).
- The server is authoritative: no gated write may be committable without a BAV-verified assertion (DESIGN §4.6, §8.4). Enforce this in code and in the schema (NOT NULL assertion references).
- Tests must be deterministic and runnable non-interactively, with a total `make test` time under ~10 minutes.
- No secrets in the repository. Dev keys are generated at setup time into gitignored paths.
- Keep `README.md` (root) current with how to set up, run and test.
