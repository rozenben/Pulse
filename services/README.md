# Pulse Go services

One Go module (`pulse/services`) holding every backend service of DESIGN §8.3
as a separate package behind an interface. In dev they run in one process tree
(`cmd/pulsed`); boundaries are kept so each could become its own binary.

| Package (planned) | DESIGN component | Milestone |
|---|---|---|
| `internal/config` | Shared configuration (`.dev/env`, `PULSE_ENV`) | M01 |
| `internal/testenv` | Integration-test harness (test DB, Redis DB 1) | M01 |
| `migrations/`, `internal/db` | Embedded SQL migrations, idempotent checksum-verified runner | M05 |
| `internal/{redisx,events,clock,ids,keystore,problem}` | Redis helpers, Redis Streams event bus, injectable clock, UUIDv7 / prefixed ids, file keystore, RFC 9457 errors | M05 |
| `internal/session` | DPoP-bound access/refresh tokens, rotation with family revocation on reuse, session vs onboarding scope | M05 |
| `internal/outbox`, `internal/devapi` | Dev outbox sink; dev-only clock/outbox endpoints (not mounted in production) | M05 |
| `internal/server`, `cmd/pulsed` | Root HTTP handler and the single dev process | M05 |
| `internal/auth` | Auth / Device Service, onboarding, ledger | M08 |
| `internal/gateway` | API + WebSocket gateway, assertion-presence check | M09 |
| `internal/keydir` | E2EE Key Directory | M10 |
| `internal/messaging` | Messaging Service, store-and-forward queue | M11 |
| `internal/posts`, `internal/graph`, `internal/feed`, `internal/media`, `internal/notify` | Domain services | M16–M17 |
| `internal/calls` | Call Service (signaling, TURN creds) | M26 |
| `internal/audit`, `internal/kt` | Audit pipeline, key-transparency log | M28–M29 |

The BAV is a Rust service (`crates/pulse-bav`); Go services call it through a
`bav.Client` interface.
