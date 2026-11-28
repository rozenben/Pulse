# Pulse

A social app that combines WhatsApp-style private and group messaging with a Facebook-style social network. Every message, post, comment and like must be authorized by on-device biometric verification (fingerprint or face).

- [System Design Document (Revision 2)](docs/DESIGN.md): threat model, the biometric Action Assertion protocol, UX, E2E encryption, architecture, data model, APIs, sequence diagrams, scaling, compliance and roadmap. Revision 2 adds E2EE audio/video calls, the Single Primary device model with OTP onboarding, store-and-forward message storage, a 1:1 chat grace period, and manual encrypted backup and import.
- **[Try it: review guide](docs/REVIEW.md)**: `make review` (or `make docker-review` with only Docker installed) starts the web app with a guided walkthrough.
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
| `crates/pulse-sim` | Rust device simulator library + `pulse-sim` CLI: software ASK/GK/DPoP/E2EE keys, modelled biometric gate, seq counter, dev test attestations |
| `tests/simdriver/` | Go module `pulse/simdriver`: typed wrapper around the `pulse-sim` CLI for Go tests |
| `services/` | Go module `pulse/services`: gateway, auth/device, messaging, posts, graph, feed, media, notifications, calls (see `services/README.md`) |
| `web/` | TypeScript web client (WebAuthn, `userVerification: "required"`) |
| `tests/acceptance/` | Go module `pulse/acceptance`: end-to-end scenario runner |
| `scripts/` | `dev-up.sh`, `dev-down.sh`, `gen-dev-keys.sh`, `secret-scan.sh`, `test-scripts.sh`, `pulsed-smoke.sh` |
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
`test-rust`, `test-core`, `test-sealed`, `test-wasm`, `test-sim`, `test-platform`, `test-bav`, `test-bav-attest`, `test-auth`, `test-devices-a`, `test-gateway`, `test-e2ee`, `test-go`, `test-web`, `test-scripts`.

### Web client (M23: `web/`)
- `make run` starts Postgres/Redis, the BAV, `pulsed` and the Vite dev server in one step and prints the URLs: the web app at http://localhost:5173 and OTP codes on the dev outbox page at http://localhost:5173/#/outbox. `make stop` stops the stack. Ports can be overridden with `PULSE_RUN_{WEB,API,BAV}_PORT`; logs go to `.dev/run-stack/`. `make run` refuses to start if one of its ports is already taken (it never adopts a server it did not start), and `make stop` takes down the web server, `pulsed` and the BAV; the e2e suite's last test asserts all three ports are closed afterwards.
- A browser is a LINKED WebAuthn signing device. To link one:
  1. Create a phone primary with `set -a; . .dev/env; set +a; .dev/bin/pulse-devprimary create` (a `pulse-sim` device). It prints the phone number.
  2. Enter that number in the web app, then enter the OTP from the outbox page.
  3. Create the passkey. User verification is required, and real Touch ID / Windows Hello work on localhost in dev.
  4. Approve the QR payload with `.dev/bin/pulse-devprimary approve --qr '<qr>'`.
- Posts, edits, comments and reactions each fetch a challenge, build the canonical payload, and compute the `PULSE-AA-v1` digest with the Rust core (WASM, `web/pkg`). They then call `navigator.credentials.get({challenge: digest, userVerification: "required"})` and submit the envelope. The UI shows "Awaiting verification…" until the server accepts. A cancelled prompt keeps the draft and sends nothing.
- `web/pkg` (the WASM core) is a gitignored build output. `make test-web`, `make lint-web` and `make build-web` depend on `build-wasm`, so they work on a clean checkout after `make setup`; bare `npm run build|typecheck|dev` in `web/` build it on demand if it is missing (`web/scripts/ensure-wasm.mjs`).
- `make test-web` runs the TS unit tests and then `web/e2e/*.test.mjs`. The e2e suite brings the stack up with `make run` on test ports, uses Chromium with a CDP virtual authenticator (`ctap2`, `internal`, UV on or off) and uses `pulse-devprimary` as the approving phone. It covers:
  - enrollment, then a post, comment, reaction and edit;
  - UV=false rejected, with nothing persisted;
  - an exact replay rejected (401 `SESSION_INVALID`, spent DPoP proof); the identical body under a fresh proof returns the stored original result (`replayed: true`, same `assertion_id` and `post_id`, no new post); the same spent challenge with a corrupted signature gets `ASSERTION_SIGNATURE_INVALID`, and with different text `ASSERTION_PAYLOAD_MISMATCH`;
  - a body tampered via route interception rejected with `ASSERTION_PAYLOAD_MISMATCH`;
  - a cancelled prompt that keeps the draft;
  - a WebAuthn anchor that gets `grace: null`;
  - browser digests equal to the Rust test vectors;
  - `make stop` leaves none of the three ports listening.

### Web client II (M24): messaging, badges, security settings
- **Messages** (`#/chat`): 1:1 chats over `/v1/ws`. The Rust core (WASM) does all the protocol work: it verifies ledgers (pinned, so a fork is rejected), runs Double Ratchet capsules, applies the §7.3 checks and the §5.6.3 grace-chain checks. `web/src/core/messaging.ts` only moves bytes. Each received item is verified, then persisted to IndexedDB (`pulse-msg`: ratchet store, messages with their evidence tuples, chain records, ledger pins, drop reports), then acked. An item that fails a check is reported (Security page) and never rendered.
- Sending works like this: seal, then one WebAuthn prompt (`MESSAGE_SEND`), then capsules for every live, ledgered credential of the peer and of your own other devices, then `POST /v1/messages`. If the prompt is refused (for example UV=false), nothing is submitted, the draft is kept, and a "⚠ Needs verification — not sent" bubble is shown.
- **Badges** differ by glyph and text, not only by colour:
  - "🛡 Biometrically verified";
  - "🔗 Grace · linked to verified message", which links to its anchor and never shows a shield;
  - "⚠ Needs verification".

  Each message's `aria-label` ends with "biometrically verified" or "grace, linked to verified message".
- **Security** (`#/settings`) has three sections:
  - the device list, with a "This wasn't me — veto" button for PENDING/HOLD devices (signs `ONBOARDING_VETO`; the server handler arrives in M19);
  - quick-send (incoming grace) Off / Default / Custom, per chat or as the default, signed as `GRACE_POLICY_SET`. The browser checks incoming grace against the policy it signed (`web/src/core/policy.ts`); a per-chat signature overrides the default, and what the server reports can only tighten it, never loosen it;
  - the Verified activity list built from local evidence, plus the list of dropped (unverifiable) messages.
- `make test-web-ui` (UI1) runs `web/e2e/ui.test.mjs`: at phone (390x844) and desktop (1280x800) widths it navigates between every pair of tabs (Chats, Feed, Friends, Settings) and back with the browser Back button, checks the post-sign-in default route (`#/chats`), deep links, no horizontal scroll, draft kept on a cancelled biometric prompt, and saves full-page screenshots to `web/e2e/screenshots/` (gitignored).
- UI2 adds `web/e2e/ui2.test.mjs` (also run by `make test-web-ui`): starting a chat by phone number through `GET /v1/users/lookup`, verified messages with a simulator, friend requests by `@username`, a friend's post in the feed, and Settings (profile, devices, theme), at phone and desktop widths.
- Web UI: design tokens in `web/src/ui/styles.css` (light/dark via `prefers-color-scheme`), shell layout in `web/src/ui/layout.css`, components in `web/src/ui/components.tsx`, hash routes in `web/src/ui/route.ts` (`#/chats`, `#/chats/<id>`, `#/feed`, `#/friends`, `#/settings`, dev `#/outbox`).
- `make test-web-messaging` runs `web/e2e/messaging.test.mjs` against `pulse-sim` peers driven by the real `pulse-client` engine. It covers:
  - a two-way exchange in which each side verifies locally;
  - grace badge and aria-label, linked to the anchor;
  - quick-send Off from the web ending the simulator's live chain;
  - a server that ignores a signed Off (per chat, and for "All chats (default)" on a fresh browser) and keeps forwarding grace: the items are reported `GRACE_POLICY_EXCEEDED` and are not in the DOM;
  - UV=false blocking a send;
  - a MITM-tampered `message.new` that is dropped, reported and not in the DOM;
  - glyph and text differences between badges;
  - a full chat with `make demo-peer`.

#### Try it in your browser
1. `make run`, then link the browser to a phone primary as described above.
2. In a second terminal, run `make demo-peer`, or `make demo-peer DEMO_PEER_FROM=usr_…` to accept only your user id (shown under Messages → your conversation members, or in `.dev/devprimary/primary.json`). It creates a simulated phone user on first run (state in `.dev/demopeer/`) and prints its `user_id`.
3. In the web app, open **Messages**, paste that `user_id` and click **Start chat**. The peer accepts and answers every verified message with a biometric-signed `echo: …`.
4. To see grace messages, run `make demo-peer DEMO_PEER_QUICK=1`. The peer then replies with an anchor and a grace follow-up. Turn quick-send Off on the Security page to require verification for every message.
5. `pulse-devprimary client --state F -- <pulse-client args>` drives any simulated user by hand (`sync`, `send`, `quick-send --stdin`, `timeline`).

  The BAV side of the identical-retry path (D-7) is tested deterministically in `crates/pulse-bav/tests/webauthn.rs`: an identical WebAuthn retry returns the original result without a new row or `sign_count` advance, while a retry with a bad signature, UV=0 or a non-allow-listed origin is rejected.

### Go platform and `pulsed`

```sh
make test-platform                               # migrations, schema CHECKs/unique indexes, DPoP sessions,
                                                 # events, clock, dev endpoints + pulsed smoke test
cd services && go run ./cmd/pulsed migrate       # apply migrations to PULSE_DATABASE_URL
PULSE_HTTP_ADDR=127.0.0.1:8080 go run ./cmd/pulsed   # serve (env from .dev/env; PULSE_ENV=dev)
curl -X POST -d '{"seconds":3600}' localhost:8080/v1/dev/clock/advance   # dev/test only
curl 'localhost:8080/v1/dev/outbox?recipient=%2B15550001111'             # dev/test only
```

Under `PULSE_ENV=production` (also the default when unset) the `/v1/dev/*`
routes are not mounted (404) and the clock is the wall clock.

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

### BAV (`crates/pulse-bav`)

The Biometric Attestation Verifier is a stand-alone Rust service with an
internal HTTP/JSON RPC (default `127.0.0.1:7471`, `PULSE_BAV_ADDR`):

| Route | Purpose |
|---|---|
| `POST /internal/v1/challenges` | 1–5 challenges (32 B, 120 s) bound to (user, credential, action/mgmt type); ≤ 5 outstanding, 120/min per credential |
| `POST /internal/v1/verify` | `VerifyAndConsume`: ordered §4.6 checklist, `GETDEL`, `seq` CAS, idempotency, persist with `bav_receipt_sig`, 5 s verification token, `next_challenge` |
| `POST /internal/v1/credentials/invalidate` | Push invalidation of the ≤ 5 s credential status cache |
| `GET /internal/v1/health`, `/internal/v1/keys` | Liveness; receipt and token public keys (SPKI) |

Every request must carry `X-Pulse-Caller`, `X-Pulse-Ts` and
`X-Pulse-Sig = HMAC-SHA256(.dev/keys/bav-caller-<name>.hex, ts\nMETHOD\npath\nhex(sha256(body)))`;
unknown callers get `401 CALLER_UNAUTHORIZED`. Go write services use
`services/internal/bavclient`, which accepts a verdict only as an unexpired
(< 5 s) token bound to the digest it recomputed itself, and turns every
transport or token failure into `503 BAV_UNAVAILABLE`.

```sh
make test-bav                                    # Rust checklist tests + Go client against the real binary
make test-bav-attest                             # Enrollment attestation (dev vs prod trust), WebAuthn registration/assertion
PULSE_ENV=dev cargo run -q -p pulse-bav          # reads .dev/env and .dev/keys
```

### Auth/Device service (`services/internal/auth`)

Onboarding API (FIRST flow): `POST /v1/onboarding/sessions` (identical response
for known/unknown handles) → read the OTP from `GET /v1/dev/outbox?recipient=…`
(dev only) → `POST /v1/onboarding/{id}/otp/verify` (DPoP-bound onboarding token,
which cannot read or write anything else: `403 ONBOARDING_SCOPE`) →
`POST /v1/devices/enrollment/options` → `POST /v1/devices/enrollment/verify`
(BAV-verified attestation; first device → `PROBATION` with a genesis ledger
`ADD` and a session) → `GET /v1/users/{id}/credentials` (credentials, ledger,
chain segments, head). `pulsed` needs `PULSE_BAV_URL` for enrollment
(otherwise `503`).

```sh
make test-auth     # real BAV + simulator + pulse-cli ledger-verify; OTP limits, scope, attestation rejection, scheduler
make test-devices-a # flow A link and primary transfer, caps (DEVICE_LIMIT), PROBATION_RESTRICTED/ROLE_NOT_PERMITTED, revoke, re-login
```

### E2EE Key Directory and 1:1 session layer (`services/internal/keydir`, `pulse-core::ratchet`)

Session-only routes (no assertion; onboarding tokens get `403 ONBOARDING_SCOPE`):
`PUT /v1/keys/signed-prekey` (must verify under the device's enrolled identity
key), `POST /v1/keys/one-time-prekeys` (1–100 per upload, ≤ 200 stored, key ids
never reused), `GET /v1/keys/count`, and
`GET /v1/users/{id}/prekey-bundles[?device_id=]`. A bundle is served only for
a ledgered `PROBATION`/`ACTIVE` credential on a published, non-lost,
non-dormant device. Each bundle claims (deletes) one one-time prekey, so a
one-time prekey is served once. The client trusts no bundle until it checks
it against the owner's verified ledger: the identity key must be the
ledgered one, it must counter-sign the ledgered ASK, and it must sign the
signed prekey. X3DH and the Double Ratchet (`pulse-core::ratchet`) carry Key
Capsules. A capsule is encrypted only after the device's own ASK signature
exists, so a cancelled prompt leaves the ratchet untouched.

```sh
make test-e2ee     # core ratchet tests, simulator E2EE tests, directory integration tests (real BAV + 2+ simulators)
pulse-sim $S prekeys --count 10 | rotate-spk | e2ee-status
pulse-sim $S session-init in.json      # {"bundle":{…},"credentials":<GET /v1/users/{id}/credentials>}
pulse-sim $S send-message --biometric-ok true req.json   # seal → sign MESSAGE_SEND → capsules
pulse-sim $S open-message in.json      # decrypt capsule, check SHA-256(C), open C
```

### Queue lifecycle (`services/internal/messaging/reaper`)

Time-driven jobs that keep the server from holding anything past the §17
limits. `pulsed` runs them every 60 s on its clock; in dev/test
`POST /v1/dev/jobs/queue-tick` runs one pass (useful after
`POST /v1/dev/clock/advance`; it returns 500 with the findings when
reconciliation or the canary fails).

- **Expiry (30 days):** content, capsules and pending rows are deleted, and
  the sender's devices get a `message.expired` NOTICE naming the devices that
  never received the message. Nothing is ever re-sent.
- **Backstop (31 days):** deletes content the reaper missed and notices
  older than 31 days.
- **Nack limit:** the 5th nack clears the pending row with a
  restore-from-sibling notice.
- **Dormancy:** a device unseen for 30 days gets `dormant_since`, its queued
  rows are released, and it is left out of new delivery sets. A WebSocket
  reconnect reactivates it and queues a `device.reactivated` notice.
- **Device revocation:** a trigger on `devices` deletes the device's inbox
  and pending rows and releases content that no other device is waiting for.
- **Retention:** consumed challenges, idempotency records and send results
  are deleted after 24 h. `message_assertions` rows are deleted after 35
  days, and only once their hour has a signed, hash-chained Merkle root in
  `audit_merkle_roots` (the append-only WORM stand-in).
- **Reconciliation and canary:** every queued row must resolve to a valid
  `message_assertions` row with a verifying `bav_receipt_sig`. Content older
  than the TTL plus 3 days fails the job loudly.

```sh
make test-queue-lifecycle   # reaper, backstop, dormancy, revocation release, retention + archive, reconciliation, canary
```

### Client messaging engine (`crates/pulse-client`, M13)

A simulator-side client that does what the phone app does for 1:1 messages.

- **Send:** seal `P` into `C`, sign `MESSAGE_SEND` with the ASK (one biometric
  prompt), only then encrypt one Key Capsule per recipient device, submit, and
  keep the sender's own evidence tuple (including `bav_receipt_sig`).
- **Receive:** the five §7.3 checks run independently of the server against
  the sender's verified, pinned device ledger. A failure is dropped and
  written to the local security report; it is never rendered and never acked.
  A message is acked only after it is stored with its evidence tuple.
- **Store:** SQLite, with text and evidence sealed per row
  (XChaCha20-Poly1305, key in `<db>.key`, mode 0600). Status is `VERIFIED`,
  `GRACE` or `RESTORED`; there is no "unverified" state.
- **Timeline:** badges, delete-for-everyone tombstones (an E2EE control
  message relayed by `POST /v1/conversations/{id}/control`, session-only), and
  `conversation_seq` gaps shown as "N messages were not delivered".
- **CLI:** `pulse-client --server URL --device FILE --token AT --db FILE
  send|sync|timeline|reports|delete`; each command prints one JSON document.

```sh
make test-client-messaging  # engine tests (in-memory hostile server) + CLI end to end against gateway, messaging service and BAV
```

### Grace client (M15)

`crates/pulse-client/src/grace*.rs` implements the sender's composer state
machine (Strict / Prompting / Grace). It also implements:

- the GK pre-generated on chat open;
- the client chain-breakers (background, leave chat → `grace.end`, lock,
  clock jump > 5 s, 2 s margin, Y used, > 4 KB, "End now");
- the fallback, which resends the same `C` as a `MESSAGE_SEND` that becomes
  the new anchor;
- the recipient's §5.6.3 checks against its own policy copy. Grace messages
  render as "Grace · linked to verified message HH:MM:SS" and are never
  shown with the shield.

CLI:

```
pulse-client --server … --device … --token … --db … quick-send --conversation C --text a --text b --biometric-ok
pulse-client … require-verification --conversation C --biometric-ok
```

### Grace period (M14)

After one biometric-signed `MESSAGE_SEND` (the *anchor*) a native credential may
send up to Y short text follow-ups for X seconds, each signed by an ephemeral
Grace Key delegated inside the anchor (DESIGN §5.6). The server side lives in
`crates/pulse-bav/src/grace.rs` (grant checks, Redis `grace:{credential_id}`
chain state, atomic compare-and-set) and `services/internal/{grace,messaging,gated}`.

- `POST /v1/grace/policy` — `GRACE_POLICY_SET` management assertion. Body
  `{scope: "default" | "sender_cap" | "cnv_…", x, y, policy_version, action_assertion}`
  where `policy_version` is the caller's current head + 1. `y = 0` is Off.
- `GET /v1/conversations/{id}/grace` — effective policy and version for a peer. It also
  returns the caller's `own_policy` `{x, y, policy_version, scope}`, where `scope` is the
  record the values come from (`chat`, `default` or `builtin`).
- `POST /v1/blocks`, `DELETE /v1/blocks/{user_id}` — session-only block; ends chains.
- WS `message.send` — when the anchor carries a `grace` grant the `message.ack`
  includes `grace: {grace_expires_at, y_max}` or `grace: null` (grant refused,
  message still accepted). Grants are only given to anchors sent over the WebSocket.
- WS `message.send_grace` (GK-signed follow-up, same socket as the anchor) and
  `grace.end`; server frames `grace.policy` (policy sync) and `grace.ended`.
- Errors: `GRACE_NOT_ACTIVE`, `GRACE_EXPIRED`, `GRACE_LIMIT_REACHED`,
  `GRACE_CHAIN_BROKEN`, `GRACE_POLICY_CHANGED`; any failed check deletes the chain.
- System maximums / kill switch: `PULSE_GRACE_X_MAX` (≤ 120) and
  `PULSE_GRACE_Y_MAX` (≤ 10); 0 disables grace. Dev only:
  `POST /v1/dev/grace/limits {x_max, y_max}` changes them at runtime.
- With Redis or the BAV down there is no grace (fail closed).

```sh
make test-grace  # BAV grace suite + real-stack WebSocket tests
make test-grace-client  # M15: client quick-send state machine, fallback, recipient chain checks
```

### Social graph and content (M16: `services/internal/{graph,social}`)

Session-only graph endpoints (no assertion; rate-limited):
`POST /v1/friends/requests {user_id}`, `POST /v1/friends/requests/{user_id}/accept|decline`,
`DELETE /v1/friends/{user_id}`, `GET /v1/friends`, `POST /v1/follows {followee_id}`,
`DELETE /v1/follows/{id}`, `GET /v1/follows`, `POST /v1/blocks {user_id}`,
`DELETE /v1/blocks/{user_id}`, `GET /v1/blocks`, `POST /v1/groups {name}`, `POST /v1/pages {name}`.
A block removes follows and the friendship in both directions and ends grace chains.

Gated content (server recomputes `content_hash` from the request body):

- `POST /v1/posts {container_id (usr_/grp_/page_), text, media[], audience}` — `POST_CREATE`
  (target `timeline`/`group`/`page`), hash `JCS({text, media, audience})`.
- `PATCH /v1/posts/{id} {base_version, text, media[], audience}` — `POST_EDIT` (target `post`),
  hash adds `base_version`. A stale version is `409 VERSION_CONFLICT` with
  `challenge_consumed: true`. Every revision is a `post_revisions` row with its own assertion.
- `POST /v1/comments {post_id, parent_comment_id?, text, media[]}` — `COMMENT_CREATE`
  (target `post`, or `comment` for a reply). Replies are one level (`422 REPLY_DEPTH_EXCEEDED`).
- Session-only: `DELETE /v1/posts/{id}`, `DELETE /v1/comments/{id}` and `POST …/restore`
  (30 days, then `410 RESTORE_EXPIRED`); reads `GET /v1/posts/{id}[/revisions|/comments]`,
  `GET /v1/users/{id}/posts`, `GET /v1/groups/{id}/posts`.

Schema triggers refuse any `posts`/`post_revisions`/`comments` row whose `assertion_id`
has no matching verified `action_assertions` row (type, author, content hash). Writes run under
the `pulse_social` / `pulse_graph` DB roles, each granted only its own tables.

```
make test-social
```

### Reactions, feed, media, notifications (M17)

- `POST /v1/reactions` (`REACTION_SET`): `{target_id, reaction: "LIKE"|…|null, action_assertion}`.
  Set, change and remove (`null`) each need an assertion; one reaction per user per target.
- `POST /v1/reactions/batch`: `{items:[{target_id, reaction}] (1–10), action_assertion}`, where
  the assertion is one batch signature over `actions[]`. The response has per-item
  `results[]` (`APPLIED`, or `REJECTED` with `code`). One `action_assertions` row is
  written per item, all sharing the `assertion_id`, with `batch_index`.
- `GET /v1/reactions?target_id=` returns counts and `my_reaction`.
- `GET /v1/feed?limit=&before_ms=` reads the fan-out-on-write Redis timeline, with
  visibility and blocks re-checked at read time.
- `POST /v1/media/uploads` takes `{kind: E2EE|PUBLIC, data: b64url}`; `GET /v1/media/{id}`
  serves the blob. E2EE blobs expire after 30 days.
- Notifications (comments and reactions on your content, ids only) go to the in-process
  sink and the dev outbox.
- Rate limits: `REACTION_SET` 120/min (a batch costs one per item), `COMMENT_CREATE`
  20/min, `POST_CREATE` 30/h. New accounts get 25% for 7 days. Over the limit returns
  `429 RATE_LIMITED` with `Retry-After`.
- Simulator offline outbox: `pulse-sim outbox-queue` (≤ 10 sealed `MESSAGE_SEND` items),
  then `pulse-sim outbox-flush --biometric-ok true` (one batch signature).

```
make test-reactions-feed
```

### Device simulator (`pulse-sim`)

A software phone standing in for the native iOS/Android apps (see
`docs/DEVIATIONS.md` §6). State lives in a JSON file (mode 0600); every
command prints JSON on stdout, and errors print
`{"error":{"code","message"}}` with exit status 1.

```sh
make test-sim                                    # Rust unit tests + Go driver tests (tests/simdriver)
S="--state /tmp/phone.json"
pulse-sim $S init --platform android|ios [--name N] [--force]
pulse-sim $S enroll-material --challenge <b64url32> [--variant genuine|software-key|untrusted-root|wrong-challenge|no-user-auth|unverified-boot|wrong-app] --biometric-ok true
pulse-sim $S bind --user-id usr_… --credential-id cred_… [--device-id dev_…]
pulse-sim $S sign-action --biometric-ok true req.json   # SingleRequest: action_type, target, content_hash, challenge_id, challenge[, grace{x_s,y_max,policy_version}]
pulse-sim $S sign-mgmt   --biometric-ok true req.json   # same with mgmt_type
pulse-sim $S sign-batch  --biometric-ok true req.json   # {actions:[…1–10], challenge_id, challenge}
pulse-sim $S sign-grace req.json                        # {anchor_assertion_id, content_hash[, content_len]} (Grace Key, no biometric)
pulse-sim $S status | lock | unlock | background | grace-end | pregen-gk | biometric-change
pulse-sim $S dpop-proof --htm POST --htu https://…/v1/actions/challenge [--ath …] [--nonce …]
```

`--biometric-ok false` models a failed match: no signature, `seq` unchanged;
5 failures lock biometry out until `unlock` (the passcode only re-enables
biometry; it never authorizes). `biometric-change` permanently invalidates the
ASK (`ask_status: INVALIDATED`, signing fails with `KEY_INVALIDATED`). The
Grace Key signs without a prompt but refuses while the device is locked and is
destroyed at chain end. `--now-ms` overrides the device clock. Attestations
are issued under `.dev/keys/test-attestation-root.*` (override with
`--root-dir` or `PULSE_TEST_ATTESTATION_DIR`). Go tests use
`tests/simdriver` (binary from `PULSE_SIM_BIN` or `target/debug/pulse-sim`).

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

### Device model I (M18): flow A, primary transfer, revoke

- New device: OTP on an existing handle → `POST /v1/devices/enrollment/verify` (credential `PENDING`,
  optional `"role":"PRIMARY"|"LINKED"`) → `POST /v1/devices/link-sessions` (QR payload, 5-minute TTL;
  `{"kind":"COMPANION",…}` for a web/desktop companion) → the ACTIVE primary signs `DEVICE_LINK`
  (or `PRIMARY_TRANSFER` when the requested role is PRIMARY) over
  `JCS({link_session_id, kind, role, key_hash})` and calls `POST /v1/devices/link-sessions/{id}/approve`
  → the new device calls `POST /v1/onboarding/{id}/complete` once to get its session.
- `DELETE /v1/devices/{id}` with a `DEVICE_REVOKE` over `JCS({device_id})` revokes a device, kills its
  sessions, clears its inbox/pending rows and appends a signed ledger `REVOKE`. `GET /v1/devices` lists devices.
- Approval and revoke re-check the signer (ACTIVE, role, unrevoked device) inside the transaction that
  holds the account lock, so a signer ended by a concurrent revoke or transfer is refused with
  `CREDENTIAL_REVOKED`. Every ledger change sends a `ledger.change` notice (`body.event` names the
  management type) to the verified handles and a push to each device, visible in `GET /v1/dev/outbox`.
- Caps: 1 primary, 3 linked, 4 signing credentials, 4 companions (`409 DEVICE_LIMIT`).
- Re-login on a device whose credential is still PROBATION/ACTIVE: OTP plus the enrollment binding
  signature (one ASK signature) with the same key; it returns a session with no hold.

### Public review mode
`make review-public` publishes the app over a public HTTPS tunnel behind a password and prints the URL, the password and a QR code (see docs/REVIEW.md). On a later run with a new tunnel URL the review accounts of the old URL are retired and their numbers can sign up again; on a stable URL (ngrok static domain) they are kept; `PULSE_REVIEW_RESET=1` releases them all. `make test-review-public` tests it, including a stop/restart with a previously used number.
