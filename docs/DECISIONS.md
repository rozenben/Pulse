# Design decisions (resolutions of DESIGN.md ambiguities)

DESIGN.md Revision 2 sections (§1, §5, §6, §15–§19) govern over the amended
Revision 1 text. Where the document is ambiguous or contradicts itself, this
implementation follows the resolutions below. Where a choice affects security,
the stricter reading was taken. Infrastructure substitutions are listed
separately in [DEVIATIONS.md](DEVIATIONS.md).

| ID | Conflict | Resolution |
|---|---|---|
| D-1 | §4.4 payload fields (`actor_id`, `target{}`, `challenge`, `seq`, `client_action_id`) vs §11.2 / §18.3 (`user_id`, `target_id`, `nonce`, `counter`); `digest` vs `action_hash` | §4.4 field names inside the signed payload; §11.2 outer envelope. `action_hash` = `digest` = `SHA-256("PULSE-AA-v1" ‖ 0x00 ‖ JCS(payload))`. Native signatures use `digest` as the ECDSA message hash — no double hashing. |
| D-2 | `client_ts` integer ms (§4.4) vs ISO string (§5.4, §11) | Integer milliseconds since the epoch. |
| D-3 | Challenge 32 B / 120 s (§4.5) vs 128 bits / 60 s (§9, §10.2, §11.4, §18.6); pool 4 vs 5 | 32 bytes, TTL 120 s (including call answer challenges). Pool of 4 pushed per device, at most 5 outstanding. |
| D-4 | Raw hash bytes vs prefixed hash strings | `"sha256:" + 64 lowercase hex` in JSON and signed payloads; raw 32 bytes in the database and in HKDF salts. |
| D-5 | `seq` for WebAuthn credentials | Omitted from the payload; `authenticatorData.signCount` is the counter. |
| D-6 | Batch format: §5.4 `actions[]` vs §11.8 `target_id = "batch"` | §5.4 `actions[]` (each with `action_type`, `target`, `content_hash`, `nonce`), with §4.4 common field names. No `grace` object allowed. |
| D-7 | Idempotency keyed by `client_action_id` (§4.6) vs by challenge (§11.1, §11.10) | Both honoured. On a challenge `GETDEL` miss, the durable consumed-challenge record is consulted: an identical digest returns the stored result; otherwise `409 CHALLENGE_ALREADY_USED` / `410 CHALLENGE_EXPIRED` / `404 CHALLENGE_UNKNOWN`. |
| D-8 | Reaction removal `null` (§2.3, §4.4) vs `"NONE"` (§10.4, §11.8) | `null` on the wire and in the hashed content; stored as `NONE`. |
| D-9 | Reactions to E2EE messages: `REACTION_SET` (§7.2) vs `MESSAGE_SEND` (§10.4, §17.12) | `MESSAGE_SEND` through the store-and-forward queue. Never eligible for grace. |
| D-10 | Grace send, capsule, ack and grace-policy endpoints unnamed | WS `message.send_grace` (WebSocket only, for connection binding), WS `grace.end`, `POST /v1/messages/{assertion_id}/capsules`, WS `message.delivery_ack` / `message.nack` / `message.expired`, `POST /v1/grace/policy`. |
| D-11 | Low-S enforcement vs authenticators that emit high-S | Reject high-S for native ASK and Grace Key signatures; normalize WebAuthn signatures to low-S before verification. |
| D-12 | May a `PROBATION` credential anchor grace? (§16.2 open item) | Yes after FIRST and flow A; no after flows B and C. |
| D-13 | Clock skew ±90 s (§4.6) vs ±120 s (§11.2) | ±90 s (stricter). |
| D-14 | Signing-credential cap 5 (§14.1) vs 4; `QUARANTINED` state (§10.1); recovery delay 72 h vs 7 days | Cap 4; the §6.6 state list only; 72 h with 3-of-5 recovery contacts, 7 days without, per §6.9. |
| D-15 | Web is a companion (§4.2, §6.5) vs the build's direct-signing WebAuthn web client | Web client enrolls a WebAuthn signing credential under a dev allow-listed AAGUID (`uv_biometric_assured: false`); it cannot anchor grace. Also recorded in DEVIATIONS.md. |
| D-16 | §19 cites grace as "§18" and old §6 numbers; §19.7 allows import on `PENDING` | Read §5.6 for grace and §6.5/§6.8/§6.9 for device references. Backup import only from `PROBATION` onward (stricter, §6.6). |
| D-17 | Enrollment returns `ACTIVE` (§11.3, §12.1); rejected-assertion row (§12.2); `post_versions` vs `post_revisions`; `visibility` vs `audience` | Enrollment returns `PENDING`. Rejections go to the audit stream only, never to assertion tables. Table `post_revisions`. API field `audience` maps to column `visibility`. |
| D-18 | Unnamed management types for group/handle/recovery-contact/strict-mode changes | `GROUP_CHANGE`, `HANDLE_CHANGE`, `RECOVERY_CONTACTS_SET`, `STRICT_MODE_SET`. |
| D-19 | AEAD and layout of Sealed Content `C` unspecified | `ver = 0x01`, XChaCha20-Poly1305, 24-byte IV; IDs in the AAD as wire-form UTF-8 strings, each prefixed by a 1-byte length. |
| D-20 | HKDF output lengths and SFrame direction labels unspecified | 32-byte outputs; ASCII `"a2b"` / `"b2a"` where `a` is the caller. |
| D-21 | Device-ledger entry hash unspecified | `SHA-256("PULSE-LEDGER-v1" ‖ 0x00 ‖ JCS({user_id, seq, event, credential_id, role, prev_hash, …}))`. |
| D-22 | Challenge "not bound to an action in advance" (§4.5) vs bound to `action_type` (§11.4) | Bound to `(user, credential, action_type)` but not to the target. Management challenges bind their `mgmt_type`. |
| D-23 | "Five" / "sixth" action types (§5.7, §6, §8) | Eight gated types: `MESSAGE_SEND`, `MESSAGE_SEND_GRACE`, `POST_CREATE`, `POST_EDIT`, `COMMENT_CREATE`, `REACTION_SET`, `CALL_PLACE`, `CALL_ANSWER`. |
| D-24 | Credential status cache 60 s (§13.2) vs ≤ 5 s (§4.7) | ≤ 5 s (stricter), plus push invalidation. |
| D-25 | Grace assertion rows in `action_assertions` (§5.6.4) vs message rows moved (§17) | `message_assertions`, 35-day retention, never in the WORM archive. |
| D-26 | §7.5 evidence tuple omits `K_c` | Use the §17.9 tuple, which includes `K_c`. |
| D-27 | Design point 100M DAU (§2.4) vs 50M (§13.1) | Not relevant to this build; tests assert correctness, not scale. |
| D-28 | Prefixed string IDs (`usr_`, `cred_`) vs UUID columns | UUIDv7 in storage; prefixed strings on the wire and in signed payloads, with one fixed mapping implemented in the Rust core crate. |
