> **REVISION 3 OVERRIDE (product owner decision, governs everything below):** the social feed is removed entirely. There are no posts, edits, comments, reactions/likes, feed, follows or friend requests, and no public post media. The action types POST_CREATE, POST_EDIT, COMMENT_CREATE and REACTION_SET no longer exist; the gated action types are MESSAGE_SEND, MESSAGE_SEND_GRACE, CALL_PLACE and CALL_ANSWER (plus management assertions). "Friends" is replaced by a private per-account **Contacts** list (save, edit, import from .vcf/.csv or the Contact Picker, exact-match discovery). Ignore any digest text about the feed. docs/DESIGN.md Revision 3 (milestone DOC3) is authoritative.

# Pulse Implementation Digest (DESIGN.md Revision 2)

**Precedence.** Rev 2 sections (§1, §5, §6, §15–§19) govern over the amended Rev 1 text (§2–4, §7–14). Where the document is ambiguous or self-contradictory, this digest picks one resolution, marked **[D-n]** and listed in §13. Build constraints (substitutions, simulator, web client) override the document.

---

## 1. Security invariants

| ID | Invariant (testable) | § |
|---|---|---|
| INV-1 | No gated write commits without a BAV-verified assertion; action rows carry `assertion_id NOT NULL` (UNIQUE where 1:1). | 4.6, 8.4, 10.6 |
| INV-2 | Fail closed: if the BAV or Redis is down, writes return `503 BAV_UNAVAILABLE`, there is no grace, and reads continue. No degraded mode exists. | 2.4, 13.4, 5.6.4 |
| INV-3 | A session token alone is read-only. An onboarding-scope token can neither read nor write (`403 ONBOARDING_SCOPE`). | 1, 6.3 |
| INV-4 | The server rebuilds the canonical payload (action type from endpoint, target from route/body, `content_hash` from received bytes); it must be byte-equal to the signed payload. | 4.6 |
| INV-5 | Challenges are single-use (atomic Redis `GETDEL`), bound to user, credential and action type, and expire. A missing key is a replay. `UNIQUE(challenge_id)` is the durable backstop. | 4.6, 10.2 |
| INV-6 | `client_ts` must be within ±90 s of server time. | 4.6 |
| INV-7 | ECDSA P-256 signature verifies over `digest` against the stored key; low-S enforced, DER normalized. | 4.6 |
| INV-8 | WebAuthn: type `webauthn.get`, challenge = b64url(digest), origin allow-listed, rpIdHash matches, UP and UV set, signCount increases (or both are 0). UV=0 gives `ASSERTION_UV_MISSING`. | 4.6 |
| INV-9 | `seq` is strictly greater than the last accepted value per credential; a regression rejects the write, flags the credential and notifies the user. | 4.6 |
| INV-10 | Idempotency: the same `client_action_id` with the same digest returns the original result; with a different digest it is rejected. A retry never re-enqueues a message. | 4.6, 17.9 |
| INV-11 | Gated actions are accepted only from `ACTIVE` or `PROBATION` credentials; granting management assertions only from `ACTIVE`. Never from `PENDING`, `HOLD`, `FROZEN`, `INVALIDATED` or `REVOKED`. | 6.6 |
| INV-12 | The BAV has no code path that accepts a PIN, password, OTP or passcode as authorization for a gated action. | 5.5 |
| INV-13 | Enrollment requires a verified platform attestation; software keys and backup-eligible (synced) keys are refused (`CHECK (attestation_verified AND NOT backup_eligible)`). The dev test attestation root is not trusted by production config. | 4.3, 10.1 |
| INV-14 | An OTP never grants authority: it cannot activate a credential, shorten a hold or authorize a write. | 6.3 |
| INV-15 | A new device never removes an old one without a biometric-signed statement from an existing credential or an unvetoed hold. No admin API activates a credential or shortens a hold. | 6.2, 6.9 |
| INV-16 | A veto requires an ASK signature (no session needed), revokes the pending credential and blocks onboarding for 24 h. A freeze does not stop a hold clock. | 6.10 |
| INV-17 | Caps: exactly 1 primary, at most 3 linked, at most 4 signing credentials, at most 4 companions; one live credential per device; one primary per user (partial unique indexes). | 6.5, 6.15 |
| INV-18 | A biometric-set change invalidates the ASK (`INVALIDATED`); the credential can never sign again. | 6.12 |
| INV-19 | A revoked or frozen credential is rejected within 5 s (status cache TTL ≤ 5 s plus push invalidation). | 4.7 |
| INV-20 | The device ledger is append-only and hash-chained. `ADD` and `PROMOTE` are signed by an existing ASK. `RECOVERY_RESET` is the only chain break. The server may initiate only `REVOKE`. | 6.7 |
| INV-21 | Grace applies only to `DIRECT`, accepted conversations, sealed content ≤ 4 KB (server-enforced) and text only (recipient-enforced). It never applies to groups, batches, reactions or media. | 5.6.1 |
| INV-22 | A grace grant is valid only inside an ASK-signed single `MESSAGE_SEND` from a native credential, with `x_s`/`y_max` ≤ recipient policy and system maximums (hard 120 s / 10) and a current `policy_version`. An invalid grant is ignored and the message is still accepted. | 5.6.4 |
| INV-23 | X runs from server acceptance of the anchor and never slides. At most Y grace messages per chain. One live chain per credential; a new anchor ends the previous chain. | 5.6.1 |
| INV-24 | Each grace message must arrive on the anchor's WebSocket connection, with `grace_index == next_index`, `prev_digest == last_digest`, a valid GK signature and unchanged policy. The index advances by atomic compare-and-set. Any failed check deletes the chain state. | 5.6.4 |
| INV-25 | Domain separation: a GK signature (`PULSE-GA-v1`) can never verify as an ASK assertion (`PULSE-AA-v1`). | 5.6.3 |
| INV-26 | Tightening the policy, a block, revocation, freeze, socket close or the kill switch ends the chain server-side at once. | 5.6.5 |
| INV-27 | Recipients verify independently (§7.3 five checks, plus grace-chain checks). A failure is dropped and reported, never rendered as "unverified". A grace message is never rendered without its anchor and never shows the shield badge. | 7.3, 5.6.3, 5.6.7 |
| INV-28 | Batches: at most 10 items, all frozen before the prompt, one signature, one assertion row per item (`batch_index`), per-item results. A batch can never anchor grace, and a grace message can never be in a batch. | 5.4 |
| INV-29 | The server never stores message plaintext. `content_hash = SHA-256(C)` is recomputed by the server. | 7.2 |
| INV-30 | Sealed content, capsules and the envelope are deleted at the last delivery-set ack or 30 days after acceptance (table backstop 31 days). There is no durable message table. | 17.5 |
| INV-31 | The delivery set is snapshotted at acceptance and never extended. It excludes the sending device and revoked, dormant, lost, `PENDING` and `HOLD` devices. | 17.6, 6.6 |
| INV-32 | `MESSAGE_SEND(_GRACE)` assertion records are retained 35 days in `message_assertions` and never written to the WORM archive (hourly Merkle roots only). Every queued message resolves to one. | 17.8 |
| INV-33 | Extra capsules are accepted only for an accepted `assertion_id`, while the content row exists, and for delivery-set devices. | 7.4, 17.9 |
| INV-34 | A device acks only after decrypting, passing the §7.3 checks and persisting the evidence tuple. Acks and nacks are session-only. | 17.6 |
| INV-35 | No `calls` row without a `CALL_PLACE` assertion; no `call_participants` row without an assertion; no `call_modifications` row without a management assertion (`NOT NULL UNIQUE`). | 18.12 |
| INV-36 | `CALL_ANSWER` binds `place_action_hash` to the stored value (`422 CALL_PLACE_HASH_MISMATCH`). The first accepted answer wins. No media or keys exist before both assertions verify. | 18.3–18.6 |
| INV-37 | SFrame keys are derived only from the ephemeral-key DH, salted with both action hashes. The peer DTLS certificate must hash to the signed fingerprint. | 18.4 |
| INV-38 | The callee rings only if the offer is authentic and fresh (≤ 90 s, unseen `call_id`). A stale offer becomes a verified missed call; an invalid one produces no ring and a report. | 18.5 |
| INV-39 | Widening a call (first video, each screen share, ringing a member) requires a `CALL_MODIFY` management assertion. | 18.8 |
| INV-40 | A backup never touches Pulse servers and holds no keys or authority. A tampered, reordered, truncated or oversize (> 256 MB) file, or one with the wrong account, fails import. Each imported message re-passes checks 1–4. Import is merge-only. | 19 |
| INV-41 | TURN and SFU credentials are issued only against a BAV-accepted call. | 18.2 |
| INV-42 | The BAV result reaches write services only as a 5-second signed verification token bound to `digest`. Each stored assertion carries `bav_receipt_sig`. | 4.6, 10.2 |
| INV-43 | No secrets, content or biometric data appear in audit streams. Rejections go to the audit stream only, not to the assertion tables. | 10.2, 14.2 |

---

## 2. Action types, management assertions, session-only operations

### 2.1 Gated action types (eight)

| Type | Signed by | Target | Endpoint / WS op |
|---|---|---|---|
| `MESSAGE_SEND` (1:1 and group, any content; includes reactions to E2EE messages **[D-9]**) | ASK | conversation | `POST /v1/messages`, `message.send` |
| `MESSAGE_SEND_GRACE` (1:1 text follow-up) | Grace Key, delegated by an anchor | conversation | WS only **[D-10]** |
| `POST_CREATE` | ASK | container (user, group or page) | `POST /v1/posts` |
| `POST_EDIT` | ASK | post | `PATCH /v1/posts/{id}` |
| `COMMENT_CREATE` | ASK | post, or parent comment for replies | `POST /v1/comments` |
| `REACTION_SET` (set, change or remove) | ASK | post or comment | `POST /v1/reactions`, `/batch` |
| `CALL_PLACE` | ASK | conversation | `POST /v1/calls`, `call.place` |
| `CALL_ANSWER` | ASK | call | `POST /v1/calls/{id}/answer`, `call.answer` |

Wherever the document says "the five action types", read all gated types.

### 2.2 Management assertions

These use the same envelope and pipeline, with `mgmt_type` replacing `action_type`. They are stored in `action_assertions` with `mgmt_type` in the `action_type` column.

| `mgmt_type` | Signer | Notes |
|---|---|---|
| `DEVICE_LINK` | Primary, ACTIVE | Flow A, adds a linked device or companion |
| `PRIMARY_TRANSFER` | Primary, ACTIVE | Flow A, `PROMOTE` |
| `PRIMARY_SPONSOR` | Linked, ACTIVE | Flow B, starts the hold |
| `DEVICE_REVOKE` | Any ACTIVE credential | Terminal |
| `ONBOARDING_VETO` | Any ACTIVE or PROBATION credential | No session required |
| `REENROLL_GRANT` | The current ASK of that device | Valid 15 min |
| `RECOVERY_ATTEST` | A recovery contact's ACTIVE ASK | Flow C |
| `UNFREEZE` | ACTIVE credential; for lost mode, that device's own ASK | |
| `GRACE_POLICY_SET` | Recipient's ASK | §5.6.2 |
| `CALL_MODIFY` | A call participant | §18.8 |
| Group membership or rename, handle change, recovery-contact change, strict mode | Primary for account settings (§6.6); group admin for group changes | The document gives no type names; use `GROUP_CHANGE`, `HANDLE_CHANGE`, `RECOVERY_CONTACTS_SET`, `STRICT_MODE_SET` **[D-18]** |

Three signatures are local-only and never sent to the BAV: the backup export statement, the import record, and recovery-key setup or rotation (§19.7).

### 2.3 Session-only (no assertion)

- All reads; challenge requests.
- Typing, presence, read and delivery receipts.
- Delivery ack and nack; `grace.end`.
- Soft delete of own post or comment (30-day restore, rate-limited). Message delete is an E2EE control message, and the server drops the message if it is still queued.
- Friend and follow requests, profile edits, blocks, group administration other than membership or rename.
- Media upload.
- Prekey upload, ratchet steps, MLS key updates and ledger-driven commits.
- `call.answering`, decline, cancel, leave and `call.signal`.
- Session list and remote sign-out.
- Account freeze and lost mode (session or OTP).
- Capsule re-delivery against an accepted `assertion_id`.

---

## 3. Canonical payloads and signing inputs

### 3.1 Encoding rules

- Canonicalization is RFC 8785 JCS, UTF-8.
- Binary values are base64url without padding.
- Hashes are `"sha256:" + 64 lowercase hex` **[D-4]**.
- Signatures are ASN.1 DER ECDSA P-256, base64url.
- Timestamps in signed payloads are integer milliseconds since the epoch **[D-2]**.
- `‖` is byte concatenation; domain separators are ASCII followed by one `0x00` byte.
- The single Rust core crate produces and verifies all of this for the BAV, the simulator, tests and the web client (WASM).

### 3.2 Single-action payload (§4.4 field names govern **[D-1]**)

```json
{
  "v": 1,
  "action_type": "COMMENT_CREATE",
  "actor_id": "usr_…",
  "credential_id": "cred_…",
  "target": { "type": "post", "id": "pst_…" },
  "content_hash": "sha256:…",
  "challenge_id": "chl_…",
  "challenge": "b64url(32 bytes)",
  "client_action_id": "<UUIDv7>",
  "client_ts": 1767225600123,
  "seq": 4812
}
```

- `target.type` is one of `conversation`, `timeline`, `group`, `page`, `post`, `comment`, `call`.
- `seq` is the app-maintained monotonic counter for native keys. For WebAuthn, omit `seq` and use `authenticatorData.signCount` **[D-5]**.
- An anchor adds the optional `"grace": {"gk_pub": b64url(P-256 SPKI), "x_s": 60, "y_max": 5, "policy_version": 7}`.
- A management assertion has the same shape with `"mgmt_type"` in place of `"action_type"`.

```
digest = SHA-256( "PULSE-AA-v1" ‖ 0x00 ‖ JCS(payload) )
```

- **Native:** the ECDSA P-256 signature is computed with `digest` as the message hash (equivalently, `SHA256withECDSA` over the message `"PULSE-AA-v1" ‖ 0x00 ‖ JCS(payload)`), with no double hashing **[D-1]**.
- **WebAuthn:** `credentials.get({challenge: digest, userVerification: "required"})`. The authenticator signs `authenticatorData ‖ SHA-256(clientDataJSON)`. The envelope adds `authenticator_data` and `client_data_json`.
- **`action_hash`** (§11, §18) is the same value as `digest` **[D-1]**. `place_action_hash` and `answer_action_hash` are the digests of those assertions.

**Wire envelope (§11.2):**

```json
{ "version": 1, "format": "pulse-native-v1" | "webauthn",
  "credential_id": "…", "challenge_id": "…",
  "signed_payload": { …payload above… },
  "signature": "…", "authenticator_data": "…", "client_data_json": "…" }
```

### 3.3 `content_hash` inputs (server recomputes)

| Action | Input to SHA-256 |
|---|---|
| `MESSAGE_SEND`, `MESSAGE_SEND_GRACE` | Raw bytes of Sealed Content `C` |
| `POST_CREATE` | `JCS({text, media:[{media_id, sha256}], audience})` |
| `POST_EDIT` | Same, plus `base_version` |
| `COMMENT_CREATE` | `JCS({text, media})` |
| `REACTION_SET` | `JCS({"reaction": "LIKE"})`, or `JCS({"reaction": null})` for removal **[D-8]** |
| `CALL_PLACE` 1:1 | `JCS({call_id, kind:"DIRECT", media, offer_hash})`, with `offer_hash = SHA-256(C_offer)` |
| `CALL_ANSWER` 1:1 | `JCS({call_id, place_action_hash, media, answer_hash})` |
| `CALL_PLACE` group | `JCS({call_id, kind:"GROUP", media, mls_epoch, key_fp, offer_hash})` |
| `CALL_ANSWER` group | `JCS({call_id, place_action_hash, media, mls_epoch, key_fp, leaf_index, dtls_fingerprint})` |
| `CALL_MODIFY` | `JCS(modification)`, e.g. `{"type":"SCREEN_SHARE"}`, `{"add_media":"video"}`, `{"ring":[user_id]}` |
| `GRACE_POLICY_SET` | `JCS({conversation_id \| "default", x, y, policy_version})` |

### 3.4 Batch payload (§5.4 governs **[D-6]**)

The common fields of §3.2 are kept (`v`, `actor_id`, `credential_id`, `challenge_id`, `challenge`, `client_action_id`, `client_ts`, `seq`). `action_type`, `target` and `content_hash` are replaced by an ordered list:

```json
"actions": [ {"action_type":"REACTION_SET","target":{"type":"post","id":"…"},
              "content_hash":"sha256:…","nonce":"<per-item UUIDv7>"} , … ]
```

- Same `PULSE-AA-v1` digest, one challenge, one signature.
- 1–10 items. Types are `REACTION_SET`, or `MESSAGE_SEND` from the offline outbox only.
- A `grace` object is forbidden.
- Persisted as one `action_assertions` row per item, sharing `assertion_id`, with `batch_index`.
- Per-item authorization, rate limit and result.
- `evidence_id` (§19.9) stays unique per item through `content_hash`.

### 3.5 Sealed Content and Key Capsule (§7.2)

```
P        = deterministically padded plaintext (text, or media pointers + keys + blob SHA-256; never media bytes)
K_c, r   = random 32-byte content key, 32-byte commitment opening
commit   = HMAC-SHA256(key = r, msg = P)
C        = ver ‖ commit ‖ iv ‖ AEAD(K_c, iv, P ‖ r, aad = commit ‖ conversation_id ‖ sender_credential_id)
content_hash = SHA-256(C)
capsule  = { K_c, content_hash }   → Double Ratchet per device (1:1) / one MLS PrivateMessage (group)
```

- The AEAD, IV size and ID encoding are not specified. Use `ver = 0x01`, XChaCha20-Poly1305, a 24-byte IV, and IDs in the AAD as their wire-form UTF-8 strings, each prefixed by a 1-byte length **[D-19]**.
- Order: seal, then sign, then encrypt capsules only after the signature exists, then submit `{C, assertion, capsules[]}`.
- **Evidence tuple** (§17.9), kept locally per message: `P, r, K_c, header(ver, commit, iv)`, the full assertion and `bav_receipt_sig`. For grace: `P, r, C`, the grace assertion, the chain back to the anchor, and the anchor assertion.

### 3.6 Grace message (§5.6.3)

```json
{ "v":1, "action_type":"MESSAGE_SEND_GRACE", "actor_id":"…", "credential_id":"…",
  "target":{"type":"conversation","id":"…"}, "content_hash":"sha256:…",
  "anchor_assertion_id":"aa_…", "grace_index":2, "prev_digest":"sha256:…",
  "client_action_id":"<UUIDv7>", "client_ts":1767225631877 }
```

```
digest_i   = SHA-256( "PULSE-GA-v1" ‖ 0x00 ‖ JCS(payload_i) )
signature  = ECDSA-P256 by GK with digest_i as message hash (low-S)
prev_digest(1) = anchor digest (§3.2);  prev_digest(i) = digest_(i-1);  grace_index starts at 1
```

There is no challenge and no `seq`. Replay protection is the single-use pair `(anchor_assertion_id, grace_index)`. The GK is an ephemeral P-256 key, non-exportable, not biometric-gated, one per chain, destroyed at chain end.

### 3.7 Call key schedule (§18.4)

`P_offer` and `P_answer` are `{call_id, media, dtls_fingerprint, ice:{ufrag,pwd}, e_pub:"x25519:b64url(32B)"}`, sealed as in §3.5.

```
dh          = X25519(e_priv_self, e_pub_peer)
call_secret = HKDF-SHA256(ikm = dh, salt = place_action_hash ‖ answer_action_hash (raw 32B each), info = "PULSE-CALL-v1")
k_a2b,k_b2a = HKDF-Expand(call_secret, "sframe" ‖ direction)        // SFrame base keys
Group: call_base(E) = MLS-Exporter("pulse-call-v1", call_id, 32)
       key_fp(E)    = SHA-256(MLS-Exporter("pulse-call-fp-v1", call_id, 32))
       sender_key   = HKDF-Expand(call_base(E), "sframe" ‖ leaf_index);  KID = (E mod 2^16) ‖ leaf_index
```

- Output length and the `direction` encoding are not specified. Use 32-byte outputs and ASCII `"a2b"` / `"b2a"`, where a is the caller **[D-20]**.
- SFrame (RFC 9605) uses `AES_256_GCM_SHA512_128`.
- `call_id` is a caller-chosen UUIDv7.

### 3.8 Other signed objects

- **Backup export statement:** ASK over `"PULSE-BKP-EXPORT-v1" ‖ 0x00 ‖ JCS({file_id, header_hash, trailer_digest, record_count, user_id, credential_id, created_at})`.
- **Backup header MAC:** `HMAC-SHA256(BFK, "PULSE-BKP-v1 header" ‖ header bytes)`.
- **HPKE info:** `"PULSE-BKP-v1" ‖ file_id`.
- **Enrollment binding (§6.8):** after one biometric prompt, the ASK signs the enrollment challenge, the E2EE public keys and device metadata; the E2EE identity key counter-signs the ASK public key. iOS App Attest client data is `SHA-256(enrollment_challenge ‖ public_key)`.
- **Ledger entry hash:** format not specified. Use `SHA-256("PULSE-LEDGER-v1" ‖ 0x00 ‖ JCS({user_id, seq, event, credential_id, role, prev_hash, …}))` **[D-21]**.

---

## 4. BAV verification

### 4.1 Edge and write-path contract (§8.1, §8.4)

1. The gateway rejects a gated route without `action_assertion` (`428 ASSERTION_REQUIRED`). On the WebSocket the frame is dropped with an error frame.
2. The domain service authenticates the session and authorizes the action (membership, blocks, visibility).
3. The domain service canonicalizes and recomputes `content_hash`.
4. It calls `BAV.VerifyAndConsume(assertion, expected{user, device, action_type, target, content_hash})`.
5. On OK, it persists the row with `assertion_id` in the same transaction as the assertion record.
6. It publishes the event (Redis Streams).

If persistence fails after the BAV has run, the challenge is burned and the user must be prompted again; this is also true for `VERSION_CONFLICT` and every call rejection after the BAV.

### 4.2 Checklist for ASK assertions, in order (§4.6 merged with §11.2)

1. **Schema and version** are valid (`400 ASSERTION_MALFORMED`).
2. **Session.** Token and DPoP proof are valid; `actor_id` equals the session user. Exception: `ONBOARDING_VETO` needs no session.
3. **Credential.** It belongs to the actor; status is `ACTIVE` or `PROBATION` (granting management types: `ACTIVE` only, plus the role check); attestation is within policy; the account is not frozen (`423`). Status cache TTL ≤ 5 s.
4. **Payload reconstruction.** The rebuilt payload is byte-equal to the client's (`422 ASSERTION_PAYLOAD_MISMATCH`; action type mismatch gives `403 ASSERTION_ACTION_MISMATCH`).
5. **Challenge.** Redis `GETDEL chal:{id}`. The record must match `challenge`, user, credential and action type, and be unexpired. On a miss, consult the durable consumed-challenge record: an identical digest returns the stored result; otherwise `409 CHALLENGE_ALREADY_USED`, `410 CHALLENGE_EXPIRED` or `404 CHALLENGE_UNKNOWN` **[D-7]**.
6. **Freshness.** `|now − client_ts| ≤ 90 s` (`400 ASSERTION_CLOCK_SKEW`).
7. **Signature** over `digest`. Native signatures must be low-S (high-S is rejected). WebAuthn signatures are normalized to low-S before verification **[D-11]**.
8. **WebAuthn only.** `type == "webauthn.get"`; `challenge == b64url(digest)`; origin on the allow-list; `rpIdHash == SHA-256(rpId)` (production `pulse.app`, configurable in dev); UP and UV set (`403 ASSERTION_UV_MISSING`); `signCount` greater than stored, or both 0.
9. **Counter.** `seq` greater than the last accepted value, by Redis compare-and-set (`403 ASSERTION_COUNTER_REGRESSION`; credential flagged, user notified).
10. **Idempotency.** A seen `(actor, client_action_id)` with the same digest returns the original result; a different digest is rejected.
11. **Authorization and policy.** Target permissions, rate limits (`429`), probation restrictions.
12. **Grace grant, if present.** Evaluated per §4.3; failure of the grant never fails the message.
13. **Persist.** The assertion row (`UNIQUE(challenge_id)`, `UNIQUE(actor_id, client_action_id)`), `bav_receipt_sig`, an audit event, and a 5-second verification token bound to `digest`. The response includes `next_challenge`.

Any failure produces a typed error and an audit event; no assertion row is written.

### 4.3 Grace: anchor grant checks (§5.6.4)

All must hold, otherwise the ack reports `grace: null`:

- the conversation is `DIRECT` and accepted (not a pending message request);
- the credential is native (`ios_se` or `android_keystore`; not WebAuthn, external FIDO or companion-relayed) and its status allows anchoring **[D-12]**;
- the assertion is a single online `MESSAGE_SEND`, not a batch;
- `x_s ≤ X_eff` and `y_max ≤ Y_eff`, where `X_eff = min(X_recipient_policy, X_sender_cap, X_system_max)` and the same for Y; per-chat policy overrides the account default;
- `policy_version` is current;
- the kill switch is off (system maximums above 0).

On success the BAV writes Redis `grace:{credential_id}` with TTL `x_s`: `{anchor_assertion_id, conversation_id, gk_pub, y_max, expires_at = accepted_at + x_s, next_index = 1, last_digest = anchor digest, ws_connection_id}`. This replaces any previous chain. The ack returns `grace_expires_at` and `y_max`.

### 4.4 Grace: per-message checks, in order (any failure deletes the chain state)

1. Session and DPoP are valid, and the frame arrived on the same WebSocket connection as the anchor.
2. The credential is still eligible, the account is not frozen, attestation is within policy.
3. Chain state exists and matches `anchor_assertion_id`, actor, credential and conversation (`GRACE_NOT_ACTIVE`).
4. Server `now ≤ expires_at` (`GRACE_EXPIRED`); `client_ts` within ±90 s.
5. `grace_index == next_index`, `grace_index ≤ y_max` (`GRACE_LIMIT_REACHED`), `prev_digest == last_digest` (`GRACE_CHAIN_BROKEN`).
6. Payload rebuilt, `content_hash` recomputed, `len(C) ≤ 4 KB`.
7. GK signature over `digest_i` verifies against `gk_pub`, low-S.
8. Recipient policy unchanged since the anchor (`GRACE_POLICY_CHANGED`), no block, rate limits pass (counted against `MESSAGE_SEND`).
9. Atomic compare-and-set advances `next_index` and `last_digest`; an assertion row is persisted with `anchor_assertion_id` and `grace_index`; the message is enqueued.

For every grace error, the client prompts and resends the same `C` as a `MESSAGE_SEND`, which becomes the next anchor.

**Server-enforced chain-enders:** X elapsed; Y used; any rejected grace message; socket closed or replaced; policy tightened, block, or "Require verification"; credential or account revoked, frozen or invalidated; a new anchor from the same credential; a `grace.end` frame; the kill switch. Client-only enders are backgrounding, leaving the chat, attaching media, and a clock jump over 5 s. The client stops offering grace 2 s before expiry.

### 4.5 Recipient-side checks

**Every message (§7.3):**

1. Decrypt the capsule; `SHA-256(C)` equals the capsule's `content_hash` and the assertion's.
2. Decrypt `C`; `commit == HMAC-SHA256(r, P)`.
3. The assertion signature verifies against the ASK from the sender's device ledger; the credential was live at the timestamp.
4. The target is this conversation.
5. The capsule arrived on the session or leaf cross-bound to that credential.

**Grace additionally (§5.6.3):** the anchor is present, fully verified, and its grant is within the recipient's own policy and the hard maximums; the GK signature verifies; `grace_index ≤ y_max` and `prev_digest` links; `client_ts − anchor.client_ts ≤ x_s·1000`; the conversation matches and the content is text only.

**Call offer (§18.5):** checks 1–4 with `action_type == CALL_PLACE`, `call_id` in `P` equal to the signed one, plus freshness (≤ 90 s, unseen `call_id`). The caller checks the answer the same way, plus `place_action_hash` equal to its own.

---

## 5. Credentials, devices and roles (§6)

### 5.1 States (§6.6 is the single list)

`PENDING → HOLD → PROBATION → ACTIVE`, plus `FROZEN`, `INVALIDATED`, `REVOKED`.

| From | To | Trigger |
|---|---|---|
| (none) | PENDING | OTP passed, key attested, binding verified |
| PENDING | PROBATION | First device, or primary approval (flow A) |
| PENDING | HOLD | `PRIMARY_SPONSOR` (flow B) or recovery evidence (flow C) |
| PENDING | REVOKED | Cancelled, or no approval within 24 h |
| HOLD | PROBATION | Hold elapsed with no veto (scheduled job writes the ledger entry) |
| HOLD | REVOKED | `ONBOARDING_VETO` from any existing ACTIVE or PROBATION credential |
| PROBATION | ACTIVE | Probation elapsed |
| PROBATION, ACTIVE | FROZEN | Lost mode, attestation failure, risk |
| FROZEN | ACTIVE | Biometric-signed unfreeze or fresh attestation |
| PROBATION, ACTIVE | INVALIDATED | Biometric set changed |
| INVALIDATED | REVOKED | Replaced by a re-enrolled credential |
| PROBATION, ACTIVE, FROZEN | REVOKED | Revocation, primary transfer, recovery reset, 90 days unseen (ACTIVE) |

**Capabilities:**

| Capability | PENDING / HOLD | PROBATION | ACTIVE |
|---|---|---|---|
| Reads; in delivery sets; E2EE keys published | No | Yes | Yes |
| Sign gated actions | No (`403 CREDENTIAL_ON_HOLD`) | Yes. After flows B and C: 25% rate limits and no first contact with non-contacts | Yes |
| Receive history transfer; import backup | No | Yes | Yes |
| Export backup; change handles, recovery contacts or strict mode | No | No | Primary only |
| Link, transfer, sponsor, attest recovery | No | No (`PROBATION_RESTRICTED`) | Per role |
| Revoke another device | No | No | Yes |
| Veto; freeze account | No | Yes | Yes |

### 5.2 Roles and caps (§6.5)

| Role | Cap | Powers |
|---|---|---|
| PRIMARY (phone, ASK) | Exactly 1 | Signs all gated types. Only role that links instantly, transfers primary, changes handles, recovery contacts or strict mode, and exports backups. Never auto-revoked. |
| LINKED (own ASK, or biometric FIDO2 key) | ≤ 3 | Signs all gated types; vetoes, freezes, revokes (including a lost primary); sponsors a primary replacement (with hold). Cannot link devices or change security settings (`ROLE_NOT_PERMITTED`). |
| COMPANION (web or desktop, E2EE keys, no ASK) | ≤ 4 | Composes; a signing device signs. No authority. Linked and unlinked from the primary. |

- At most 4 signing credentials (`SELECT … FOR UPDATE` on `users` in the activating transaction; `409 DEVICE_LIMIT`).
- Strict single-device mode (opt-in) disables linked devices.
- "Log out" on a signing device means revoke.
- In this repository the web client signs directly with WebAuthn (dev allow-listed AAGUID, `uv_biometric_assured: false`, cannot anchor grace) **[D-15]**.

### 5.3 Onboarding flows (§6.9)

| Flow | Evidence | Hold | Probation | Ledger |
|---|---|---|---|---|
| FIRST | OTP on the handle | None | 7 days, new-account limits | Genesis `ADD` |
| A (primary present) | 1 OTP, QR, primary's `DEVICE_LINK` or `PRIMARY_TRANSFER` | None | 24 h | `ADD` or `PROMOTE`; on transfer the old primary is revoked or demoted in the same transaction |
| B (linked present) | OTP on every verified handle, `PRIMARY_SPONSOR` | 24 h, vetoable | 72 h | `PROMOTE`; old primary `REVOKE`d at completion |
| C (no credential) | OTP on every verified handle; optional 3-of-5 `RECOVERY_ATTEST` | 72 h with contacts, 7 days without; 24 h for same-device re-enrollment with DPoP/attest continuity | 7 days | `RECOVERY_RESET`; all old credentials `REVOKE`d; new E2EE identity |
| REENROLL (pre-authorized) | `REENROLL_GRANT` (15 min) from the current ASK | None | None; takes the old role | `ADD` + `REVOKE` of the old credential |

Common mechanics:

- `POST /onboarding/sessions` (response identical for unknown handles) → OTP verify → onboarding token → enrollment options and verify (credential `PENDING`) → link session (QR, 5-minute TTL) → approval or evidence.
- E2EE keys are published only on leaving `PENDING`/`HOLD`.
- Every ledger change notifies all devices and all verified handles.
- During a hold, alerts repeat and each carries a veto challenge.
- Re-login on a device whose credential is still `ACTIVE` needs an OTP and one ASK signature, with no hold.

### 5.4 Controls (§6.10)

| Control | Who | Effect | Undo |
|---|---|---|---|
| Veto | ACTIVE or PROBATION credential, ASK signature only | Pending credential `REVOKED`; onboarding blocked 24 h (`409 ONBOARDING_VETOED`) | None |
| Account freeze | Any session, or OTP | Blocks all gated writes and linking (`423`); does not stop hold clocks | `UNFREEZE` from an ACTIVE credential, or completed recovery |
| Lost mode | OTP or any other credential | That credential `FROZEN`, its session ended, removed from delivery sets | Signed by that device's own ASK |
| Revoke | Any ACTIVE credential, biometric | Immediate; sessions killed; inbox and pending rows deleted | Terminal |

### 5.5 Sessions and ledger

- Access tokens last 15 min; refresh tokens rotate and are DPoP-bound; reuse revokes the token family and alerts the user.
- Idle expiry: signing device 30 days, companion 14 days. Onboarding token: 24 h or the end of the hold.
- Ledger events: `ADD`, `PROMOTE`, `REVOKE`, `INVALIDATE`, `RECOVERY_RESET`. Old chain segments are kept permanently and must be served by `GET /v1/users/{id}/credentials`.
- Public keys and ledger heads are appended to the key-transparency log (a Merkle log in Postgres), together with BAV receipt public keys and their rotation history.
- Attestation hygiene: re-attest every 180 days; fresh integrity assertion every 24 h of use; failure moves the credential to `FROZEN`. Stored `attestation_strength` is `ANDROID_KEY_ATTESTED` or `IOS_APP_ATTESTED` (plus a dev/test value).

---

## 6. Store-and-forward (§17)

**Delivery set**, snapshotted at acceptance: every non-revoked, non-dormant, non-lost E2EE endpoint (including companions) of every current member, including the sender's sibling devices, excluding the sending device, and excluding `PENDING`/`HOLD` devices. It is never extended.

**Accept.** After BAV OK: allocate `conversation_seq` from `conversations.next_seq`; write `queued_messages`, one `message_pending` row and one `device_inbox` row per device, and one `queue_expiry` row. If capsules are missing, accept anyway and return the list of missing devices; the sender supplies them against the `assertion_id` with no prompt.

**Ack** (only after decrypt, §7.3 checks and local persistence): delete that device's inbox and pending rows; if the pending set is now empty, delete the `queued_messages` row. A race between two final acks may leave the content until the TTL, which is acceptable.

**Nack:** increment `nack_count` and ask the sender for a fresh capsule, which overwrites the inbox row. After 5 nacks the device is told to restore from a sibling and its pending row is cleared.

**Expiry reaper** (30 days): read the remaining pending devices, delete content and pending rows, and enqueue a `NOTICE` (`message.expired`, naming the devices) to the sender's devices. It never re-sends. At a `RECOVERY_RESET` it also sends `message.expired` for messages queued only for revoked devices.

**Revocation or dormancy:** delete the device's inbox and pending rows and apply the empty-set check.

**Dormancy:** a device unseen for 30 days gets `dormant_since` and is left out of new sets; it is reactivated on reconnect. A linked device unseen for 90 days is revoked.

**History:** `GET /v1/conversations/{id}/messages` returns only the caller's undelivered queue. Gaps in `conversation_seq` are shown as "N messages were not delivered". History arrives by device-to-device transfer (flows A and B; relayed, not stored; re-verified from evidence tuples) or by backup import.

**Retention:**

| Data | Retention |
|---|---|
| `C`, capsules, forwarded envelope | Until the final ack; at most 30 days (table backstop 31 days) |
| `message_assertions` (`MESSAGE_SEND` and grace) | 35 days; no WORM copy; hourly Merkle root archived |
| Other `action_assertions` (posts, comments, reactions, calls, management) | 13 months |
| Consumed challenge and idempotency result | 24 h |
| Per-credential counter | Life of the credential |
| E2EE media blobs | 30 days from upload |
| Sealed call offers and answers | Inbox only; deleted on ack or ring expiry |
| `call_log` | 13 months |
| Conversation, membership, `next_seq` | Life of the conversation |
| Device ledger and key-transparency log | Permanent |
| Rejection events | 90 days |
| Posts, comments, reactions | Durable; soft delete with 30-day restore |

The server does not keep `media_refs`, `kind`, `last_message_at` or `last_read_msg_id`. Queue tables are excluded from backups. Reconciliation job: every `queued_messages` row resolves to a valid `message_assertions` row. A canary alerts on content older than TTL plus 3 days.

---

## 7. Calls (§18)

- **States:** `RINGING → ACTIVE →
 ENDED`; from `RINGING` also `MISSED` (ring timeout), `DECLINED`, `CANCELLED`, `FAILED`.
- **Place.** Authorize (membership, blocks, §18.10 limits; a blocked caller gets `403 FORBIDDEN_TARGET` before any fan-out), recompute `content_hash`, BAV, insert `calls` (`RINGING`) and the caller's `call_participants` row. Send `call.ring` to all of the callee's live devices with the sealed offer, capsule, full `place_assertion` and an `answer_challenge`; send a push (notification sink) to offline devices. Return ICE servers and `place_action_hash`.
- **Answer.** The answerer must be a ringed member, the state `RINGING` (or `ACTIVE` for a group join), and `place_action_hash` must equal the stored value. The first accepted answer wins; later ones get `409 CALL_ALREADY_ANSWERED` with their challenge consumed. `call.answered` (sealed answer, capsule, assertion) goes to the caller and to sibling devices.
- **Ring timing.** Ring timeout 45 s from acceptance; one 30 s extension on `call.answering` (session-only, grants nothing). Glare: the lower `call_id` survives.
- **Missed calls.** A missed call is the stored, verified `CALL_PLACE` assertion. Offers queued for offline devices arrive stale and never ring. There is no voicemail.
- **Group calls.** Every non-starter submits `CALL_ANSWER` (ring or late join) and gets a 30 s SFU admission token bound to `(call_id, credential_id, dtls_fingerprint)`. Join assertions are forwarded in `call.participant_joined`; frames from an unverified leaf are discarded. Limits: 32 participants (`409 CALL_FULL`), ring only in groups of ≤ 32, 9 forwarded video streams. A stale epoch gives `409 CALL_EPOCH_STALE`. Media loss over 30 s or a device switch needs a new `CALL_ANSWER`.
- **Mid-call.** `CALL_MODIFY` is required for the first video in an audio-approved call, every screen-share start and ringing a member. It is not required for mute, hold, camera toggle within approved media, ICE restart, re-key, hang-up or leave.
- **BAV outage.** New calls and joins are blocked; established calls continue.
- **In this repository:** signaling, key schedule and a loopback media test only (Pion allowed); TURN credentials are HMAC with a 10-minute TTL, issued per accepted call.

---

## 8. Backup (§19)

Client-side only (Rust core; simulator and web client). There is no server API for backup content or keys.

**File layout (`.pulsebackup`, format v1):**

- **Header** (plaintext, authenticated): magic `PULSEBKP`, `format_version = 1`, `suite_id`, `file_id` (16 B), `nonce_prefix` (16 B), `chunk_size`, `key_slots[]`, `header_mac`.
- **Key slots:** `RK_X25519` (always): `recovery_key_id`, HPKE enc, sealed BFK. `PASS_ARGON` (optional): salt, m, t, p, wrapped BFK.
- **Chunk 0:** manifest (`user_id`, exporting `credential_id`, `created_at`, app version, selection with per-chat range, count and cut-off, exclusions).
- **Chunks 1..n−1:** CBOR records `CONVERSATION`, `MESSAGE` (evidence tuple plus metadata), `TOMBSTONE` (hashed `evidence_id`), `LEDGER_PIN`.
- **Final chunk** (final flag set): trailer (record count, running SHA-256 over plaintext records) and the export statement.

**Crypto:**

- BFK: 256 random bits per file.
- Each chunk: at most 1 MiB plaintext, zstd, then XChaCha20-Poly1305. Nonce = `nonce_prefix (16) ‖ chunk_index (7) ‖ final_flag (1)`. AAD = `SHA-256(header)`.
- The importer refuses a chunk that decompresses to more than 1 MiB, an unknown version or suite, and a file over 256 MB. Nothing beyond the bounded header is parsed before `header_mac` verifies.
- The file is padded to a 64 KiB boundary.
- Recovery key: X25519; the private half is shown once as 64 hex digits (16 groups of 4) and then discarded. HPKE: DHKEM X25519, HKDF-SHA256, ChaCha20-Poly1305.
- Passphrase: Argon2id, baseline `m = 128 MiB, t = 3, p = 4`, 16-byte salt. Import floor `m = 64 MiB, t = 3`; ceiling `m = 1 GiB`. Minimum 12 characters.

**Gates (app-enforced):** export requires the PRIMARY, ACTIVE credential and one ASK signature (the export statement). Import requires PROBATION or later and one ASK signature over a local record. A cancelled prompt deletes the temporary file.

**File-level import checks (refuse on failure):** `header_mac`, every chunk tag, chunk order, final flag, trailer digest; manifest `user_id` equals the signed-in account; the export statement verifies against a credential in the user's own ledger (a later-revoked credential is acceptable if valid in its chain segment).

**Per-message checks:**

1. Rebuild `C`; `SHA-256(C)` equals the assertion's `content_hash`; `commit` matches.
2. The signature verifies against the sender's ledgered ASK, live at the time; the ledger entry matches the `LEDGER_PIN`.
3. The target is a conversation the user is or was in, within the membership interval.
4. `bav_receipt_sig` verifies against a published receipt key.

Grace messages are verified by the §5.6.3 chain rules and keep the grace status. A failed message is dropped and counted. If the ledger is unreachable, the message is held pending and not rendered.

**Merge:** `evidence_id = SHA-256(assertion digest ‖ content_hash)`. Import never deletes or overwrites. Tombstones are applied first. A live copy (rank 1) replaces a restored one (rank 2). Restored messages show "Biometrically verified · restored". Excluded from export: media bytes, all keys, read state, drafts, settings, timed and deleted messages, call history, public posts.

---

## 9. Data model (all in PostgreSQL here; ephemeral state in Redis)

| Table | Key columns and constraints |
|---|---|
| `users` | `id`, `handle` UNIQUE, `phone_e164` UNIQUE, `email` UNIQUE, `status`, `frozen_at`, `strict_single_device` |
| `devices` | `id`, `user_id`, `platform`, `kind` (SIGNING, COMPANION), `e2ee_identity_key` NN, `e2ee_key_cross_sig` NN, `last_seen_at`, `dormant_since`, `lost_at`, `revoked_at` |
| `credentials` | `id`, `user_id`, `device_id`, `kind`, `webauthn_cred_id` UNIQUE, `public_key_cose` NN, `key_security_level`, `biometric_bound`, `aaguid`, `attestation_format`, `attestation_verified`, `attestation_strength`, `backup_eligible`, `sign_count`, `status` (7 states, default PENDING), `role` (PRIMARY, LINKED), `onboarding_flow`, `hold_until`, `probation_until`, `approved_by_credential_id`. CHECK `(attestation_verified AND NOT backup_eligible)`. Unique `(device_id)` where status in PROBATION, ACTIVE, FROZEN. Unique `(user_id)` where role = PRIMARY and status in those three. |
| `onboarding_sessions` | `id`, `user_id` (nullable), `dpop_key_thumb` NN, `credential_id`, `flow`, `requested_role`, `state` (OTP_PENDING, ENROLLING, AWAITING_APPROVAL, HOLD, COMPLETED, VETOED, CANCELLED, EXPIRED), `handles_verified`, `hold_until`, `vetoed_by_credential_id`, `expires_at` |
| `recovery_contacts` | PK `(user_id, contact_user_id)`, `added_assertion_id` NN |
| `recovery_attestations` | PK `(onboarding_id, contact_user_id)`, `assertion_id` NN |
| `device_ledger` | PK `(user_id, seq)`, `event`, `credential_id`, `role`, `prev_hash` NN, `entry_hash` NN, `signer_credential_id` (NULL only for server `REVOKE` and `RECOVERY_RESET`), `signature` |
| `kt_log` (Merkle) | Append-only leaves (credential keys, ledger heads, BAV receipt keys), tree head, inclusion proofs |
| `action_assertions` | `assertion_id`, `batch_index`, `user_id`, `device_id`, `credential_id`, `challenge_id`, `action_type` (or mgmt type), `target_id`, `content_hash`, `payload_hash`, `client_action_id`, `client_ts`, `signature`, `authenticator_data`, `client_data_json`, `uv_verified`, `sign_count`, `seq`, `verified_at`, `bav_receipt_sig`, `resource_id`. PK `(assertion_id, batch_index)`; `challenge_id` and `(user_id, client_action_id)` unique per assertion. |
| `message_assertions` | Same shape plus `anchor_assertion_id`, `grace_index`. UNIQUE `(anchor_assertion_id, grace_index)`. 35-day purge. |
| `consumed_challenges` | `challenge_id` PK, `assertion_id`, digest, stored result, `consumed_at`. 24-hour purge. |
| `conversations` | `id`, `kind` (DIRECT, GROUP), `e2ee_protocol`, `direct_key` UNIQUE, `title_enc`, `mls_epoch`, `next_seq` NN, `created_by`. Plus an accepted / message-request flag (needed by INV-21). |
| `conversation_members` | PK `(conversation_id, user_id)`, `role`, `joined_at`, `left_at`, `muted_until` |
| `grace_policies` | `(user_id, conversation_id or default)`, `x`, `y`, `policy_version`, `assertion_id` NN, signed record; sender cap per user |
| `queued_messages` | `message_id` PK, `conversation_id`, `conversation_seq`, `sender_user_id`, `sender_device_id`, `assertion_id` NN, `sealed_content`, `content_hash`, `assertion_envelope`, `group_capsule`, `mls_epoch`, `server_ts`, `expires_at` |
| `message_pending` | PK `(message_id, device_id)`, `user_id`, `nack_count` |
| `device_inbox` | PK `(device_id, day, item_id)`, `frame_kind` (MESSAGE, CONTROL, NOTICE), `message_id`, `conversation_id`, `conversation_seq`, `capsule`, `inline_payload` |
| `queue_expiry` | PK `(expiry_hour, shard, message_id)` |
| `posts` | `id`, `author_id`, `container_type`, `container_id`, `visibility`, `body`, `media`, `content_hash` NN, `assertion_id` NN UNIQUE, `revision`, `last_edit_assertion_id`, `deleted_at`. CHECK `(revision = 1) = (last_edit_assertion_id IS NULL)`. |
| `post_revisions` | PK `(post_id, revision)`, `content_hash` NN, `assertion_id` NN UNIQUE |
| `comments` | `id`, `post_id`, `parent_comment_id` (one level), `author_id`, `content_hash` NN, `assertion_id` NN UNIQUE, `deleted_at` |
| `reactions` | PK `(target_type, target_id, user_id)`, `reaction`, `assertion_id` NN (not unique: batches), `batch_index` |
| `reaction_counts` | PK `(target_type, target_id, reaction)`, `cnt` |
| `friendships`, `follows`, `blocks` | `friendships` PK `(user_low, user_high)` with CHECK `user_low < user_high`; `follows` PK `(follower_id, followee_id)` |
| `calls` | `id` (= `call_id`), `conversation_id`, `kind`, `media`, `caller_id`, `caller_device_id`, `place_assertion_id` NN UNIQUE, `place_action_hash` NN, `offer_hash` NN, `mls_epoch`, `key_fp`, `state`, `ring_expires_at`. CHECK: group ⇔ epoch and `key_fp` set. |
| `call_participants` | PK `(call_id, user_id, device_id, join_seq)`, `role`, `assertion_id` NN UNIQUE, `action_hash` NN, `answer_hash`, `leaf_index`, `dtls_fingerprint` (group only) |
| `call_modifications` | `id`, `call_id`, `kind` (ADD_VIDEO, SCREEN_SHARE, RING_MEMBER), `detail_hash` NN, `assertion_id` NN UNIQUE |
| `call_log` | PK `(user_id, call_id)`, `direction`, `outcome`, `place_assertion_envelope` |
| `dev_outbox` (dev only) | OTP and notification sink, read by tests |

**Redis keys:** `chal:{challenge_id}`; `grace:{credential_id}`; `otp:{onboarding_id}:{handle}` → `{code_hash, attempts}`; per-credential `seq`; rate-limit buckets; presence and connection registry; event streams.

DB roles: only the owning service may write its action tables. `assertion_id` references are FKs where both tables are in Postgres.

---

## 10. API

REST base `/v1`; WebSocket `/v1/ws` with frames `{"op", "d"}` mirroring the REST bodies. Errors are RFC 9457 problem+json with a stable `code`. Every gated success response carries `assertion_id` and `next_challenge`.

| Method and path (WS op) | Purpose | Auth / assertion |
|---|---|---|
| `POST /onboarding/sessions` | Start onboarding, send OTP | None |
| `POST /onboarding/{id}/otp/verify` | Verify a code, issue onboarding token | DPoP key |
| `GET`, `DELETE /onboarding/{id}` | Status; cancel | Onboarding token |
| `POST /devices/enrollment/options`, `/verify` | Challenge; attestation and binding; returns `PENDING` | Onboarding token |
| `POST /devices/link-sessions` | QR payload | Onboarding token |
| `POST /devices/link-sessions/{id}/approve` | Approve | Session + `DEVICE_LINK`, `PRIMARY_TRANSFER` or `PRIMARY_SPONSOR` |
| `POST /onboarding/{id}/recovery-attestations` | Contact approval | Contact session + `RECOVERY_ATTEST` |
| `POST /onboarding/{id}/veto` | "This wasn't me" | `ONBOARDING_VETO` only |
| `POST /account/freeze` | Freeze | Session or OTP |
| `POST /account/unfreeze` | Unfreeze | `UNFREEZE` |
| `POST /devices/{id}/lost` | Lost mode | OTP or session |
| `DELETE /devices/{id}` | Revoke | Session + `DEVICE_REVOKE` |
| `POST /devices/{id}/reenroll-grant` | Pre-authorized biometric change | Session + `REENROLL_GRANT` |
| `GET /devices`; `GET /sessions`; `DELETE /sessions/{id}` | Lists; remote sign-out | Session |
| `POST /devices/transfer-sessions` | Relayed history stream | Session (both devices) |
| `POST /actions/challenge` | 1–5 challenges for `(credential, action_type)` | Session |
| `POST /messages` (`message.send` → `message.ack`) | Send `{conversation_id, ciphertext (C), recipient_envelopes[]}` | `MESSAGE_SEND` |
| WS `message.send_grace` | Grace follow-up | Grace assertion (GK) |
| WS `grace.end` | End the chain | Session |
| `POST /messages/{assertion_id}/capsules` | Supply missing or re-encrypted capsules | Session |
| WS `message.new`, `message.delivery_ack`, `message.nack`, `message.expired` | Delivery | Session |
| `POST /grace/policy` | Recipient policy or sender cap | `GRACE_POLICY_SET` |
| `POST /posts`; `PATCH /posts/{id}` | Create; edit (`base_version`) | `POST_CREATE`; `POST_EDIT` |
| `POST /comments` | Comment or reply | `COMMENT_CREATE` |
| `POST /reactions`; `/reactions/batch` | Upsert or remove; batch of ≤ 10 | `REACTION_SET` (single or batch) |
| `DELETE /posts/{id}`, `/comments/{id}` | Soft delete | Session |
| `POST /media/uploads` | Blob upload | Session |
| `POST /calls` (`call.place`) | Place | `CALL_PLACE` |
| `POST /calls/{id}/answer` (`call.answer`) | Answer or join | `CALL_ANSWER` |
| `POST /calls/{id}/modify` (`call.modify`) | Widen | `CALL_MODIFY` |
| `POST /calls/{id}/answering`, `/decline`, `/cancel`, `/leave`, `/signal` | Controls | Session |
| `GET /calls/{id}`, `/calls` | Read | Session |
| `GET /feed`, `/posts/{id}`, `/posts/{id}/comments`, `/conversations[?include=left]`, `/conversations/{id}/messages?after_seq=`, `/users/{id}`, `/users/{id}/credentials`, `/assertions/{id}` | Reads | Session |
| Dev only: `GET /dev/outbox` | OTP and notification sink | Dev config |

Path and op names for grace sends, capsules, acks and the policy endpoint are not given in the document; the names above are this digest's choice **[D-10]**.

---

## 11. Error codes

| HTTP | Code | Meaning |
|---|---|---|
| 401 | `SESSION_INVALID` | Token missing, expired or revoked |
| 428 | `ASSERTION_REQUIRED` | Gated write without an assertion |
| 400 | `ASSERTION_MALFORMED` | Schema, version or encoding |
| 404 | `CHALLENGE_UNKNOWN` | Never issued, or bound elsewhere |
| 410 | `CHALLENGE_EXPIRED` | Past TTL |
| 409 | `CHALLENGE_ALREADY_USED` | Replay with a different payload |
| 403 | `ASSERTION_ACTION_MISMATCH` | Action type differs from the endpoint or challenge |
| 422 | `ASSERTION_PAYLOAD_MISMATCH` | Target or `content_hash` differs |
| 403 | `ASSERTION_SIGNATURE_INVALID` | Bad signature (including high-S native) |
| 403 | `ASSERTION_UV_MISSING` | WebAuthn UV = 0 |
| 403 | `ASSERTION_COUNTER_REGRESSION` | `seq` or `signCount` not increasing |
| 400 | `ASSERTION_CLOCK_SKEW` | `client_ts` outside ±90 s |
| 403 | `CREDENTIAL_REVOKED` | Revoked, frozen or invalidated |
| 403 | `CREDENTIAL_ON_HOLD` | `PENDING` or `HOLD` credential |
| 403 | `PROBATION_RESTRICTED` | Not allowed in probation |
| 403 | `ROLE_NOT_PERMITTED` | Role cannot do this |
| 403 | `ONBOARDING_SCOPE` | Onboarding token used elsewhere |
| 403 | `ATTESTATION_REJECTED` | Enrollment attestation failed |
| 409 | `ONBOARDING_VETOED` | Vetoed; blocked 24 h |
| 409 | `DEVICE_LIMIT` | Role cap reached |
| 423 | `ACCOUNT_FROZEN` | Account frozen |
| 429 | `OTP_RATE_LIMITED`, `RATE_LIMITED` | Limits (`Retry-After`) |
| 409 | `VERSION_CONFLICT` | Stale `base_version` (challenge consumed) |
| 403 | `FORBIDDEN_TARGET` | Blocked or not a member |
| 503 | `BAV_UNAVAILABLE` | Fail closed |
| 409 | `GRACE_NOT_ACTIVE`, `GRACE_LIMIT_REACHED`, `GRACE_CHAIN_BROKEN`, `GRACE_POLICY_CHANGED` | Client prompts and resends as `MESSAGE_SEND` (HTTP statuses are this digest's choice) |
| 410 | `GRACE_EXPIRED` | Same |
| 409 | `CALL_ALREADY_ANSWERED`, `CALL_EPOCH_STALE`, `CALL_FULL` | §18.13 |
| 410 | `CALL_NOT_RINGING` | Ring expired, cancelled or ended |
| 422 | `CALL_PLACE_HASH_MISMATCH` | Answer bound to another offer |
| 403 | `CALL_NOT_PERMITTED` | Non-contact limit, cooldown, settings |

---

## 12. Numeric parameters

| Parameter | Value |
|---|---|
| Action challenge | 32 bytes, TTL 120 s **[D-3]**, single-use |
| Challenge pool / outstanding cap / issuance rate | 4 pushed per device; ≤ 5 outstanding; `count` 1–5; 120 per minute per credential |
| Enrollment challenge | 32 bytes, 5 min |
| `client_ts` window | ±90 s **[D-13]** |
| Verification token | 5 s |
| Credential status cache | ≤ 5 s |
| Consumed-challenge and idempotency record | 24 h |
| Access token / idle expiry | 15 min / 30 days signing, 14 days companion |
| Onboarding token | 24 h or end of hold |
| OTP | 6 digits, 5-min TTL, 5 attempts per code, 3 sends per hour and 10 per day per handle |
| QR link session | 5 min |
| `PENDING` with no approval | Revoked after 24 h |
| Holds | Flow B 24 h; flow C 72 h with 3-of-5 contacts, 7 days without; same-device re-enrollment 24 h |
| Probation | First device 7 days; A 24 h; B 72 h; C 7 days |
| Probation limits after B and C | 25% of rate limits; no first contact |
| Veto block | 24 h |
| `REENROLL_GRANT` | 15 min |
| Caps | 1 primary, 3 linked, 4 signing, 4 companions; 3 accounts per attested device; 5 recovery contacts with 3 required |
| Linked device unseen | Dormant at 30 days, revoked at 90 days; companion unlinked at 14 days idle |
| Re-attestation | Every 180 days; integrity assertion every 24 h; patch level ≤ 12 months |
| Grace X | Default 60 s, range 15–120, hard maximum 120 |
| Grace Y | Default 5, range 1–10 or Off (0), hard maximum 10 |
| Grace content | ≤ 4 KB sealed, text only |
| Grace client margins | Stop offering 2 s before expiry; clock jump > 5 s ends the chain |
| Batch | ≤ 10 items; commit at 4 s idle, 10 items or leaving the screen; pending reactions dropped after 60 s |
| Queue TTL / backstop / expiry rows | 30 days / 31 days / 32 days |
| Dormancy threshold | 30 days |
| Nack limit | 5 |
| `message_assertions` | 35 days |
| Other assertions; `call_log` | 13 months |
| Media blobs | 30 days |
| Rejection logs | 90 days |
| Soft-delete restore | 30 days |
| Rate limits | `MESSAGE_SEND` 60/min; `REACTION_SET` 120/min; `COMMENT_CREATE` 20/min; `POST_CREATE` 30/h; new accounts 25% for 7 days |
| Call rates | `CALL_PLACE` 10/min and 60/h; 5 distinct non-contacts per day; 3 unanswered in 10 min gives a 10-min cooldown; one group call per conversation per 2 min |
| Call timing | Ring 45 s; answering extension 30 s (once); offer freshness 90 s; replace the answer challenge if < 10 s remain |
| Call limits | 32 participants; ring groups ≤ 32; 9 video streams; SFU token 30 s; TURN credential 10 min; rejoin after 30 s of media loss |
| Groups | ≤ 1,024 members; comments one level deep |
| Backup | ≤ 256 MB; chunk ≤ 1 MiB; padding 64 KiB; BFK 256 bits; recovery key 64 hex digits |
| Argon2id | Baseline 128 MiB, t = 3, p = 4; floor 64 MiB, t = 3; ceiling 1 GiB; passphrase ≥ 12 characters |
| BAV latency target | p99 ≤ 15 ms |

---

## 13. Inconsistencies and resolutions

| ID | Conflict | Resolution |
|---|---|---|
| D-1 | §4.4 payload (`actor_id`, `target{}`, `challenge`, `seq`, `client_action_id`) vs §11.2 and §18.3 (`user_id`, `target_id`, `nonce`, `counter`); `digest` vs `action_hash` | §4.4 field names in the signed payload; §11.2 outer envelope. `action_hash` = `digest` (with the domain prefix). No double hashing. |
| D-2 | `client_ts` in ms (§4.4) vs ISO string (§5.4, §11) | Integer milliseconds. |
| D-3 | Challenge 32 B / 120 s (§4.5, T4) vs 128 bits / 60 s (§9, §10.2, §11.4, §18.6); pool 4 vs 5 | 32 bytes, 120 s, including call challenges. Pool 4, outstanding cap 5. |
| D-4 | Raw hash bytes in storage vs prefixed strings on the wire | `sha256:<hex>` in JSON; raw 32 bytes in the database and in HKDF salts. |
| D-5 | `seq` for WebAuthn | Omitted; `signCount` is used. |
| D-6 | Batch format: §5.4 `actions[]` vs §11.8 `target_id = "batch"` | §5.4 `actions[]`, with §4.4 field names. |
| D-7 | Idempotency key: `client_action_id` (§4.6) vs the challenge (§11.1, §11.10); §4.6 puts idempotency after challenge consumption | Both are honoured. On a challenge miss, look up the consumed record: an identical digest returns the stored result. |
| D-8 | Reaction removal: `null` (§2.3, §4.4) vs `"NONE"` (§10.4, §11.8) | `null` on the wire and in the hash; stored as `NONE`. |
| D-9 | Message reactions: `REACTION_SET` (§7.2) vs `MESSAGE_SEND` (§10.4, §17.12) | `MESSAGE_SEND` through the queue. Never grace. |
| D-10 | Grace send, capsule, ack and policy endpoints are unnamed | Names in §10 of this digest. Grace sends are WebSocket-only (connection binding). |
| D-11 | Low-S enforcement vs authenticators that emit high-S | Reject high-S for native and GK signatures; normalize for WebAuthn. |
| D-12 | May a `PROBATION` credential anchor grace? (§16.2 item 2, open) | Yes after FIRST and flow A; no after flows B and C. |
| D-13 | Clock skew ±90 s (§4.6) vs ±120 s (§11.2) | ±90 s. |
| D-14 | Credential cap 5 (§14.1) vs 4; states in §10.1 (`QUARANTINED`); recovery delay 72 h vs 7 days | Cap 4; §6.6 states; both delays with the §6.9 conditions. |
| D-15 | Web is a companion by default (§4.2, §6.5) vs the build's WebAuthn web client | The web client enrolls a WebAuthn signing credential under a dev allow-listed AAGUID. Recorded in `DEVIATIONS.md`. |
| D-16 | §19 cites grace as "§18"; §17–§19 cite old §6 numbers; §19.7 allows import on `PENDING` | Read §5.6; read §6.8, §6.5, §6.9. Import from `PROBATION` onward (§6.6). |
| D-17 | §11.3 and §12.1 return `ACTIVE` at enrollment; §12.2 writes a rejected-assertion row; `post_versions` vs `post_revisions`; `visibility` vs `audience` | Enrollment returns `PENDING`. Rejections go to audit only. Table `post_revisions`. API field `audience` maps to column `visibility`. |
| D-18 | Unnamed management types | Names in §2.2. |
| D-19 | AEAD and layout of `C` unspecified | As in §3.5. |
| D-20 | HKDF lengths and direction labels unspecified | As in §3.7. |
| D-21 | Ledger entry hash unspecified | As in §3.8. |
| D-22 | Challenge "not bound to an action in advance" (§4.5) vs bound to `action_type` (§11.4) | Bound to `(user, credential, action_type)`, not to the target. Management types use their `mgmt_type`. |
| D-23 | "Five" or "sixth" action types (§5.7, §6, §8) | Eight gated types. |
| D-24 | Credential cache 60 s (§13.2) vs ≤ 5 s (§4.7) | ≤ 5 s. |
| D-25 | Where grace assertion rows live (§5.6.4 says `action_assertions`; §17 moves message rows) | `message_assertions`, 35 days. |
| D-26 | §7.5 evidence omits `K_c` | The §17.9 tuple, including `K_c`. |
| D-27 | Design point: 100M DAU (§2.4) vs 50M (§13.1) | Not relevant to this build; tests assert correctness, not scale. |
| D-28 | ID forms: prefixed strings (`usr_`, `cred_`) vs UUID columns | UUIDv7 in storage; prefixed strings on the wire and in signed payloads, with one fixed mapping in the core crate. |

<!-- digest complete -->
