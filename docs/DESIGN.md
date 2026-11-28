# Pulse — System Design Document (Revision 3)

## Revision 3 — Change Summary

**Owner decision.** The product owner removed the social network from Pulse. Pulse is now a **biometric-signed, end-to-end encrypted messenger**: 1:1 and group chats, audio and video calls, the Single Primary device model, store-and-forward delivery and user-held encrypted backups, all unchanged from Revision 2. The reason is focus: every remaining write is end-to-end encrypted and biometrically authorized, and the plaintext public-content surface (moderation, ranking, public media, follower abuse) is gone.

**Removed.** Posts and post edits, comments and replies, reactions/likes on posts and comments, the feed and its ranking and fan-out, follows, friend requests and the friend graph, pages, and public post media. Their action types (`POST_*`, `COMMENT_*`, `REACTION_*` from Revision 2), routes, tables, sequence diagram, capacity numbers, abuse rules and roadmap rows are deleted. A removed section keeps its heading with the note "Removed in Revision 3 (social feed dropped)."

**Added: Contacts.** "Friends" is replaced by a private, per-account Contacts list stored server-side and visible only to its owner: display name, phone (E.164) and/or @username, an optional note, and a linked `user_id` when the contact is on Pulse. Contacts can be saved, edited and deleted, saved from a chat, and imported from the Contact Picker API (Android Chrome) or a `.vcf` / `.csv` file. Batch discovery reports which contacts are on Pulse by exact E.164 match only, capped per request and rate-limited per account and per day, with blocks respected. Adding a contact does not notify the contact and grants nothing; contacts are not a social graph. Design: §2.2a, §10.5a, §11.6a.

**Gated action types (complete list).**

| Type | Signed by |
|---|---|
| `MESSAGE_SEND` (1:1 and group, any content, including message reactions) | ASK, per action |
| `MESSAGE_SEND_GRACE` (1:1 text follow-up) | Grace Key delegated by an ASK-signed anchor (§5.6) |
| `CALL_PLACE` | ASK, per action (§18) |
| `CALL_ANSWER` | ASK, per action (§18) |

**Management assertions (unchanged).** `DEVICE_LINK`, `PRIMARY_TRANSFER`, `PRIMARY_SPONSOR`, `DEVICE_REVOKE`, `ONBOARDING_VETO`, `REENROLL_GRANT`, `RECOVERY_ATTEST`, `UNFREEZE`, `GRACE_POLICY_SET`, `CALL_MODIFY`, and the account and group settings changes (group membership or rename, handle change, recovery contacts, strict mode). Contact edits, imports and discovery are session-only.

**Sections changed.** Title; §1 (executive summary); §2.2 (removed, replaced by §2.2a Contacts); §2.3; §2.4; §3 (T1, T5); §4.4; §5.1, §5.3, §5.4 (batching now covers only the offline outbox), §5.6.9, §5.7; §6.3, §6.6, §6.14; §7.2; §8.1–§8.3 (Post/Comment/Reaction and Feed services removed; Contacts and Relationship services added); §9; §10.2; §10.4 (removed); §10.5 (removed, replaced by §10.5a Contacts); §10.6; §11.1, §11.2, §11.4; §11.6–§11.8 (removed, §11.6a Contacts API added); §11.9, §11.10; §12.3 (removed); §13.1–§13.4 (capacity recomputed for ≈2.1 B assertions/day, ≈75 k/s peak); §14.1, §14.2; §15; §16 (including §16.2 item 19); §17.5, §17.8, §17.11, §17.12; §18.1 (gated-type count); §19.2, §19.4; §6.5.


## Revision 2 — Change Summary

Revision 2 responds to five product-owner requests. Four are adopted as asked or with added safeguards. One, the Single Active Device Model, is replaced by a safer design that meets the same goal.

**The core guarantee changes in one place.** In Revision 1 every gated write was individually signed by a biometric-released key. In Revision 2 this is still true for every action type except `MESSAGE_SEND_GRACE`. **Grace-period messages are not individually biometric-signed.** They are signed by a short-lived, non-biometric Grace Key that a biometrically signed anchor message delegated to (§5.6). Recipients always see which guarantee a message carries.

| # | Owner request | Decision | Sections affected | Effect on the core guarantee |
|---|---|---|---|---|
| 1 | E2EE audio and video calls, with biometrics for both caller and callee | **Adopted.** Two new gated action types, `CALL_PLACE` and `CALL_ANSWER`. WebRTC with DTLS-SRTP, plus mandatory SFrame end to end. Media keys are derived from values inside both biometric signatures. Mid-call widening (video upgrade, screen share, ringing others) needs a fresh `CALL_MODIFY` management assertion. | New §18. Amends §2.3, §4.4, §8, §10.2, §11.2, §14.1, §15. | **Extended, with a stated limit.** Each assertion authorizes *establishing* one media session, not each frame. A call is an open-ended session: whoever holds the phone after the answer can keep talking until hang-up. Decline, cancel and hang-up are session-only. Hands-free answering is not possible. |
| 2 | OTP for new-device setup; Single Active Device Model | **OTP adopted** as a mandatory possession check that opens an onboarding-scope session and never grants authority. **Automatic eviction rejected.** It is replaced by the **Single Primary model**: one primary, up to 3 linked signing devices, up to 4 companions. A new device never removes an old one without the old one's approval or a vetoable hold. New `HOLD` and `PROBATION` states. Strict single-device mode is opt-in. | §6 rewritten in full. Amends T7, §4.7, §10.1, §11.3, §12.1, §14.1 (signing-credential cap falls from 5 to 4). | **Unchanged for writes; stronger around them.** A handle or OTP alone no longer gives even read access. `PROBATION` credentials can sign gated actions but cannot change security configuration. |
| 3 | Re-evaluate server-side message storage | **Bounded store-and-forward adopted** (§17 option C). Sealed Content is deleted at the last delivery ack or after 30 days. `MESSAGE_SEND` assertion records are kept for 35 days, outside the WORM archive. E2EE media blobs expire after 30 days. History lives on devices only. | New §17. §10.3 replaced by §17.12. Amends §2.3, §7.5, §8.3, §10.2, §10.4, §10.6, §11.9, §13.2–13.3, §14.2. | **Unchanged at write time.** The BAV and every recipient still verify each message. **Weakened afterwards:** Pulse cannot re-verify or produce a message after 35 days. Evidence then exists only on participants' devices, as evidence tuples (§17.9). |
| 4 | Continuous Chat Grace Period with recipient control and explicit UI | **Adopted for 1:1 text messages only**, in the safest form found. A hash-chained delegation is signed inside the anchor's Action Assertion. The server enforces X, Y, the conversation and the connection. The window does not slide. Defaults are X = 60 s and Y = 5, with hard maximums of 120 s and 10. The recipient sets the limits or turns grace off, the sender can opt out, and Pulse has a kill switch. Grace messages are always labelled and never show the shield badge. | §5 rewritten (§5.6 new). Amends §1, §2.3, T1, T3, T8, T9, §4.1, §4.4, §4.6, §6.4, §7.3, §10, §11, §14.2, §16. | **Weakened, deliberately and visibly.** A grace message proves "this device, shortly after a verified message in this chat". It does not prove "this person, now". A phone snatched mid-chat can send up to the remaining Y text messages to that one recipient within the remaining X. Non-repudiation for grace messages is correspondingly weaker. ASK key parameters and attestation claims are unchanged. |
| 5 | Manual encrypted text-only backup and in-app import | **Adopted.** A `.pulsebackup` file of at most 256 MB that never touches Pulse servers. It holds evidence tuples, so every imported message is re-verified. It is encrypted with XChaCha20-Poly1305 under a per-file key sealed to a 64-digit Backup Recovery Key that does not stay on the device. A passphrase slot is optional. Export and import each take one biometric prompt. | New §19. Amends §7.2, §7.5, §8.3, §11.9, §14.2–14.4, §17.9–17.10. | **Unchanged for writes.** A backup carries no keys and no authority. The export and import gates are app-enforced, not BAV-enforced, so they are weaker than the write gate. Restored messages show "Biometrically verified · restored" because the delivery-channel check cannot be repeated. Backed-up messages lose forward secrecy. |

**Gated action types** (as reduced by Revision 3). There are four. Three are biometric-signed per action: `MESSAGE_SEND`, `CALL_PLACE` and `CALL_ANSWER`. One is delegated: `MESSAGE_SEND_GRACE`.

### Sections superseded or amended

- **Rewritten in full in Revision 2:** §1, §5, §6, §15, §16.
- **New:** §17 (store-and-forward), §18 (calls), §19 (backup and import).
- **Superseded:** §10.3 is replaced by §17.12. The credential states of §6.3 and §10.1 are replaced by §6.6 and §6.15.
- **Amended but not rewritten (§§2–4 and §§7–14):** apply the consequential-change tables below to the Revision 1 text. Where they conflict with it, the Revision 2 section governs.
  - **§5.7** covers grace: §1, §2.3, §3, §4.1, §4.4, §4.6, §6.4, §7.3, §10, §11, §14.2.
  - **§6.14, §6.15 and §6.16** cover the device model: API changes to §11.3, DDL changes to §10.1, and the cross-references T7, §4.7, §12.1, §14.1, §17.12.
  - **§17.11** covers storage: §2.3, §7.5, §8.3, §10.2, §10.4, §10.6, §13.2–13.3, §14.2.
  - **§18.1, §18.12 and §18.13** cover calls: the action-type enumerations in §2.3, §4.4, §10.2, §11.2; new tables; new endpoints and error codes.
  - **§19.15** covers backup: §7.2, §7.5, §8.3, §11.9, §14.2–14.4, §17.9–17.10.
- **Cross-reference corrections:**
  - §19 refers to the grace period as "§18". Read §5.6. The stored evidence for a grace message is the tuple in §5.6.6: `P`, `r`, `C`, the grace assertion, the chain back to the anchor, and the anchor assertion.
  - §17, §18 and §19 cite §6.2, §6.4 and §6.5 by their Revision 1 numbers. Read §6.8 (enrollment), §6.5 and §6.9 (linking) and §6.9 flow C (recovery).
  - §19.7 allows import on a `PENDING` credential, while §6.6 does not. **§6.6 governs.** Import is available from `PROBATION` onward, because import needs ledger reads that an onboarding-scope session cannot make.

## 1. Executive Summary

Pulse is a biometric-signed, end-to-end encrypted messenger: 1:1 and group chats, audio and video calls, multi-device with a single primary, and user-held encrypted backups. It has no social network (Revision 3). People are found through a private, per-account Contacts list (§2.2a). Its defining property is that **every write that expresses user intent is cryptographically authorized by a biometric verification**, and the server enforces this, not the UI.

In Revision 2 that authorization is a fresh biometric match for every gated action, with one bounded and always-visible exception. A follow-up text message in a 1:1 chat may be sent under a short delegation from the previous biometrically verified message (the grace period, §5.6).

The core design decisions are:

1. **Biometrics stay on the device.** Pulse never collects, transmits or stores fingerprints, face images or templates. The OS matches the biometric inside secure hardware (Secure Enclave, TEE or StrongBox). A successful match releases one signature from a non-exportable, hardware-bound P-256 key, the Action Signing Key (ASK).
2. **Every gated write carries an Action Assertion.** This is a signature over a canonical description of the exact action: type, target, content hash, server-issued single-use challenge and timestamp.
   - Three action types are signed by the ASK after a biometric match: `MESSAGE_SEND`, `CALL_PLACE` and `CALL_ANSWER`.
   - A fourth, `MESSAGE_SEND_GRACE`, is signed by an ephemeral Grace Key that an ASK-signed anchor message delegated to. It carries a weaker meaning, stated below.
3. **A dedicated Biometric Attestation Verifier (BAV) sits on the synchronous write path.** No write service can commit a gated action without a BAV-verified assertion, and the path fails closed. The data model enforces this with non-null references to the assertion record.
4. **A session token alone is read-only, and a handle alone is nothing.** A stolen token, a scripted client or an unlocked phone in the wrong hands cannot send a message or place a call. A token cannot produce a grace message either, because the Grace Key never leaves the device. A phone number or email OTP opens only an onboarding-scope session, which can neither read nor write (§6.3).
5. **Assertions can be verified by third parties.** Recipients' clients verify every message, grace chain and call offer or answer independently against the sender's device ledger and the key-transparency log. A compromised server cannot forge user actions without detection.
6. **Server-side face matching is rejected for action authorization.** It is weaker against deepfakes, creates GDPR Art. 9 and BIPA liability, and adds nothing the hardware-key design lacks. It is considered only as an opt-in recovery signal (§4.8).
7. **Calls are biometric at both ends.** The caller signs `CALL_PLACE` and every callee signs `CALL_ANSWER`. Media is end-to-end encrypted with SFrame under keys that can only be derived from values inside those two signatures. TURN relays and the SFU cannot decrypt it (§18).
8. **One primary device, and no automatic eviction.** Each account has one primary signing device, up to three linked signing devices, and companions that hold no authority. A new device becomes write-capable only through a biometric-signed approval from an existing device, or through a delayed hold that existing devices can veto. It then serves a probation period. Logging in on a new device never revokes an old one on its own (§6).
9. **The server is a relay, not an archive.** Sealed message content is deleted when every device in the delivery set has acknowledged it, or after 30 days. Per-message send records expire after 35 days. Message history lives on user devices (§17).
10. **History is the user's to keep.** A manual, text-only encrypted backup file of at most 256 MB, stored wherever the user chooses, can be imported on a new device. Every imported message is re-verified from its evidence tuple. Pulse holds neither the file nor a key (§19).

**What the design guarantees:**

- For every gated action except a *grace message*, a biometric enrolled on the user's device was matched by secure hardware immediately before this specific action was signed.
- A grace message (`MESSAGE_SEND_GRACE`, 1:1 text only) carries a weaker guarantee. It was signed by a short-lived key that a biometrically signed message in the same conversation delegated to, at most X seconds earlier and at most Y messages earlier, from the same device and connection. Defaults are X = 60 s and Y = 5; the hard maximums are 120 s and 10. **No biometric match occurred for the grace message itself.** Recipients always see which of the two guarantees a message carries, set the limits for their incoming chats, and can turn grace off.
- For calls, a biometric match authorized *establishing* that specific media session at each end. It did not authorize each media frame.
- The enrolled biometric is one that was present on a device admitted through enrollment, approval by an existing device, or a completed and unvetoed recovery hold.

**What it cannot guarantee:**

- Protection against physical coercion of the owner, or against a second person whose biometric is enrolled on the device.
- Protection against a fully compromised OS that shows the user one action while submitting another for signing.
- That the person typing a grace message, or still speaking on an answered call, is the person who passed the biometric check. A phone taken mid-chat can send the remaining grace messages to that one recipient. A phone taken mid-call can continue the call.
- That recovery cannot be abused. An attacker who controls every contact handle, and whose victim has no working device to veto with, completes recovery after the hold (§6.16).
- Server-side proof of old messages. After 35 days Pulse holds no record of a message. The evidence is on participants' devices and in any backups they chose to make. Those backups are long-lived, lack forward secrecy and are outside Pulse's control.

These residual risks are listed in §3, §5.6.6, §6.16, §17.4, §18.15, §19.12 and §16.

## 2. Product Scope & Core Features

### 2.1 Messaging

- 1:1 and group chats (up to 1,024 members) with text, images, video, documents and voice notes.
- Delivery and read receipts, typing indicators and presence.
- End-to-end encryption, using the Signal protocol for 1:1 chats and MLS for groups.
- Multi-device support, where each device is an independent cryptographic endpoint.

### 2.2 Social network

Removed in Revision 3 (social feed dropped). It is replaced by Contacts (§2.2a).

### 2.2a Contacts

- A private, per-account **Contacts** list stored server-side and visible only to its owner (§10.5a, §11.6a).
- Save, edit and delete contacts; save a contact from a chat; import from the Contact Picker API (Android Chrome) or from a `.vcf` / `.csv` file.
- Exact-match discovery of which contacts are on Pulse (E.164 numbers only, capped and rate-limited, §11.6a).
- Contacts are not a social graph. Adding someone never notifies them and grants them nothing.
- Minimal profiles (display name, @username) exist only so chats can be addressed.

#### 2.2b Display names and usernames

- **Display name (mandatory at sign-up).** 1–40 characters after trimming (internal whitespace collapsed), any script, emoji allowed. Control, format (bidi overrides, zero-width space, BOM; ZWJ/ZWNJ allowed inside a name) and invisible filler characters are rejected. For a number that already has an account, sign-up prefills the current name and allows changing it. Editing it later is session-only (no biometric). Shown in chats, contacts, settings and avatars (initials are the first grapheme of the first two words, rendered with `dir="auto"`).
- **Username generation (server-side)** when an account is created without an explicit username, and when a dev/review placeholder (`devprimary…`) is replaced on the first display-name save: NFKC-normalise and lowercase the display name; keep Unicode letters (with their combining marks) of the first letter's script plus digits of that script or Common; Han, Hiragana, Katakana, Hangul and Bopomofo count as one script; replace every run of other characters with `_`; trim `_`; cut to 20 characters; append `_` and 4 random characters from `[a-z2-9]`; retry on collision; use `user` when nothing usable remains. Letters of a second script are dropped (anti-impersonation: `pаypal` with a Cyrillic `а` becomes `p_ypal_…`).
- **Uniqueness and lookup.** Usernames are stored and compared NFKC + lowercase (case-insensitive unique). `GET /v1/users/lookup?handle=@…` accepts the Unicode form (URL-encoded), applies the same normalisation and matches exactly. Existing explicit usernames are never changed.

### 2.3 Which actions are biometric-gated

| Action | Action type | Gated? |
|---|---|---|
| Send a 1:1 or group message (any content type) | `MESSAGE_SEND` | **Yes** |
| Place a call / answer a call | `CALL_PLACE` / `CALL_ANSWER` (§18) | **Yes** |
| Follow-up 1:1 text in a grace window | `MESSAGE_SEND_GRACE` (§5.6) | Delegated from a biometric anchor |
| Reaction to a message | Sent as an encrypted `MESSAGE_SEND` | **Yes** |
| Typing indicators, read and delivery receipts, presence | n/a | No. These are automatic signals, not expressed intent. They require a session only. |
| Reads (profiles, contacts, message sync) | n/a | No. Session only. |
| Deleting own message | n/a | No. Session only; an E2EE control message (§17.9). |
| Contact list edits, imports and discovery, chat requests, blocks, profile edits, group administration other than membership | n/a | Session only in the MVP. The assertion envelope is versioned so new action types can be added later. |
| Enrolling or revoking devices, account recovery | n/a | Requires a signature from an existing enrolled credential, or the recovery flow. |

### 2.4 Non-functional targets

- Design target is 100M DAU, with a peak of about 60k gated writes per second (dominated by `MESSAGE_SEND`).
- BAV verification p99 ≤ 15 ms.
- Latency added by the authorization protocol, excluding sensor time, is ≤ 1 network round trip, and 0 when challenges are pre-fetched.
- The gated write path fails closed: if the BAV is unavailable, writes are rejected and never waved through.

## 3. Threat Model

**Assets:** the integrity of user-attributed actions, message confidentiality, account ownership and biometric privacy.

**Trust assumptions:** the secure hardware (Secure Enclave, TEE, StrongBox) and the OS biometric stack are trusted. The network, the client application process, session tokens and the Pulse backend are not assumed trustworthy.

| # | Threat | Attack | Mitigations | Residual risk |
|---|---|---|---|---|
| T1 | **Stolen unlocked phone** | A thief opens Pulse and tries to message or call as the owner. | Every gated write needs a signature from a key whose use requires a biometric match *for each signature*. There is no passcode fallback (`.biometryCurrentSet` on iOS, `AUTH_BIOMETRIC_STRONG` only on Android). A thief who knows the passcode and adds their own biometric **invalidates the key** in the OS, which forces re-enrollment (T7). | The thief can read content on screen. Mitigated by an optional app lock, and by remote device revocation. |
| T2 | **Stolen session token** | The token is exfiltrated by malware, a proxy or logs and replayed from the attacker's machine. | The token grants read scope only. Writes need an Action Assertion from a hardware key the attacker does not hold. Tokens are also sender-constrained: each request carries a DPoP-style proof from a non-biometric device key. | Read access until the token expires (15-minute access tokens with rotating refresh). |
| T3 | **Malicious client or API scripting** | A modified app, a bot farm or a script calls write endpoints directly. | Enforcement is server-side: no valid assertion, no write. The signing key is non-exportable. On Android, key attestation proves the key is hardware-backed and biometric-gated per use. On iOS, App Attest proves a genuine app instance on a genuine device. Signing cannot be automated because the secure hardware demands a live biometric match for each signature. | A user can still operate their own account quickly by hand. Covered by rate limits and abuse controls. |
| T4 | **Replay** | A captured assertion is resubmitted, or reused for a different target or content. | The challenge is single-use and consumed atomically. It is bound to user and credential and expires after 120 seconds. The signature covers action type, target, content hash and timestamp. The server *recomputes* the canonical payload from the actual request. `challenge_id` is unique in `action_assertions`, and `client_action_id` gives idempotent retries. | None of practical significance. |
| T5 | **Compromised server or insider** | An attacker with backend access fabricates messages or calls, or substitutes a user's public key. | The server holds no signing keys, so it cannot produce valid assertions. Credential public keys are published in an append-only **key-transparency log**, which clients audit for their own account and check for peers. Recipients' clients verify assertions independently. Message content is E2EE. | The server can drop or withhold content (denial of service). A key substitution is detectable but not preventable in real time. |
| T6 | **Deepfake or presentation attack on face recognition** | A photo, mask, replayed video or injected synthetic stream is used. | No face image is ever sent to Pulse, so there is no remote camera pipeline to inject into. Matching is done by OS sensors with hardware anti-spoofing (Face ID depth and attention detection, Android **Class 3** biometrics only). Class 2 ("convenience") face unlock cannot release Keystore keys and is therefore unusable for Pulse. | Vendor sensor flaws. Mitigated by an attestation-based device and patch-level policy that lets us block vulnerable models. |
| T7 | **Account takeover** | SIM swap, phishing of login credentials or social-engineered recovery, followed by enrolling the attacker's device. | Login alone never grants write capability. Enrolling a new credential requires approval signed by an existing enrolled credential. Without one, recovery imposes a 72-hour cooling-off period, notifies all devices and contacts' clients ("security code changed"), and exposes the new key in the transparency log. | A patient attacker who also controls every notification channel. Mitigated by recovery contacts or opt-in identity verification (§4.8). |
| T8 | **Compromised device OS** (root, jailbreak, malware) | Malware changes the payload between what the user sees and what gets signed, or phishes a biometric prompt. | Android attestation gives verified-boot state and patch level, backed by Play Integrity. iOS has App Attest. Devices that fail are refused. The prompt shows an action summary. The secure hardware still requires a real biometric for each signature, so malware can hijack only one action per genuine touch. | **Not fully solvable.** A rooted device can lie to its user. Accepted and documented. |
| T9 | **Coercion or a shared biometric** | A finger is forced onto the sensor, or a family member's fingerprint was already enrolled on the device. | Out of cryptographic scope. Face ID attention-awareness helps. Enrollment UX warns that every biometric enrolled on the device can act as the user. | Accepted. |
| T10 | **Enrollment-time key substitution** | The attacker registers a software key while claiming it is hardware-backed. | Android: the attestation chain is verified to the Google hardware root, with an `attestationChallenge` match and authorization-list checks (§4.3). iOS: an App Attest assertion covers the enrollment request. Web: WebAuthn attestation plus an AAGUID allow-list. | On iOS the key's access-control flags are not attested by hardware. We rely on app integrity (App Attest). This is acknowledged as weaker than on Android. |

## 4. Biometric Action Authorization

### 4.1 Principles

1. **Match on the device, prove with a signature.** The biometric unlocks a key and the server verifies the signature. Pulse handles no biometric data.
2. **One biometric match authorizes one signature over one action.** Keys are configured for authentication per use, not for a time window. Whether any relaxation is acceptable is evaluated in the UX section; the protocol here is the strict baseline.
3. **Biometric only.** There is no fallback to the device passcode or PIN at the key level.
4. **The signature binds to exact content.** A valid signature for action A is useless for action B.
5. **Fail closed, verify twice.** The BAV verifies at write time, and recipient clients verify again on receipt.

### 4.2 Credential types

Each enrolled device holds one **action-signing credential**: an ECDSA P-256 key that is non-exportable and never synced.

| Platform | Key creation | Biometric gate | Proof to server at enrollment |
|---|---|---|---|
| **iOS** (`ios_se`) | `SecKeyCreateRandomKey` with `kSecAttrTokenIDSecureEnclave`. Access control is `SecAccessControlCreateWithFlags(kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly, [.privateKeyUsage, .biometryCurrentSet])`. | Each `SecKeyCreateSignature` triggers Face ID or Touch ID. `.biometryCurrentSet` invalidates the key if any biometric is added or removed. `.devicePasscode` and `.userPresence` are not used, so there is no passcode fallback. | A **App Attest** (`DCAppAttestService`) attestation and assertion over `SHA-256(enrollment_challenge ‖ public_key)`. |
| **Android** (`android_keystore`) | `KeyGenParameterSpec` with `setUserAuthenticationRequired(true)`, `setUserAuthenticationParameters(0, AUTH_BIOMETRIC_STRONG)`, `setInvalidatedByBiometricEnrollment(true)`, `setIsStrongBoxBacked(true)` (falling back to TEE) and `setAttestationChallenge(enrollment_challenge)`. | `BiometricPrompt` with a `CryptoObject(Signature)` and Class 3 only. A timeout of 0 means the TEE requires a fresh auth token for each signature. | A **key attestation certificate chain** plus a Play Integrity verdict. |
| **Web** (`webauthn`) | `navigator.credentials.create` with `authenticatorAttachment: "platform"`, `userVerification: "required"`, `residentKey: "required"` and `attestation: "direct"`. | The UV flag in authenticator data. | The attestation statement, with the AAGUID checked against the FIDO Metadata Service. |

**Native apps use platform keystores directly, not synced passkeys.** There are three reasons:

- Synced passkeys (iCloud Keychain, Google Password Manager) are not device-bound.
- They typically report `signCount = 0` and provide no attestation.
- **The WebAuthn UV flag does not distinguish a biometric from a PIN or password.** Windows Hello PIN and a macOS password both satisfy UV, which violates the "exclusively biometric" requirement.

**Web policy.** By default the web client is a *companion*. It composes the action and the user's enrolled phone displays and signs it, by push followed by a biometric prompt (cross-device approval). Direct WebAuthn signing is allowed only for authenticators on an AAGUID allow-list whose metadata declares biometric user verification. Even then the credential is labelled `uv_biometric_assured: false` and policy can disable it. Use native apps for mobile; React Native with thin native modules for the keystore calls is acceptable.

**Minimum platforms.**

- iOS 15 or later, with a Secure Enclave and enrolled biometrics.
- Android 9 (API 28) or later with a Class 3 biometric. API 28–29 use `setUserAuthenticationValidityDurationSeconds(-1)`.
- Devices without qualifying hardware can read but not write.

### 4.3 Enrollment verification (BAV)

At enrollment the BAV issues a 32-byte `enrollment_challenge` with a 5-minute TTL, then checks the platform proof.

**Android:**

- The certificate chain validates to a Google hardware attestation root, with no revoked certificates per Google's attestation status list.
- `attestationChallenge` equals the issued challenge.
- `attestationSecurityLevel` and `keymasterSecurityLevel` are `TrustedEnvironment` or `StrongBox`. Software is rejected.
- In the hardware-enforced authorization list:
  - `noAuthRequired` is absent.
  - `userAuthType` includes fingerprint/biometric.
  - `authTimeout` is absent or 0.
  - `purpose` is sign only.
  - `origin` is generated.
- `rootOfTrust.verifiedBootState` is `Verified`, the device is locked, and the patch level is within policy (≤ 12 months old).
- `attestationApplicationId` matches the Pulse package and signing-certificate digest.

**iOS:**

- The App Attest attestation validates to the Apple App Attest root, and the App ID matches.
- The assertion's client data hash is `SHA-256(enrollment_challenge ‖ SE_public_key)`.
- The App Attest counter is stored.

**Web:**

- Standard WebAuthn registration verification.
- The AAGUID is on the allow-list.
- UV is set.

**All platforms:** the public key is written to `devices/credentials` and appended to the key-transparency log. If the account already has a credential, the request must also carry an approval signature from an existing active credential (T7).

### 4.4 The Action Assertion

An Action Assertion is the canonical action payload plus the signature and metadata needed to verify it.

**Canonical payload** (serialized with RFC 8785 JSON Canonicalization Scheme, UTF-8):

```json
{
  "v": 1,
  "action_type": "MESSAGE_SEND",
  "actor_id": "usr_01HZX3Q9",
  "credential_id": "cred_01HZX4AB",
  "target": { "type": "conversation", "id": "cnv_01J0A7KM" },
  "content_hash": "sha256:9f2c…e1",
  "challenge_id": "chl_01J0B2XY",
  "challenge": "b64url(32 random bytes)",
  "client_action_id": "0190a6c2-7e1b-7c3a-9d2e-5b1f0c9a4e77",
  "client_ts": 1767225600123,
  "seq": 4812
}
```

| Field | Meaning |
|---|---|
| `action_type` | One of `MESSAGE_SEND`, `CALL_PLACE`, `CALL_ANSWER` (`MESSAGE_SEND_GRACE` uses its own payload, §5.6.3). |
| `target` | `MESSAGE_SEND` and `CALL_PLACE`: the conversation. `CALL_ANSWER`: the call. |
| `content_hash` | SHA-256 of the **exact content bytes submitted to the server**. For messages it is the hash of the Sealed Content `C` (the ciphertext envelope), so the server verifies the binding without reading content. For calls it is defined in §18.3. |
| `challenge_id`, `challenge` | The server-issued single-use nonce. |
| `client_action_id` | A UUIDv7 used as the idempotency key for retries. |
| `client_ts` | Client time in milliseconds. Must be within ±90 seconds of server time. |
| `seq` | A per-credential monotonic counter. For WebAuthn it is the authenticator `signCount`. For native keys the app maintains it, so it is a clone or rollback *signal*, not a hardware guarantee. |

**Signing input:**

```
digest = SHA-256( "PULSE-AA-v1" ‖ 0x00 ‖ JCS(payload) )
```

- **iOS and Android:** `signature = ECDSA-P256-SHA256(digest)`, produced only after the biometric prompt succeeds.
- **WebAuthn:** `navigator.credentials.get` is called with `challenge = digest` and `userVerification: "required"`. The authenticator signs `authenticatorData ‖ SHA-256(clientDataJSON)`. The assertion carries `authenticator_data` and `client_data_json` alongside the signature.

**Prompt content.** The OS prompt's reason string summarizes the action, for example "Send to Maya: 'On my way…'" or "Video call Sam", so the user approves a specific action and not a generic "Verify".

### 4.5 Protocol flow

1. **Challenge.** The client obtains a challenge bound to `(user_id, credential_id)`: 32 bytes from a CSPRNG, single-use, 120-second TTL, held in Redis. To remove the round trip, the server pushes a small pool (up to 4 unexpired challenges per device) over the WebSocket and tops it up as challenges are consumed. Challenges are not bound to an action in advance; the signature provides that binding.
2. **Compose.** The client builds the content, computes `content_hash` and builds the canonical payload.
3. **Biometric prompt and sign.** The secure hardware matches the biometric and emits one signature over `digest`.
4. **Submit.** The client sends the write request, containing the content and the Action Assertion, to the normal write endpoint.
5. **Verify.** The write service calls the BAV synchronously (§4.6).
6. **Commit.** The action row and the `action_assertions` row are written atomically. The assertion is retained and delivered alongside the content so recipients can verify it.

### 4.6 Server verification checklist (BAV)

All steps must pass. Any failure rejects the write with a typed error and emits an audit event.

1. **Session.** The access token is valid, its proof-of-possession is valid, and `actor_id` equals the session user.
2. **Credential.** `credential_id` belongs to `actor_id`, its status is `active`, it is not revoked, and its device attestation is still within policy.
3. **Payload reconstruction.** The server **rebuilds** the canonical payload from the request, never trusting a client-supplied hash:
   - `action_type` is derived from the endpoint.
   - `target` is derived from the route and body.
   - `content_hash` is recomputed over the received content bytes.
   
   The result must be byte-equal to the client's payload.
4. **Challenge.** `challenge_id` exists, matches `challenge`, is bound to this user and credential, and has not expired. It is **consumed atomically** with Redis `GETDEL`. A missing key is treated as a replay and rejected.
5. **Freshness.** `|server_now − client_ts| ≤ 90 s`.
6. **Signature.** The ECDSA P-256 signature is verified against the stored public key over `digest`. Low-S form is enforced, and DER is normalized.
7. **WebAuthn only.**
   - `clientDataJSON.type == "webauthn.get"`.
   - `clientDataJSON.challenge == b64url(digest)`.
   - `origin` is on the allow-list.
   - `rpIdHash == SHA-256("pulse.app")`.
   - The **UP and UV** flags are set.
   - `signCount` is greater than the stored value, or both are 0.
8. **Counter.** `seq` is greater than the last accepted `seq` for the credential. A regression rejects the write, flags the credential for possible cloning and notifies the user.
9. **Idempotency.** If `client_action_id` has been seen with an identical digest, the original result is returned. If it has been seen with a different digest, the write is rejected.
10. **Authorization and policy.** The actor may act on the target (membership, blocks, visibility), and rate limits pass.
11. **Persist.** The assertion is inserted with `UNIQUE(challenge_id)` and `UNIQUE(actor_id, client_action_id)` in the same transaction or lightweight batch as the action. The action tables carry a `NOT NULL assertion_id`, so an unverified write cannot be represented.

Defense in depth:

- Write services accept the BAV result only as a short-lived (5-second) signed verification token bound to `digest`.
- An offline auditor re-verifies a sample of stored assertions.
- Recipient clients verify assertions against the key-transparency log.

### 4.7 Key lifecycle hooks

Detailed in the UX section; summarized here.

- **Biometric set changes.** The OS invalidates the key (`KeyPermanentlyInvalidatedException` on Android, `errSecItemNotFound` or an auth failure on iOS). The client detects this, marks the credential `invalidated`, and must re-enroll with approval from another device or through recovery.
- **Revocation.** Any enrolled credential, or recovery, can revoke another. The BAV checks status on every verification from a cache with a TTL of at most 5 seconds, plus push invalidation.
- **Rotation.** Credentials are re-attested every 180 days. Policy changes, such as a newly vulnerable device model, can force re-enrollment.

### 4.8 Server-side face matching: evaluation and recommendation

| Criterion | On-device biometric with hardware key (chosen) | Server-side face match with liveness |
|---|---|---|
| Biometric data held by Pulse | None | Face images and templates. A breach is irrevocable because faces cannot be rotated. |
| Deepfake and injection resistance | Dedicated sensors, secure hardware, no remote capture path | Exposed to virtual-camera and injection attacks. Needs presentation-attack detection (ISO/IEC 30107-3, iBeta Level 2) *and* injection-attack detection. The arms race is ongoing. |
| Per-action latency and cost | About 0.3–1 s locally, with negligible server cost | 1–3 s capture and upload plus GPU inference for every action. Unworkable at 60k writes per second. |
| GDPR | Pulse receives only a signature. Our position, to be confirmed by counsel and recorded in the DPIA, is that Pulse does not process special-category data. | Art. 9 special-category processing. It requires explicit consent under Art. 9(2)(a), which is hard to call "freely given" if writing is conditional on it. A DPIA under Art. 35 is mandatory. |
| BIPA (Illinois) and similar laws (Texas CUBI, Washington) | No collection or possession of biometric identifiers | Requires written informed release and a public retention and destruction schedule. There is a private right of action with statutory damages of $1,000 per negligent violation and $5,000 per reckless or intentional violation. |
| Binds identity to a real person | No. It proves the device enrollee, not a legal identity. | Yes, if anchored to an ID document. |

**Recommendation:**

1. **Do not use server-side face matching for action authorization, at all.** It is worse on security, privacy, cost and UX, and it is the largest legal exposure available to the product.
2. **Offer it only as an opt-in account-recovery and re-enrollment factor**, after the MVP. Its one real advantage is re-binding an account to a person when all devices are lost. If built, the conditions are:
   - Run it through a certified vendor (PAD Level 2 plus injection detection).
   - Use a selfie reference captured at opt-in.
   - Obtain explicit, separate, revocable consent.
   - Keep the template encrypted under a per-user key in an isolated store.
   - Delete probe images immediately after the decision.
   - Delete the template on consent withdrawal or account closure.
   - Geo-gate the feature off in jurisdictions where counsel advises.
   - Always offer a non-biometric alternative (recovery contacts plus the 72-hour delay) so that consent remains freely given.
3. **Even in recovery, a face match never authorizes a write.** It only authorizes enrolling a new hardware credential, after which the standard Action Assertion flow applies.

## 5. UX Strategy for Per-Action Biometrics

### 5.1 Design goal and what changed in Revision 2

Revision 1 stated an absolute rule: no gated write is accepted unless a biometric verification authorized that exact action. Revision 2 keeps that rule for `CALL_PLACE`, `CALL_ANSWER` and for `MESSAGE_SEND` in groups. By product-owner decision it adds **one bounded exception**: the Continuous Chat Grace Period for 1:1 chats (§5.6).

The UX goal is otherwise unchanged: make the check cheap, not rarer. The grace period is the only place where the check becomes rarer. It is designed so that the exception is small, enforced by the server, verifiable by the recipient, and always visible.

**Change to the guarantee in §1.** The §1 guarantee paragraph is replaced with:

> **What the design guarantees:** for every gated action except a *grace message*, a biometric enrolled on the user's device was matched by secure hardware immediately before this specific action was signed. A grace message (`MESSAGE_SEND_GRACE`, 1:1 chats only) carries a weaker guarantee: it was signed by a short-lived key that a biometrically signed message in the same conversation delegated to, at most X seconds earlier and at most Y messages earlier, from the same device and connection. No biometric match occurred for the grace message itself. Recipients always see which of the two guarantees a message carries.

§1 decision 4 ("a session token alone is read-only") still holds. A session token cannot produce a grace message, because the grace key never leaves the device.

Latency targets, measured from tap to server-accepted:

| Path | p50 | p95 |
|---|---|---|
| Face (iOS Face ID, Android Class 3 face) | ≤ 700 ms | ≤ 1.5 s |
| Fingerprint (the send button states "Touch sensor to send") | ≤ 1.0 s | ≤ 2.0 s |
| Grace message (no prompt) | ≤ 150 ms | ≤ 400 ms |

### 5.2 Re-evaluation: intent window, strict signing, conditional grace

Revision 1 recommended strict signing only, "not even as an opt-in". The security analysis behind that has not changed: any message accepted without its own biometric match is authorized by a past check. What changed is the product decision that prompt fatigue in fast 1:1 chat is the larger risk to the product. The table compares the three options.

| Criterion | A. Generic time window (one biometric unlocks N seconds of any writes) | B. Strict payload-bound signing | C. Conditional chat grace (§5.6) |
|---|---|---|---|
| Fresh biometric for every write | No | Yes | **No**, for up to Y follow-up messages. Yes for everything else. |
| Scope of what the past check authorizes | Any action, any target | Nothing | Text messages to one conversation, from one device, over one connection |
| Stolen unlocked phone | Writes anything until expiry | Writes nothing | If the chat is open and a window is active: up to Y text messages to that one recipient, within the rest of X. Otherwise nothing. |
| In-app malware | Arbitrary writes in the window | One hijacked action per genuine touch | One hijacked action per touch, plus up to Y grace messages to the same chat |
| ASK key parameters and attestation claims | Weakened (`authTimeout > 0` or a reused `LAContext`) | Unchanged | **Unchanged.** The ASK still requires a match per signature. Grace is a delegation signed *by* the ASK. |
| Server verification | Trusts a client claim | Self-contained signature | The server holds the chain state and enforces X, Y, scope and connection itself |
| Recipient knowledge | None | Full | Full. Every grace message is labelled, and the recipient sets the limits or turns grace off. |
| Friction in rapid chat | Low | High for fingerprint users | Low within the window |

**Position.**

- **A remains rejected**, for the reasons given in Revision 1.
- **B remains the baseline** for every action type and is still the more secure option.
- **C is adopted for 1:1 `MESSAGE_SEND` only**, as the owner decided. It weakens the guarantee, and §1 now says so.

C avoids Revision 1's two strongest objections. It does not change the ASK's key parameters, so the attestation claims that the BAV relies on still hold. The server also does not trust a client claim that a window is open. It verifies a delegation that the biometric key itself signed and counts the uses.

The objection C does not remove is that a grace message proves "this device, shortly after a verified message", not "this person, now". Non-repudiation for grace messages is correspondingly weaker and must be described that way in the product and to legal.

Three safety valves are built in:

- The recipient can turn grace off, per chat or for all chats.
- The sender can turn it off for their own sending.
- Pulse can disable it globally with a server-side kill switch, without a client release.

Phase 0 should measure prompts per message with and without grace. If Face ID users show no meaningful benefit, the default should be reconsidered.

### 5.3 Making strict signing fast

Strict signing remains the path for every anchor message and every non-grace action.

1. **Challenge pool.** The WebSocket gateway keeps up to 4 unused one-time challenges per active device. Each is single-use, bound to the credential, and subject to the TTL in §4. A write costs zero extra round trips before the prompt. The pool refills after each use and is flushed on backgrounding.
2. **Prepare before prompting.** The client canonicalizes, seals (§7) and hashes the payload before showing the prompt. After the match, only the signature and one request remain.
3. **The send button is the prompt.** Tapping Send, Call or Answer immediately opens the OS biometric sheet, with no intermediate confirmation dialog.
   - Android: `BiometricPrompt` with a `CryptoObject` wrapping the `Signature`, `setAllowedAuthenticators(BIOMETRIC_STRONG)`, and no `DEVICE_CREDENTIAL`.
   - iOS: a fresh `LAContext` per signature with `touchIDAuthenticationAllowableReuseDuration = 0`, invalidated after use. This is unchanged by grace, because grace never reuses an `LAContext`.
4. **Prompt text names the action.** Example: "Send ❤️ reaction to Sam". When the signature will also open a grace window, the text says so: "Send to Maya: 'On my way…' · starts quick-send (5 messages, 60 s)". The text is supplied by the app, so it is a usability aid and not a trusted display.
5. **Optimistic UI is local only.** A pending item renders in an "awaiting verification" style and is not visible to anyone else until the server accepts its assertion.
6. **Failure handling.**
   - A failed or cancelled prompt leaves the content as a draft, and nothing is sent.
   - After an OS biometric lockout, the user must unlock the device with the passcode to re-arm the sensor and then retry. The passcode never authorizes a write.
   - A rejected grace message falls back to this strict path with the same sealed content (§5.6.5). It is never dropped silently.
7. **Ungated signals.** Typing indicators, read receipts and presence stay session-authenticated.

### 5.4 Commit batching

Batching is unchanged in substance. One biometric check may authorize a finite list of actions that were already composed and are displayed to the user. Batching and grace differ in one way: every batch item exists *before* the biometric check, while grace messages are composed *after* it. That is why batching did not weaken the guarantee and grace does.

A batch Action Assertion extends the canonical payload of §4.4. The signed hash covers an ordered list of action items, and a single action is the degenerate case of length 1.

```json
{
  "v": 1,
  "challenge": "b64url(32B)",
  "credential_id": "cred_01HV…",
  "client_ts": 1767225600123,
  "actions": [
    {"action_type": "MESSAGE_SEND", "target": {"type": "conversation", "id": "cnv_81f…"}, "content_hash": "sha256:…", "nonce": "…"},
    {"action_type": "MESSAGE_SEND", "target": {"type": "conversation", "id": "cnv_c20…"}, "content_hash": "sha256:…", "nonce": "…"}
  ]
}
```

| Rule | Value (default) | Rationale |
|---|---|---|
| Batchable types | `MESSAGE_SEND` from the offline outbox only | Online messages and calls are always signed singly. |
| Max items | 10 | The list must fit in a reviewable sheet. |
| Composition rule | Every item exists before the prompt opens, and the list is frozen when it opens | This is the difference from a window. |
| Max pending age | Outbox messages persist as drafts until committed or discarded. | Nothing is sent that the user did not see listed. |
| Server semantics | The BAV verifies one signature. Each item is authorized, rate-limited and persisted independently, with per-item results. | One blocked target must not fail the rest. |
| Audit | One `action_assertions` row per item, sharing `assertion_id` plus `batch_index` | Every write maps to a signature. |
| Interaction with grace | A batch assertion can **never** be a grace anchor, and `MESSAGE_SEND_GRACE` can never appear in a batch | The two relaxations must not compound. |

**Messages.**
- Online, each message is signed individually, or sent under grace where §5.6 allows.
- An album or a message with attachments is one action and always takes a biometric prompt.
- Message reactions are ordinary `MESSAGE_SEND` messages, are signed singly, and are never covered by grace.
- Messages composed offline queue unsigned and are committed on reconnect with one prompt: "Send 3 queued messages". There is no grace while offline.

### 5.5 Accessibility and the "exclusively biometric" rule

The strategy is unchanged: **widen the biometric modalities and never weaken the factor.**

1. **Any strong modality on the device.** Fingerprint, 3D face or iris all qualify where the platform rates them Class 3 (Android) or Secure Enclave biometry (iOS). Android Class 2 face unlock is rejected at enrollment.
2. **External biometric FIDO2 security keys.** These are match-on-key fingerprint authenticators, enrolled through WebAuthn with `userVerification="required"`.
   - The BAV accepts them only if the attestation AAGUID is on an allow-list of biometric models.
   - Models whose PIN fallback cannot be excluded are either not listed or fall under the residual credential class below.
   - External keys cannot anchor a grace window in Revision 2 (§5.6.1).
3. **Assistive compatibility.** Prompts work with VoiceOver and TalkBack and give haptic confirmation. The user faces no timing requirement beyond the challenge TTL, and expiry triggers a transparent re-challenge.

**Grace does not help everyone equally.** A fixed window of X seconds helps fast typists more than users of switch control, dictation or screen readers. Those users may get fewer follow-ups per window. They are never penalized: when the window ends, the next message takes a normal prompt. X cannot be extended past the hard maximum as an accessibility accommodation, because the maximum is a security bound. Grace UI accessibility is specified in §5.6.8.

The BAV has **no code path that accepts a PIN, password, SMS code or device passcode** as authorization for a gated action. A grace message is authorized by a key delegated by a biometric signature, not by a knowledge factor. Even so, grace is the first write path on which no biometric match immediately precedes the write, and the document does not claim otherwise.

**Open decision for product and legal (unchanged).** A residual population can use no biometric at all. If legal mandates a knowledge-factor path, my recommendation remains:
- a separately flagged credential class (`uv_class = NON_BIOMETRIC_ACCESSIBILITY`);
- granted per account after review;
- backed by a hardware key with a PIN;
- rate-limited;
- shown to recipients as "Verified (accessibility method)".

Such credentials would not be eligible to anchor grace.

### 5.6 Continuous Chat Grace Period

#### 5.6.1 Rules

After a biometrically verified message (the **anchor**) in a 1:1 chat, the sender may send up to **Y** follow-up messages without a prompt, as long as each is accepted by the server within **X** seconds of the anchor. The anchor and its follow-ups form a **grace chain**.

| Rule | Decision | Rationale |
|---|---|---|
| Eligible conversations | `kind = DIRECT` only. Never groups. | Owner scope. In a group, no single recipient could set the limits. |
| Eligible content | Text only, with sealed content of at most 4 KB. No attachments, media, voice notes or reactions. | Caps the damage per grace message. The server enforces the size. Recipient clients enforce "text only", because the server cannot read content. |
| Eligible anchors | A single online `MESSAGE_SEND` signed by a native ASK (`ios_se`, `android_keystore`) on the device that will send the follow-ups | Batch assertions, companion-relayed signatures and external FIDO keys cannot anchor. |
| Timer | **X is measured from the server's acceptance time of the anchor and does not slide.** A grace message does not extend it. | This matches the owner's rule "X seconds since the last verified message", and it bounds exposure at exactly X. |
| Counter | At most Y grace messages per chain | One prompt covers at most 1 + Y messages. |
| Reset | Only a new biometrically verified message resets X and Y, by starting a new chain | There is no way to prolong a chain without a biometric. |
| Concurrency | One live chain per credential. A new anchor in any chat ends the previous chain. | Keeps the exposure to one conversation. |
| First contact | Grace is off until the recipient has accepted the conversation (not a pending message request) | Cuts spam amplification. |
| Rate limits | Grace messages count against the normal `MESSAGE_SEND` limits (§14.1) | Grace is not a rate-limit bypass. |

#### 5.6.2 Limits and who controls them

| Parameter | System default | Recipient-settable range | Hard maximum |
|---|---|---|---|
| X (seconds after the anchor) | 60 | 15–120 | 120 |
| Y (grace messages per chain) | 5 | 1–10, or **Off** (Y = 0) | 10 |

Hard maximums are enforced by the BAV and by every client. No user setting or client can exceed them. Pulse can lower the defaults and maximums by server configuration, down to 0 as a global kill switch, but can never raise them above the values compiled into the clients.

**Effective limits** for messages from Alice to Bob:

```
X_eff = min(X_bob_policy, X_alice_cap, X_system_max)
Y_eff = min(Y_bob_policy, Y_alice_cap, Y_system_max)
```

- **Recipient policy.** Bob sets an account-wide default for incoming chats and may override it per chat, including Off.
- **Sender cap.** Alice may lower or disable grace for her own sending ("Always verify my messages"). The stolen-phone risk is hers, so she must not depend on Bob's choice.
- The stricter value always wins. Neither party can loosen the other's limit.

**How the sender's client learns the recipient's policy.**

1. Bob's change is a management assertion, `GRACE_POLICY_SET`, signed by his ASK after one biometric prompt. It is verified through the BAV pipeline like device linking (§6.4). Its payload is `{conversation_id | "default", x, y, policy_version}`.
2. The server stores the signed record as conversation metadata. It contains no content. The server needs it in order to enforce it.
3. The record is delivered to Alice's devices and Bob's other devices in conversation sync, and pushed over the WebSocket on change. Clients verify Bob's signature against his device ledger.
4. Alice's client copies `policy_version` and the effective X and Y into the grant inside her next anchor (§5.6.3).

**Authority.**

- The server is authoritative at write time. The BAV rejects any grant that exceeds Bob's current policy or the system maximums.
- Bob's own clients re-check every chain against their local copy of his policy, so a compromised server cannot loosen it.
- When Bob tightens the policy, the server ends any live chain towards him immediately.
- A grace message that reaches Bob's client under a looser, superseded policy is not rendered, and the sender is told to verify and resend.

#### 5.6.3 Cryptographic design

**Grace Key (GK).** The GK is an ephemeral P-256 key pair, used for one chain and then deleted.

- It is generated in the platform keystore as non-exportable and with **no** biometric gate.
  - Android: TEE-backed, with `setUnlockedDeviceRequired(true)`.
  - iOS: Secure Enclave with `.privateKeyUsage` only, accessibility `kSecAttrAccessibleWhenUnlockedThisDeviceOnly`.
- The OS therefore refuses GK signatures while the device is locked.
- The GK is not attested per chain, because per-chain attestation would cost latency and iOS could not match it. The BAV treats the GK as **app-held** for threat-modelling purposes. Its only authority is what the anchor grants.
- One unused GK is pre-generated when a 1:1 chat opens, so the anchor pays no key-generation latency.

**Anchor.** The anchor is an ordinary `MESSAGE_SEND` Action Assertion (§4.4), signed by the ASK after a biometric match. Its canonical payload gains one optional object:

```json
"grace": {
  "gk_pub": "b64url(P-256 SPKI)",
  "x_s": 60,
  "y_max": 5,
  "policy_version": 7
}
```

The grant sits inside the payload the ASK signs, so the biometric match covers the delegation, its limits and its target conversation. An anchor without a `grace` object opens no window.

**Grace message.** This is a new action type, `MESSAGE_SEND_GRACE`, signed by the GK:

```json
{
  "v": 1,
  "action_type": "MESSAGE_SEND_GRACE",
  "actor_id": "usr_01HZX3Q9",
  "credential_id": "cred_01HZX4AB",
  "target": { "type": "conversation", "id": "cnv_01J2A9W4" },
  "content_hash": "sha256:…",
  "anchor_assertion_id": "aa_01J2F6M8R1",
  "grace_index": 2,
  "prev_digest": "sha256:…",
  "client_action_id": "0190a6c2-…",
  "client_ts": 1767225631877
}
```

```
digest_i  = SHA-256( "PULSE-GA-v1" ‖ 0x00 ‖ JCS(payload_i) )
signature = ECDSA-P256-SHA256_GK(digest_i)
prev_digest(1) = anchor digest (§4.4);   prev_digest(i) = digest_(i-1)
```

- **Hash chaining** makes the chain linear and gapless. A grace message cannot be reordered, inserted, moved to another chain, or verified without its anchor.
- **No challenge is consumed.** Replay protection comes from the pair `(anchor_assertion_id, grace_index)`, which is single-use and advanced atomically by the server. This keeps grace sends at zero extra round trips.
- `content_hash` is `SHA-256(C)` over the Sealed Content, exactly as in §7.2. Key Capsules are encrypted only after the GK signature exists.
- **Domain separation** (`PULSE-GA-v1`) ensures a GK signature can never be read as an ASK Action Assertion.

**Recipient-side verification** extends §7.3. Before rendering a grace message, the recipient's client checks that:

1. the anchor is present and passed the full §7.3 checks, and its `grace` grant is within the recipient's own policy and the hard maximums;
2. the GK signature verifies against `gk_pub` from the anchor;
3. `grace_index ≤ y_max`, and `prev_digest` links to the previous chain element this client holds;
4. `client_ts − anchor.client_ts ≤ x_s`;
5. the target is this conversation, and the decrypted content is text only.

A grace message that fails any check is dropped and reported. A grace message is never displayed without its anchor.

#### 5.6.4 Server enforcement (BAV)

On accepting an anchor with a `grace` object, the BAV checks that:

- the conversation is `DIRECT` and accepted;
- the credential is native and `ACTIVE`;
- the assertion is not a batch;
- `x_s` and `y_max` do not exceed the recipient's current policy or the system maximums;
- `policy_version` is current.

If the grant fails, the anchor message is still accepted as a normal verified message and the grant is ignored. The ack reports `grace: null`.

If the grant passes, the BAV writes chain state to Redis at `grace:{credential_id}` with TTL `x_s`:

`{anchor_assertion_id, conversation_id, gk_pub, y_max, expires_at = accepted_at + x_s, next_index = 1, last_digest, ws_connection_id}`

The ack returns `grace_expires_at` and `y_max`.

For each `MESSAGE_SEND_GRACE`, all checks must pass:

1. **Session.** The session and proof-of-possession are valid, and the frame arrived on the **same WebSocket connection** as the anchor.
2. **Credential.** The credential is still `ACTIVE`, the account is not frozen, and the device attestation is within policy.
3. **Chain state.** The state exists, and `anchor_assertion_id`, `actor_id`, `credential_id` and the target conversation all match it.
4. **Time.** `server_now ≤ expires_at`, measured on the server clock. `client_ts` is within ±90 s as a sanity check.
5. **Index and link.** `grace_index == next_index`, `grace_index ≤ y_max`, and `prev_digest == last_digest`.
6. **Payload.** The payload is rebuilt from the request with `content_hash` recomputed, as in §4.6 step 3. Sealed content is at most 4 KB.
7. **Signature.** The GK signature verifies over `digest_i`, in low-S form.
8. **Policy.** The recipient's policy is unchanged since the anchor, no block exists, and rate limits pass.
9. **Advance and persist.** One atomic compare-and-set advances `next_index` and `last_digest`. An `action_assertions` row is written with `action_type = MESSAGE_SEND_GRACE`, `anchor_assertion_id` and `grace_index`.

The `NOT NULL assertion_id` invariant on `messages` is preserved. Every grace message has its own assertion row, traceable to one biometric signature.

**Any failed check deletes the chain state.** The system fails closed: if the BAV or Redis is unavailable, there is no grace, and the client falls back to a prompt. Loss of Redis state can only end a chain early.

```mermaid
sequenceDiagram
    autonumber
    actor A as Alice
    participant App as Alice App
    participant HW as Secure hardware
    participant BAV as Messaging Service + BAV
    participant Bob as Bob App

    A->>App: Tap Send (message 1)
    App->>HW: ASK sign anchor (payload includes grace grant with gk_pub, x_s, y_max)
    HW->>A: Biometric prompt
    A->>HW: Match
    HW-->>App: Anchor signature
    App->>BAV: MESSAGE_SEND + anchor assertion
    BAV->>BAV: Full §4.6 checks, grant within Bob's policy and maximums, create chain state
    BAV-->>App: ack + grace_expires_at, y_max
    BAV-)Bob: Message 1 (badge: biometrically verified)
    Note over App: Quick-send banner and countdown appear
    A->>App: Tap Send (message 2, no prompt)
    App->>App: GK signs MESSAGE_SEND_GRACE (index 1, prev = anchor digest)
    App->>BAV: MESSAGE_SEND_GRACE on the same connection
    BAV->>BAV: Chain state, server time ≤ expires_at, index, link, GK signature, policy
    BAV-)Bob: Message 2 (badge: grace, linked to message 1)
    Bob->>Bob: Verify GK signature, chain link, limits against own policy
    Note over App,BAV: X elapsed, Y used, or any chain-breaker: state deleted, GK destroyed
    A->>App: Tap Send (message 3)
    App->>HW: ASK sign, biometric prompt again
```

#### 5.6.5 What ends a chain

A chain ends at the first of the events below. The client destroys the GK, and the server deletes the chain state. The "enforced by" column states honestly which side can guarantee each one.

| Event | Enforced by |
|---|---|
| X seconds elapsed since the anchor was accepted | **Server** and client |
| Y grace messages used | **Server**, client and recipient client |
| Any rejected grace message (bad index, link, signature or size) | **Server** |
| WebSocket connection closed or replaced, including by a network change that drops the socket | **Server** (connection binding) |
| Recipient tightens or disables the policy, blocks the sender, or taps "Require verification" | **Server** and recipient client |
| Credential revoked, frozen or invalidated, including by a biometric-set change (§6.6), or account frozen (§6.5) | **Server** |
| New anchor from the same credential in any chat | **Server** |
| Screen lock | **OS** (GK unusable while locked). The client destroys the GK on resume. |
| App backgrounded, app switcher opened, or app killed | Client, with a best-effort `grace.end` frame. The server cannot observe this. |
| Leaving the chat screen (back, another chat, any other tab) | Client, with a best-effort `grace.end` |
| Attaching media, starting a voice note, or switching to a companion device | Client. Such a message takes a prompt and becomes a new anchor. |
| Device clock jump of more than 5 s, detected against the monotonic clock | Client |
| Sender taps "End now" | Client, then server |

**When a chain ends with a message in flight.** The message stays in the composer thread as "Needs verification". Tapping it opens a biometric prompt and sends the same Sealed Content as a normal `MESSAGE_SEND`, which becomes the next anchor. To avoid this race, the client stops offering grace 2 s before `grace_expires_at`.

Three chain-breakers (backgrounding, leaving the chat, clock jump) rely on the genuine client. A modified client could ignore them. It cannot ignore X, Y, the conversation, the connection binding or the recipient's policy.

#### 5.6.6 What an attacker can do inside the window

| Scenario | Revision 1 | Revision 2 with grace |
|---|---|---|
| **Phone snatched while unlocked, no active window** | No writes | No writes. The thief cannot start a chain, because that needs a biometric. |
| **Phone snatched mid-conversation with a window active** | No writes | Up to the remaining grace messages (at most Y), text only, to that one recipient, within the remaining seconds (at most X), while the chat stays in the foreground. Leaving the chat, or the screen locking, ends it. No other chat, call, media, device or settings change is possible, and the chain cannot be extended. |
| **Stolen session token on another machine** | Read only | Read only. No GK, and the wrong connection. |
| **In-app malware or a hooked client (T8)** | One hijacked action per genuine touch | One hijacked action per touch, plus up to Y injected text messages to the same conversation within X, which the user may notice in the thread |
| **Compromised server** | Cannot forge | Cannot forge. It holds no GK, and cannot fabricate a grant without the ASK. It can end chains early. It cannot loosen the recipient's policy without the recipient's clients rejecting the result. |
| **Coercion** | Out of scope | Out of scope. One coerced match now yields 1 + Y messages. |

The snatch scenario is realistic, since phones are often taken from the hand mid-chat. With defaults, the worst case is 5 text messages in 60 s to the person the owner was already talking to. With the hard maximums it is 10 messages in 120 s. The exposure is real, and the recipient and sender controls exist to limit it. Mitigations after the fact are the labelled badges, the "Verified activity" log (which lists grace messages separately) and remote revocation.

**Evidence value.** For abuse reports and franking (§14.1), a grace message is proven by `P`, `r`, `C`, the grace assertion, the chain back to the anchor and the anchor assertion. The proof shows "sent under a delegation from this biometric signature". It does not show "biometrically approved". Tooling and legal responses must preserve that distinction.

#### 5.6.7 UI specification

Guiding rule: **the security state is never inferred. It is always shown, in words, by shape and by colour.** "Quick-send" is the user-facing name for the grace period.

**Sender, composer states.**

```mermaid
stateDiagram-v2
    [*] --> Strict
    Strict --> Prompting: Tap "Verify & send"
    Prompting --> Strict: Cancel / fail (draft kept)
    Prompting --> Grace: Anchor accepted with grant
    Prompting --> Strict: Anchor accepted, no grant
    Grace --> Grace: Send (no prompt), remaining > 0
    Grace --> Strict: Time up, count used, or chain-breaker
```

| Element | Strict state | Quick-send (grace) state |
|---|---|---|
| Send button | Solid, with a biometric glyph (face or fingerprint). Label: "Verify & send". | Outlined, with a chain-link glyph, surrounded by a depleting countdown ring. Label: "Send (quick-send)". |
| Status bar, pinned above the composer and never dismissible | "Each message is verified with Face ID" (subtle) | Amber striped bar: **"Quick-send on · 3 of 5 left · 0:42"**, with an **End now** button |
| Countdown | n/a | Numeric seconds plus the ring. The final 10 s are emphasized. |
| Window start | n/a | Bar slides in. One haptic tick. Toast on the first few uses: "Next 5 messages in 60 s send without Face ID. Bob allows this." |
| Window end | n/a | Bar changes to "Quick-send ended. Next message needs Face ID" for 3 s. Double haptic. Button reverts. The reason is shown when it is not time or count, for example "Ended: you left the chat". |
| Grace unavailable | An info row in the chat's details explains why: "Bob requires verification for every message", "You turned quick-send off" or "Not available in groups" | n/a |

**Per-message badges, identical for sender and recipient.**

| Message kind | Badge | Detail sheet on tap |
|---|---|---|
| Anchor or any strictly signed message | Filled shield with a check: **"Biometrically verified"** | Device, time, assertion ID, ledger verification result |
| Grace message | Hollow chain-link: **"Grace · linked to verified message 14:02:11"** | "Sent without a new biometric check, 23 s after the verified message above (2 of 5)", plus a jump-to-anchor link |
| Pending or failed | Dashed outline: "Needs verification" (sender only) | Tap to verify and send |

- Grace messages are joined to their anchor by a continuous rail along the bubble edge, so the chain reads as one unit, hanging from the shield at the top.
- A grace message is **never** shown with the shield, in any surface. This covers the chat list preview, push notifications (suffix "· grace"), quoted replies, search results, forwarded copies and exports.

**Recipient.**

- While a chain towards the recipient is live, the chat header shows a passive chip: "Maya: quick-send active until 14:03:11 (up to 5 messages)". It is derived from the verified anchor grant and is not a server claim.
- The chip has a one-tap **Require verification** action. It signs a `GRACE_POLICY_SET` with Y = 0 for this chat, using one biometric prompt, and the live chain ends immediately.
- Chat details → "Quick-send from Maya" offers three choices: **Off**, **Default (60 s, 5 messages)** or **Custom**. Custom has a slider for X (15–120 s) and a stepper for Y (1–10). The screen states the consequence in plain language: "Messages sent during quick-send are not individually verified by Maya's biometrics."
- Settings → Privacy holds the account-wide default for incoming chats, and the sender-side switch "Always verify my messages".

#### 5.6.8 Accessibility of the grace UI

- **Not colour alone.** The two states differ in glyph, outline or fill, text label and bar pattern. Contrast meets WCAG 2.2 AA.
- **Screen readers.** VoiceOver and TalkBack announce:
  - "Quick-send started. 5 messages, 60 seconds."
  - "Quick-send ended. Next message needs verification."
  - The countdown, as a polite live region at 30 s, 10 s and 0 only.
  - Each bubble's accessibility label, ending in "biometrically verified" or "grace, linked to verified message".
- **Send button label.** It always states the mode: "Verify and send" or "Send, quick-send, 3 left".
- **Reduced motion.** The ring and the final-10-s emphasis become static numeric text.
- **Haptics.** Start (single) and end (double) patterns are distinct from each other and from the biometric success haptic.
- **Dynamic Type and large text.** The status bar wraps to two lines and never truncates the remaining count or time.
- **No time pressure to act.** Letting the window lapse has no cost beyond the next prompt. There is no warning dialog and no data loss, and drafts persist.

### 5.7 Consequential changes outside this section

These sections must be updated in Revision 2 for consistency with §5.6:

| Section | Change |
|---|---|
| §1 | Guarantee wording as given in §5.1. Decision 2 lists `MESSAGE_SEND_GRACE` as a gated action type of its own (delegated, not biometric-signed per action), with its weaker meaning. |
| §2.3 | New row: follow-up 1:1 text message in a grace window, `MESSAGE_SEND_GRACE`, gated by delegation and not by a fresh biometric. |
| §3 (T1, T3, T8, T9) | Residual-risk cells updated per §5.6.6. |
| §4.1 principle 2, §4.4, §4.6 | Principle 2 gains the grace exception. The payload gains the optional `grace` object. The checklist gains the §5.6.4 path. |
| §6.4 | `GRACE_POLICY_SET` added as a management assertion. |
| §7.3 | Recipient checks from §5.6.3. |
| §10, §11 | `anchor_assertion_id` and `grace_index` columns. Grace policy record. `grace.end` frame. Error codes `GRACE_NOT_ACTIVE`, `GRACE_EXPIRED`, `GRACE_LIMIT_REACHED`, `GRACE_CHAIN_BROKEN` and `GRACE_POLICY_CHANGED`, all with the client behaviour "prompt and resend as `MESSAGE_SEND`". |
| §14.2, §16 | The activity log separates grace messages. Open question 1 is closed for 1:1 chat. A new risk is added: "grace normalizes unverified sending and creates pressure to extend it to groups or raise the maximums". |

## 6. Device Onboarding, Session Management & Recovery

### 6.1 Summary of Revision 2 decisions

| Question from the product owner | Decision |
|---|---|
| Add OTP (SMS or email) to new-device setup? | **Yes, as a mandatory possession check in every onboarding flow, and never as authority.** An OTP opens an onboarding-scope session only. It cannot activate a credential, shorten a hold, or authorize a write. |
| Adopt the Single Active Device Model, where a second login logs out and revokes the first device? | **No, not as stated.** Automatic eviction turns any successful onboarding attack into an exclusive takeover. The replacement is a **Single Primary model**: one primary signing device, optional linked devices with fewer powers, and a rule that a new device never evicts an old one unless the old one approves or a vetoable hold has passed. A **strict single-device mode** is offered as an opt-in setting (§6.5). |
| What can a new device do at first? | Nothing until it is approved or its hold ends. It then enters a **probation** period in which it can read and write but cannot change the account's security configuration (§6.6). |
| How does history reach the new device under §17? | Device-to-device transfer when an old device is present, otherwise the §19 backup import, otherwise the device starts empty (§6.13). |

This revision also resolves two inconsistencies in Revision 1:

- **Credential states.** §6.3 and §10.1 listed different states. §6.6 is now the single list.
- **Recovery delay.** T7 said 72 hours and §6.5 said 7 days. Both figures remain, with defined conditions (§6.9).

### 6.2 Principles

- Each signing device holds its own **non-exportable** Action Signing Key (ASK). Keys are never synced, escrowed or backed up. Synced passkeys are not accepted.
- **Handles identify and devices authorize.** A phone number or email address proves reachability. Only an ASK signature released by a biometric match, or the delayed recovery flow, creates authority.
- **A new device never removes an old device on its own.** Removal needs a biometric-signed statement from an existing credential, or a hold that the existing credentials failed to veto.
- **Denial is cheap and granting is expensive.** Freeze, veto and revoke need little assurance. Activation, promotion and unfreezing need a biometric signature or a completed hold.
- "Account owner" still means the person whose biometrics are enrolled on an enrolled device. Nothing here proves civil identity.

### 6.3 OTP via SMS and email: evaluation

**What an OTP defends against, and what it does not:**

| Attack | SMS OTP | Email OTP |
|---|---|---|
| Remote attacker who knows only the handle | Stops it | Stops it |
| Spamming the owner's devices with approval requests, account enumeration | Stops it, because no approval request is sent before OTP success | Same |
| Stale handle (number recycled, mailbox abandoned) | Detects that the current holder is not the owner. It also hands the code to the new holder. | Same |
| **SIM swap or port-out fraud** | No defence. The attacker receives the code. | Not affected |
| **SS7 or SMSC interception, malicious SMS aggregator** | No defence | Not affected |
| **Email account compromise** | Not affected | No defence. The mailbox is often the weakest account the user has. |
| **Real-time phishing relay** (the attacker starts onboarding, and the victim reads the code out or types it into a fake page) | No defence | No defence |
| Malware on the victim's phone reading SMS or notifications | No defence | Partial at best |
| Thief holding the phone (the SIM is in it, and lock-screen previews show the code) | No defence | No defence if mail is signed in |

An OTP therefore filters out unsophisticated remote attackers and prompt-spamming. Against the attackers in T7 it adds almost nothing, which is why it must never be sufficient for anything.

**Cost and deliverability** (estimates, to be confirmed with vendors):

| | SMS | Email |
|---|---|---|
| Unit cost | About $0.005–$0.10 per message depending on country. A blended $0.03–$0.05 is a reasonable planning figure. | About $0.0001 |
| Annual cost at an assumed 100 M device setups per year | $3–5 M if every setup uses SMS | About $10 k |
| Fraud exposure | SMS pumping (artificially inflated traffic to premium ranges) can multiply the bill. It needs per-prefix velocity limits and a country allow-list. | Negligible |
| Deliverability | Roughly 90–98% by country, with carrier filtering, delays and roaming failures. A lost phone usually means a lost SIM, so SMS fails exactly when recovery needs it. | High, but spam filtering and delays of minutes occur. The user may be locked out of the mailbox if its second factor was on the lost phone. |

**Recommendation:**

1. An OTP is required to open any onboarding attempt. Success yields an **onboarding-scope session**, which can run enrollment, show its own status and cancel itself. It cannot read profiles, contacts or anything else. This is tighter than Revision 1, where a logged-in session had read scope, so a SIM swap alone no longer gives read access to contacts or conversations.
2. Channel policy:
   - With an existing device approving (flows A and B), one OTP on any verified handle. Email is the default where one is verified, because of cost.
   - With no credential left (flow C), an OTP on **every** verified handle. An attacker must then compromise both the number and the mailbox, but the code remains necessary and never sufficient.
3. Parameters:
   - 6 digits, 5-minute TTL, 5 attempts per code.
   - 3 sends per hour and 10 per day per handle.
   - Each code is bound to the `onboarding_id` and to the requesting device's DPoP key.
4. Message text names the purpose and the device, for example "Pulse code to set up a NEW DEVICE (Pixel 9, near Berlin). Never share it. Pulse will never ask for it." Android uses the SMS Retriever app hash and iOS uses domain-bound codes. These reduce phishing and do not eliminate it.
5. The account creator is encouraged to verify both a phone number and an email address. Changing a handle requires a management assertion from the primary device.

### 6.4 Single Active Device Model: evaluation

The model as proposed is that logging in on a second device automatically logs out and revokes the first.

**Benefits:**

- The attack surface is one device. There are no forgotten tablets with live credentials.
- The mental model is simple: "my account is on this phone".
- A lost or sold device stops working the moment the owner moves on.
- Delivery sets (§17.6) and the device ledger stay small.
- Account sharing and device farms become harder (§14.1).

**Failure modes:**

| Failure mode | Why it matters |
|---|---|
| **Exclusive takeover** | "Passing onboarding" becomes the whole security boundary. An attacker who passes it gains write authority and also revokes the owner's ASK. That ASK is the one thing that could have cancelled the attack. With multiple devices, a takeover is co-presence that the owner can see and kill. Under this model it is an eviction. |
| **Forces a weak choice** | The old device either must approve, which makes the feature the transfer flow of §6.9 and useless when the phone is lost. Or it need not approve, in which case OTP plus a timer is the only barrier and §6.3 shows how weak that is. |
| **Eviction as denial of service** | Anyone who can pass onboarding repeatedly can keep logging the owner out. |
| **No backup authenticator** | Revision 1 called a second authenticator "the most effective way to avoid lockout". With one device, every loss, breakage or biometric change goes through recovery, which is the weakest path in the design (§16.1 item 3). |
| **Tablets, desktop and web** | A tablet could not coexist with a phone. Web and desktop companions rely on the phone to sign (§4.2), so they would survive only as an exception to the rule. |
| **E2EE key churn** | Every switch creates a new identity key and a ledger change. If the old device cannot sign the hand-over, each switch is a chain break shown to all contacts as "Security code changed". Frequent warnings train contacts to ignore the one that signals a real attack. Every MLS group needs a remove and an add. |
| **Message and history loss under §17** | Revoking the old device deletes its queue. The new device is in no earlier delivery set. If the old device is logged out before a transfer, its history is gone. |

**Conclusion.** The goal behind the request is sound: keep the set of devices with authority small and make a stale device die. Automatic eviction is the wrong mechanism for it. The recommended model keeps the goal and reverses the direction of control, so the old device removes itself or fails to object. The new device never removes the old one.

### 6.5 Recommended model: Single Primary with linked devices

| Role | What it is | Cap | Powers |
|---|---|---|---|
| **Primary** | One phone with an ASK | Exactly 1 | Signs all gated action types. It is the only role that can link devices instantly, transfer the primary role, change handles and recovery contacts, and export a §19 backup. |
| **Linked signing device** | A tablet or second phone with its own ASK, or a biometric FIDO2 security key (§5.5) | Up to 3 | Signs all gated action types. It can veto pending onboarding, freeze the account and revoke a device, including a lost primary. It can sponsor a primary replacement, but only with a hold (flow B). It cannot link devices or change security settings. |
| **Companion** | A web or desktop session with E2EE keys and no ASK | Up to 4 | Composes actions, and the primary or a linked device signs them (§4.2). It holds no authority. It is linked and unlinked from the primary. |

Rules:

- The total of ACTIVE signing credentials falls from 5 to 4. §14.1 is amended accordingly.
- **Hand-over.** Moving the primary role is an explicit transfer. By default the old phone is revoked when the transfer completes, so the owner's intent ("my old phone stops working when I move") is met. The user may instead keep it as a linked device.
- **Stale devices die.** A linked device unseen for 30 days becomes dormant (§17.7). After 90 days unseen it is revoked by a server-initiated ledger entry. A companion idle for 14 days is unlinked. The primary is never auto-revoked.
- **Strict single-device mode (opt-in).** Linked devices are disabled, and companions are optional. This is the closest safe form of the owner's request. Hand-over still follows the flows below and never evicts automatically. The setting screen states the cost: losing the phone means the 72-hour or 7-day recovery, with no shortcut.
- Every ledger change notifies all devices and all verified handles.

### 6.6 Credential state machine

```mermaid
stateDiagram-v2
    [*] --> PENDING: OTP passed, key attested (§6.8)
    PENDING --> PROBATION: Primary approves in person (flow A, first device)
    PENDING --> HOLD: Linked-device approval (flow B) or recovery evidence (flow C)
    PENDING --> REVOKED: Cancelled, or no approval within 24 h
    HOLD --> PROBATION: Hold elapsed with no veto
    HOLD --> REVOKED: Biometric-signed veto from any existing credential
    PROBATION --> ACTIVE: Probation elapsed
    PROBATION --> FROZEN: Lost mode, attestation failure, risk
    ACTIVE --> FROZEN: Lost mode, attestation failure, risk
    FROZEN --> ACTIVE: Biometric-signed unfreeze or fresh attestation
    PROBATION --> INVALIDATED: Biometric set changed
    ACTIVE --> INVALIDATED: Biometric set changed
    INVALIDATED --> REVOKED: Replaced by a re-enrolled credential (§6.12)
    PROBATION --> REVOKED: Revocation
    ACTIVE --> REVOKED: Revocation, primary transfer, recovery reset, 90 days unseen
    FROZEN --> REVOKED: Revocation
    REVOKED --> [*]
```

The states `HOLD` and `PROBATION` are new. `QUARANTINED` from §10.1 is removed, and `HOLD` replaces it. The BAV accepts all gated action types from `ACTIVE` and `PROBATION` credentials. It accepts management assertions that grant anything from `ACTIVE` credentials only.

**What a device can do in each state:**

| Capability | PENDING / HOLD | PROBATION | ACTIVE |
|---|---|---|---|
| Read profiles, contacts, conversations list | No (onboarding scope only) | Yes | Yes |
| Appear in delivery sets and publish E2EE keys (§17.6) | No | Yes | Yes |
| Sign gated action types | No | Yes. After flows B and C, the rate limits are 25% of §14.1 and first contact with non-contacts is blocked. | Yes |
| Receive a history transfer or import a §19 backup | No | Yes | Yes |
| Export a §19 backup | No | No | Primary only |
| Link a device, transfer the primary role, approve recovery for a contact | No | No | Per role (§6.5) |
| Change handles, recovery contacts or strict mode | No | No | Primary only |
| Revoke another device | No | No | Yes |
| Veto a pending onboarding, freeze the account | No | Yes | Yes |

Probation limits the damage of an onboarding that should not have succeeded. The new device can act as the user, which is visible and reversible. It cannot entrench itself by removing other devices or by redirecting recovery.

### 6.7 Device ledger

The device ledger is unchanged in purpose. It is a per-user, append-only, hash-chained log that peers fetch and verify.

- The events are `ADD`, `PROMOTE`, `REVOKE`, `INVALIDATE` and `RECOVERY_RESET`.
- Each `ADD` and `PROMOTE` is signed by an existing ASK, so flows A and B keep the chain intact. Contacts see a quiet "new device" notice.
- A `REVOKE` may be server-initiated (dormancy, attestation revocation). This is acceptable because a revocation can only deny.
- `RECOVERY_RESET` (flow C) is the only chain break. It appears to all contacts as "Security code changed".
- Ledger heads are anchored in the key-transparency log in Phase 3.

### 6.8 Enrollment mechanics (common to all flows)

1. The client requests an enrollment challenge (32 bytes, 5-minute TTL).
2. It generates the ASK (EC P-256) in secure hardware.
   - **Android:**
     - `setIsStrongBoxBacked(true)`, falling back to the TEE
     - `setUserAuthenticationRequired(true)`
     - `setUserAuthenticationParameters(0, AUTH_BIOMETRIC_STRONG)`
     - `setInvalidatedByBiometricEnrollment(true)`
     - `setUnlockedDeviceRequired(true)`
     - `setAttestationChallenge(challenge)`
   - **iOS:**
     - `kSecAttrTokenIDSecureEnclave`
     - access control `[.privateKeyUsage, .biometryCurrentSet]`
     - accessibility `kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly`
     - an App Attest attestation whose `clientDataHash` commits to the ASK public key and the challenge
3. It generates the E2EE keys (Signal identity key and prekeys, MLS signature key). These are not biometric-gated (§7.1). They are not published to the Key Directory until the credential leaves `PENDING` or `HOLD`.
4. **Binding.** After one biometric prompt, the ASK signs the challenge, the E2EE public keys and the device metadata. The identity key counter-signs the ASK public key.
5. The BAV verifies the platform proof exactly as in §4.3, plus the binding signature. The credential is recorded as `PENDING`.

**iOS limitation (unchanged).** Apple does not attest the access-control flags of a Secure Enclave key. The BAV records `attestation_strength = ANDROID_KEY_ATTESTED | IOS_APP_ATTESTED` so that policy can differentiate.

### 6.9 Onboarding flows

| Flow | Situation | Evidence required | Hold | Probation | Ledger effect |
|---|---|---|---|---|---|
| **First device** | Account creation | OTP on the handle | None | 7 days, at the new-account limits of §14.1 | Genesis `ADD` |
| **A. Primary available** | Adding a tablet, or moving to a new phone with the old one in hand | 1 OTP, QR scan and a biometric-signed approval from the primary | None | 24 hours | `ADD` (linked) or `PROMOTE` (transfer) |
| **B. Primary lost, linked device available** | Phone lost, tablet or security key still enrolled | OTP on every verified handle and a biometric-signed sponsorship from a linked credential | 24 hours, vetoable | 72 hours | `PROMOTE`, with the old primary `REVOKE`d at completion |
| **C. No credential left** | Only device lost, or strict mode | OTP on every verified handle, plus approval from 3 of 5 recovery contacts | 72 hours with recovery contacts, 7 days without. Vetoable. | 7 days | `RECOVERY_RESET`, with all old credentials `REVOKE`d |

**Flow A in detail:**

1. The new device passes the OTP and runs §6.8. Its credential is `PENDING`.
2. It shows a QR code containing the link session ID and the ASK public-key hash. The session has a 5-minute TTL.
3. The primary scans the code. Where both devices support it, a Bluetooth LE proximity check runs. The primary shows the new device's model, its approximate location and the requested role.
4. The primary's user passes a biometric prompt. The ASK signs a `DEVICE_LINK` or `PRIMARY_TRANSFER` management assertion. The BAV verifies it through the normal pipeline.
5. The new credential moves to `PROBATION`, its E2EE keys are published, and it joins delivery sets from this moment.
6. The history transfer (§6.13) runs.
7. For a primary transfer, the role switches only after the transfer screen is dismissed, in a single transaction: the new credential becomes primary and the old one is revoked or demoted.

*Residual risk:* a phishing page can relay an attacker's QR code to the victim. The mitigations are the OTP, the proximity check, the device description on the approval screen, the 24-hour probation and the alerts to all devices. None of them is a proof, and the risk is listed in §6.16.

**Flow B in detail:**

1. The new device passes the OTPs and runs §6.8.
2. The linked device scans the QR code and signs a `PRIMARY_SPONSOR` management assertion. The credential moves to `HOLD`.
3. For 24 hours the old primary, all linked devices and all handles receive repeated alerts. Each alert carries a "This wasn't me" button (§6.10).
4. With no veto, the new credential becomes primary in `PROBATION`, and the old primary is revoked.
5. Linked devices keep working throughout.

**Flow C in detail:**

1. The new device passes the OTP on every verified handle and runs §6.8.
2. **Social attestation.** Each of 3 recovery contacts, designated in advance, signs a `RECOVERY_ATTEST` management assertion with their own ASK. Recovery therefore stays biometric end to end.
3. The credential moves to `HOLD` for 72 hours. Without recovery contacts the hold is 7 days.
4. Alerts and vetoes work as in flow B.
5. On completion:
   - `RECOVERY_RESET` is written, and all old credentials are revoked;
   - the new credential becomes primary in `PROBATION` with new E2EE identity keys;
   - contacts see "Security code changed";
   - risk scoring is elevated for the 7-day probation.
6. The opt-in server-side face match of §4.8, if it is ever built, is one extra signal. It never replaces the hold.
7. A §19 backup file is not recovery evidence. It restores history only.

Support staff cannot shorten a hold, and no admin API activates a credential.

```mermaid
sequenceDiagram
    autonumber
    actor U as User
    participant N as New device
    participant AD as Auth/Device Service
    participant BAV as BAV
    participant P as Primary device
    participant L as Device ledger / Key Directory

    U->>N: Enter handle
    N->>AD: POST /v1/onboarding/sessions
    AD-)U: OTP by email or SMS, naming the new device
    U->>N: Enter code
    N->>AD: POST /v1/onboarding/{id}/otp/verify
    AD-->>N: Onboarding-scope token (no read, no write)
    N->>AD: Enrollment options, then verify (key attestation, binding signature)
    AD->>BAV: Verify attestation
    BAV-->>AD: OK
    AD-->>N: Credential PENDING
    AD-)P: Alert "A new device is being set up"
    N->>AD: POST /v1/devices/link-sessions
    AD-->>N: QR payload (link session, ASK key hash)
    alt Primary in hand (flow A)
        P->>N: Scan QR, BLE proximity check
        P->>U: Show device, location, role. Biometric prompt.
        U->>P: Biometric match
        P->>AD: Approve with DEVICE_LINK or PRIMARY_TRANSFER management assertion
        AD->>BAV: VerifyAndConsume
        BAV-->>AD: OK
        AD->>L: Append ADD or PROMOTE, publish E2EE keys
        AD-->>N: Credential PROBATION (24 h), full session
        P-)N: History transfer over E2EE stream (§6.13)
        N->>N: Re-verify each message from its evidence tuple
        opt Primary transfer
            AD->>L: Switch primary role, REVOKE old primary
        end
    else Primary unavailable (flows B and C)
        N->>AD: Submit sponsorship or recovery attestations
        AD-->>N: Credential HOLD (24 h, 72 h or 7 d)
        loop Until the hold ends
            AD-)P: Alert with "This wasn't me"
        end
        alt Veto signed by any existing ASK
            AD->>L: REVOKE the pending credential
            AD-->>N: Onboarding cancelled
        else No veto
            AD->>L: PROMOTE or RECOVERY_RESET
            AD-->>N: Credential PROBATION, full session
        end
    end
```

### 6.10 Lost or stolen device, freeze and veto

| Control | Who can use it | Effect | Undo |
|---|---|---|---|
| **Veto ("This wasn't me")** | Any `ACTIVE` or `PROBATION` credential, with one tap that opens the biometric prompt | Revokes the pending credential and blocks new onboarding attempts for 24 hours | Not applicable |
| **Account freeze** | Any session, or an OTP on a verified handle | Blocks all gated writes and all device linking | A biometric-signed `UNFREEZE` from an `ACTIVE` credential, or completed recovery |
| **Lost mode for one device** | An OTP on a verified handle, or any other credential | Sets that credential to `FROZEN`, ends its session and removes it from delivery sets | A biometric-signed statement from that device's own ASK |
| **Revoke** | Any `ACTIVE` credential, with a biometric | Immediate. Sessions are killed and the remaining devices rotate E2EE sessions. | None (terminal) |

Three details matter:

- **The veto requires a biometric.** A thief holding the owner's unlocked phone therefore cannot cancel the owner's recovery. The owner, holding their own phone, can cancel an attacker's.
- **The veto is authenticated by the ASK signature alone.** Its challenge arrives in the alert. An attacker who ends the owner's session through lost mode does not disarm the veto.
- **A freeze does not stop a hold clock.** Otherwise a thief's session could block the owner's recovery indefinitely.

Lost mode and freeze can be abused by a SIM-swap attacker to interrupt the owner's service. That is denial only, and the owner reverses it with one biometric prompt.

Messages sent to a device in lost mode are not delivered to it. If the user has no other device, senders see the "Not delivered" notice of §17.7.

### 6.11 Session management

- **Tokens.** Access tokens last 15 minutes. Refresh tokens rotate and are bound to the device's DPoP key (T2). Reuse of an old refresh token revokes the whole token family and alerts the user.
- **Idle expiry.** A signing device's session expires after 30 days idle, which aligns with dormancy in §17.7. A companion's expires after 14 days.
- **Re-login on a device whose credential is still `ACTIVE`** needs an OTP and one signature from that ASK. No approval or hold applies, because the credential never lost its standing.
- **Session list.** Settings shows every device with its role, state, last-seen time and approximate location. Any signing device can end another device's session.
- **"Log out" on a signing device** means revoke. The ASK and the E2EE keys are deleted and a `REVOKE` is appended. There is no logged-out device with a live credential.
- **Onboarding sessions** are a separate token scope (§6.3) and expire after 24 hours, or when the hold ends.

### 6.12 Biometric re-enrollment and key invalidation

Adding a fingerprint or re-enrolling a face permanently invalidates the ASK.

- On Android the client sees `KeyPermanentlyInvalidatedException`.
- On iOS the keychain item becomes unusable.

The credential moves to `INVALIDATED`. This is deliberate. A thief who knows the passcode can add their own fingerprint, but doing so destroys the key.

Re-enrollment creates a new credential and is treated as onboarding. The paths, in order of preference:

1. **Pre-authorized change.** The user taps "I'm updating my biometrics" and passes a prompt. The current ASK signs a 15-minute `REENROLL_GRANT` bound to this device. The new key takes the old one's role immediately, with no probation.
2. **Approval from another credential.** Flow A applies if the primary approves. Flow B applies if the invalidated device was the primary.
3. **Same-device recovery.** With no other credential, flow C applies. The hold is reduced to 24 hours if the request comes with the same DPoP device key and App Attest or Play Integrity identity as the invalidated credential. That key continuity shows it is the same app installation. It does not show it is the same person, which is why a hold remains.

**Attestation hygiene.** The BAV re-checks Android attestation revocation lists daily. It requires a fresh App Attest or Play Integrity assertion every 24 hours of use. Devices that fail are moved to `FROZEN`.

### 6.13 How history arrives on a new device

The server holds no history (§17). A device joins delivery sets when it enters `PROBATION` and receives nothing accepted before that moment.

| Flow | Source of history | Notes |
|---|---|---|
| A | **Device-to-device transfer** from the primary, offered on the approval screen | It is an E2EE stream over the inter-device channel, relayed by the server and not stored. The new device re-verifies every message from its evidence tuple (§17.9) against the ledger. Media still on the old device is included. Both devices must stay online, and the transfer resumes after interruption. For a primary transfer, the old phone is revoked only after the transfer finishes or the user skips it. |
| B | Device-to-device transfer from the sponsoring linked device, after the hold ends | The linked device has the same history as the primary, because sibling devices are in every delivery set. |
| C | **§19 backup import**, or nothing | The backup is text-only. Imported messages are re-verified against the old chain segment before the `RECOVERY_RESET`. Media that exists on no device is lost. |
| Companion | Re-sync from the phone | As in §17.10. |

**The gap during a hold.** Messages accepted while the new device is in `HOLD` go to the old devices only. In flow C those queues are deleted at the reset. The new device sees missing `conversation_seq` values and shows "N messages were not delivered to this device". At a `RECOVERY_RESET`, the reaper also sends the `message.expired` notice of §17.7 to senders whose messages were queued only for revoked devices. This is a small addition to §17.12.

### 6.14 API changes (amends §11.3)

Management assertions use the Action Assertion envelope of §11.2 with a `mgmt_type` in place of `action_type`. The types are:

- `DEVICE_LINK`
- `PRIMARY_TRANSFER`
- `PRIMARY_SPONSOR`
- `DEVICE_REVOKE`
- `ONBOARDING_VETO`
- `REENROLL_GRANT`
- `RECOVERY_ATTEST`
- `UNFREEZE`

They are not among the four gated action types (`MESSAGE_SEND`, `MESSAGE_SEND_GRACE`, `CALL_PLACE`, `CALL_ANSWER`).

| Endpoint |Auth | Purpose |
|---|---|---|
| `POST /v1/onboarding/sessions` | None | Starts onboarding for a handle and sends the OTP. The response is identical whether or not the handle exists. |
| `POST /v1/onboarding/{id}/otp/verify` | None (DPoP key) | Verifies a code. Returns an onboarding-scope token once the required handles are verified. |
| `GET /v1/onboarding/{id}` | Onboarding token | Status: state, flow, hold end time, approvals received. |
| `DELETE /v1/onboarding/{id}` | Onboarding token | Cancels the attempt and revokes the pending credential. |
| `POST /v1/devices/enrollment/options` and `/verify` | Onboarding token | As in §11.3, but `/verify` now returns `status: "PENDING"`. |
| `POST /v1/devices/link-sessions` | Onboarding token | Creates the QR payload (5-minute TTL) with the requested role. |
| `POST /v1/devices/link-sessions/{id}/approve` | Session + management assertion | `DEVICE_LINK`, `PRIMARY_TRANSFER` (primary only) or `PRIMARY_SPONSOR` (linked device). |
| `POST /v1/onboarding/{id}/recovery-attestations` | Contact's session + `RECOVERY_ATTEST` | One recovery contact's approval. |
| `POST /v1/onboarding/{id}/veto` | `ONBOARDING_VETO` assertion only; no session needed | "This wasn't me". |
| `POST /v1/account/freeze` | Any session, or OTP | Freezes the account. |
| `POST /v1/account/unfreeze` | `UNFREEZE` assertion | Lifts the freeze. |
| `POST /v1/devices/{id}/lost` | OTP or any session | Lost mode for one device. |
| `DELETE /v1/devices/{id}` | Session + `DEVICE_REVOKE` | Unchanged in purpose. |
| `POST /v1/devices/{id}/reenroll-grant` | Session + `REENROLL_GRANT` | Pre-authorized biometric change. Replaces `/reenroll`. |
| `GET /v1/sessions`, `DELETE /v1/sessions/{id}` | Session | Session list and remote sign-out. |
| `POST /v1/devices/transfer-sessions` | Session (both devices) | Opens the relayed history-transfer stream (§6.13). |

Example:

```json
// POST /v1/devices/link-sessions/{id}/approve — Response 200
{
  "credential_id": "cred_01J9NEW",
  "role": "LINKED",
  "status": "PROBATION",
  "probation_ends_at": "2025-06-02T12:00:00Z",
  "ledger_seq": 7
}
```

New error codes:

| HTTP | `code` | Meaning |
|---|---|---|
| 403 | `ONBOARDING_SCOPE` | An onboarding token was used outside onboarding endpoints |
| 403 | `CREDENTIAL_ON_HOLD` | An assertion came from a `PENDING` or `HOLD` credential |
| 403 | `PROBATION_RESTRICTED` | The operation is not allowed during probation |
| 403 | `ROLE_NOT_PERMITTED` | The credential's role cannot perform this management action |
| 409 | `ONBOARDING_VETOED` | The attempt was vetoed; new attempts are blocked for 24 hours |
| 409 | `DEVICE_LIMIT` | The role cap of §6.5 is reached |
| 423 | `ACCOUNT_FROZEN` | The account is frozen |
| 429 | `OTP_RATE_LIMITED` | OTP send or attempt limit reached |

### 6.15 DDL changes (amends §10.1)

```sql
-- credentials: roles, unified states, hold and probation timing
ALTER TABLE credentials
    ADD COLUMN role TEXT NOT NULL DEFAULT 'LINKED'
        CHECK (role IN ('PRIMARY','LINKED')),
    ADD COLUMN onboarding_flow TEXT
        CHECK (onboarding_flow IN ('FIRST','A','B','C','REENROLL')),
    ADD COLUMN hold_until       TIMESTAMPTZ,
    ADD COLUMN probation_until  TIMESTAMPTZ,
    ADD COLUMN approved_by_credential_id UUID REFERENCES credentials(id),
    ADD COLUMN attestation_strength TEXT;

ALTER TABLE credentials DROP CONSTRAINT credentials_status_check;
ALTER TABLE credentials ALTER COLUMN status SET DEFAULT 'PENDING';
ALTER TABLE credentials ADD CONSTRAINT credentials_status_check
    CHECK (status IN ('PENDING','HOLD','PROBATION','ACTIVE',
                      'FROZEN','INVALIDATED','REVOKED'));

DROP INDEX credentials_one_active_per_device;
CREATE UNIQUE INDEX credentials_one_live_per_device
    ON credentials (device_id)
    WHERE status IN ('PROBATION','ACTIVE','FROZEN');
CREATE UNIQUE INDEX credentials_one_primary_per_user
    ON credentials (user_id)
    WHERE role = 'PRIMARY' AND status IN ('PROBATION','ACTIVE','FROZEN');
-- The cap of 4 signing credentials is enforced in the Auth/Device Service
-- inside the activating transaction (SELECT ... FOR UPDATE on users).

ALTER TABLE users
    ADD COLUMN frozen_at TIMESTAMPTZ,
    ADD COLUMN strict_single_device BOOLEAN NOT NULL DEFAULT FALSE;

ALTER TABLE devices
    ADD COLUMN kind TEXT NOT NULL DEFAULT 'SIGNING'
        CHECK (kind IN ('SIGNING','COMPANION')),
    ADD COLUMN lost_at TIMESTAMPTZ;

CREATE TABLE onboarding_sessions (
    id              UUID PRIMARY KEY,
    user_id         UUID        REFERENCES users(id),   -- NULL for unknown handles
    dpop_key_thumb  BYTEA       NOT NULL,
    credential_id   UUID        REFERENCES credentials(id),
    flow            TEXT        CHECK (flow IN ('FIRST','A','B','C','REENROLL')),
    requested_role  TEXT        CHECK (requested_role IN ('PRIMARY','LINKED')),
    state           TEXT        NOT NULL DEFAULT 'OTP_PENDING'
                    CHECK (state IN ('OTP_PENDING','ENROLLING','AWAITING_APPROVAL',
                                     'HOLD','COMPLETED','VETOED','CANCELLED','EXPIRED')),
    handles_verified JSONB      NOT NULL DEFAULT '[]',
    device_model    TEXT,
    ip_prefix       INET,
    hold_until      TIMESTAMPTZ,
    vetoed_by_credential_id UUID REFERENCES credentials(id),
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at      TIMESTAMPTZ NOT NULL
);
CREATE INDEX onboarding_user_idx ON onboarding_sessions (user_id, created_at DESC);

-- OTP codes live in Redis: otp:{onboarding_id}:{handle} -> {code_hash, attempts}, TTL 300 s.

CREATE TABLE recovery_contacts (
    user_id         UUID NOT NULL REFERENCES users(id),
    contact_user_id UUID NOT NULL REFERENCES users(id),
    added_assertion_id UUID NOT NULL,      -- management assertion from the primary
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (user_id, contact_user_id)
);

CREATE TABLE recovery_attestations (
    onboarding_id   UUID NOT NULL REFERENCES onboarding_sessions(id),
    contact_user_id UUID NOT NULL REFERENCES users(id),
    assertion_id    UUID NOT NULL,         -- RECOVERY_ATTEST
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (onboarding_id, contact_user_id)
);

CREATE TABLE device_ledger (
    user_id       UUID   NOT NULL REFERENCES users(id),
    seq           BIGINT NOT NULL,
    event         TEXT   NOT NULL
                  CHECK (event IN ('ADD','PROMOTE','REVOKE','INVALIDATE','RECOVERY_RESET')),
    credential_id UUID   NOT NULL REFERENCES credentials(id),
    role          TEXT,
    prev_hash     BYTEA  NOT NULL,
    entry_hash    BYTEA  NOT NULL,
    signer_credential_id UUID REFERENCES credentials(id),  -- NULL for server-initiated REVOKE and RECOVERY_RESET
    signature     BYTEA,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (user_id, seq)
);
```

Management assertions are stored in `action_assertions` with the `mgmt_type` value in the `action_type` column. A scheduled job moves `HOLD` and `PROBATION` credentials forward when their timers end and writes the ledger entries.

### 6.16 Residual risks and open decisions

| Item | Position |
|---|---|
| **QR relay phishing in flow A** | The owner can be tricked into approving an attacker's device. Probation prevents entrenchment, and the owner can revoke. Accepted, with user education. |
| **Patient attacker in flow C** | An attacker who controls every handle, and whose victim has no working device to veto with, completes recovery after the hold. Recovery contacts raise the cost. This remains the weakest path (§16.1 item 3). |
| **Colluding recovery contacts** | Three contacts can only shorten the hold from 7 days to 72 hours. They cannot skip it. |
| **Hold length versus lockout pain** | 24 hours, 72 hours and 7 days are starting values, to be tuned from beta data on veto timing. |
| **Strict mode uptake** | Users who choose it accept slower recovery. The setting should be revisited if support load is high. |
| **OTP cost** | The SMS estimate depends on the email-verified share of accounts. Measure in Phase 2. |
| **Cross-references to update** | T7 (hold values), §4.7, §10.1, §11.3, §12.1, §14.1 (device cap of 4) and §17.12 (expiry notice at reset). |

## 7. Interaction with End-to-End Encryption

### 7.1 Key roles

| Key | Storage | Biometric-gated | Purpose |
|---|---|---|---|
| Action Signing Key (ASK) | StrongBox, TEE or Secure Enclave | Yes, on every use | Signs Action Assertions |
| Signal identity key and prekeys | OS keystore | No | PQXDH/X3DH and Double Ratchet for 1:1 chats |
| MLS signature key (leaf) | OS keystore | No | MLS handshake and framing, background commits |

The E2EE keys must work without the user present, to receive messages, ratchet and process commits. They therefore cannot carry the biometric guarantee. The ASK carries it and is cross-bound to the E2EE keys at enrollment (§6.2 step 5) and in the device ledger.

### 7.2 Sealed Content and Key Capsules

There are three problems to solve:
- The server cannot read plaintext but must verify payload binding.
- A 1:1 message fans out to several devices as different ratchet ciphertexts, yet one biometric must cover all of them.
- A cancelled prompt should not burn ratchet state.

The solution is a two-layer envelope used identically for Signal and MLS:

```text
P        = padded plaintext (text, or media pointers + media keys + SHA-256 of each encrypted blob)
K_c, r   = random 32-byte content key and commitment opening
commit   = HMAC-SHA256(r, P)
C        = ver || commit || iv || AEAD(K_c, iv, P || r, aad = commit || conversation_id || sender_credential_id)
                                                        ← "Sealed Content"
content_hash = SHA-256(C)                               ← goes into the Action Assertion
capsule  = { K_c, content_hash }                        ← "Key Capsule", sent via Double Ratchet or MLS
```

Send order:

1. Build `C` and compute `content_hash`.
2. Show the biometric prompt. The ASK signs the Action Assertion with `action_type = MESSAGE_SEND`, `target_id = conversation_id`, plus `content_hash`, `nonce`, `timestamp` and the challenge.
3. Only after a successful signature, encrypt the Key Capsule to the recipients:
   - **1:1 (Signal protocol):** one Double Ratchet message per recipient device and per own sibling device.
   - **Groups (MLS):** one MLS `PrivateMessage` application message for the current epoch.
4. Submit `{C, action_assertion, capsules[]}`.

**Server side.** The Messaging service passes the envelope to BAV. BAV verifies:
- the signature;
- that the credential is ACTIVE;
- the counter;
- challenge and nonce freshness;
- that `SHA-256(C)` equals `content_hash`;
- that `target_id` matches the routed conversation and the sender is a member.

The server learns nothing beyond what any E2EE relay already sees: sender, conversation, size and time. It stores and forwards `C`, the capsules and the Action Assertion together.

**Properties:**
- **One signature covers every recipient**, because all recipients receive the same `C`.
- **Cancelled prompts cost nothing.** No ratchet or MLS generation is consumed before the signature exists.
- **Plaintext binding.** `commit` is inside `C`, so the signature transitively commits to the plaintext even though the AEAD is not key-committing. The sender cannot show different plaintexts to different recipients under one assertion. A recipient can prove an abuse report by revealing `P` and `r`.
- **Media and voice notes.** Blobs are encrypted on the client and uploaded ungated, and are invisible until referenced. Their keys and hashes sit inside `P`, so the biometric signature covers them.
- **Message reactions.** These are ordinary `MESSAGE_SEND` messages whose plaintext references the target message, and use the same sealing envelope, with the capsule sent over the conversation's existing ratchet or MLS group.
- **Offline outbox.** Queued messages are sealed at compose time. Their capsules are encrypted only after the batch signature on reconnect.

**Scope.** This envelope applies to every conversation; since Revision 3 Pulse has no plaintext user content.

### 7.3 Recipient-side verification

The server's BAV check protects the platform, but recipients do not rely on it. Each receiving client verifies independently before rendering a message:

1. Decrypt the Key Capsule, then check that `SHA-256(C)` equals the capsule's `content_hash` and the `content_hash` in the Action Assertion.
2. Decrypt `C` and check that `commit = HMAC-SHA256(r, P)`.
3. Verify the Action Assertion signature against the sender's ASK public key from the sender's device ledger (§6.3). The credential must have been ACTIVE at the assertion timestamp.
4. Check that `target_id` is this conversation.
5. Check that the capsule arrived on the Signal session or MLS leaf whose identity key is cross-bound to that same credential (§6.2 step 5).

A message that fails any check is dropped and reported, and is never shown as unverified. Three consequences follow:

- **A compromised server or BAV cannot forge messages.** It has no ASK, and it cannot add a ghost credential without breaking the ledger chain.
- **Stolen E2EE keys allow reading but not writing.** Malware that extracts the non-gated Signal or MLS keys can decrypt until the next ratchet heal or key update. It cannot send as the user, because recipients reject any capsule without a valid assertion.
- **Biometric attestation is not end-to-end.** Recipients check the signature and the ledger. They trust BAV, and later the key-transparency log, for the claim that the key is hardware-backed and biometric-gated.

### 7.4 Retries, epochs and background protocol traffic

- **Capsule re-delivery needs no new biometric.** The assertion covers `C`, not the capsules. The client re-encrypts the same capsule and references the already-accepted `assertion_id` in three cases:
  - an MLS epoch advances between signing and submission;
  - a Signal session is reset;
  - a recipient adds a device mid-flight.

  The server accepts additional capsules only for an accepted assertion and only for current conversation members. Recipients de-duplicate on the assertion nonce.
- **Protocol maintenance is ungated.** These are not authored content and must run in the background:
  - prekey uploads;
  - ratchet steps;
  - MLS key updates;
  - commits that process a device-ledger change.
- **User-initiated group changes** (add or remove a member, rename) require a biometric-signed management assertion, as device linking does (§6.4). The MLS commit carries its reference, and members reject membership commits without one.

### 7.5 Trade-offs accepted

| Property | Effect | Position |
|---|---|---|
| Deniability | Signal-style deniability is lost. An ASK signature plus a revealed `P` and `r` is a transferable proof of authorship. | Accepted, since non-repudiable authorship is the purpose of the product. It must be disclosed to users in plain language. |
| Sender anonymity | Sealed-sender delivery is impossible, because the server must identify the credential to verify the assertion. | Accepted. |
| Metadata | The server stores one signed record per write (credential, conversation, time, opaque hash). This is more durable than a typical relay's metadata. | Assertion retention is a privacy decision for the data-retention section. The cryptography does not need the server to keep them after delivery, because recipients hold their own copies. |
| Forward secrecy | `K_c` is unique per message and travels only inside the ratchet or MLS, so confidentiality has the same forward secrecy as the underlying protocol. The server deletes `C` after delivery to all devices or at queue expiry. | Preserved. |
| Backups | Encrypted backups store `P`, `r`, `C`'s header and the assertion, so restored history can be re-verified against the ledger. History from before a `RECOVERY_RESET` verifies against the old chain segment. | Preserved. |

## 8. System Architecture

### 8.1 Architectural principles

1. **The biometric check is a server-side write precondition, not a UI feature.** No code path can persist a `MESSAGE_SEND`, `MESSAGE_SEND_GRACE`, `CALL_PLACE` or `CALL_ANSWER` without a verified, single-use Action Assertion. This is enforced at three independent layers:
   - **Edge:** the API Gateway and WebSocket Gateway reject any intent-write request that lacks an Action Assertion envelope, before it reaches a domain service.
   - **Domain service:** the owning service recomputes the canonical payload hash from the request it is about to execute. It then calls the Biometric Attestation Verifier (BAV) with `VerifyAndConsume`. The client's claimed hash is never trusted.
   - **Storage:** every intent-bearing row has a non-null `assertion_id`. The domain services' database roles have no `UPDATE` rights on content columns outside the assertion-carrying stored procedures and prepared statements.
2. **BAV is the only component that says "yes".** It is small, stateless apart from its stores, written in a memory-safe language, and deployed in its own namespace and account. It fails closed: if BAV or the challenge store is unavailable, writes are rejected and reads continue.
3. **The server is untrusted for content and for authorship.** Message content is end-to-end encrypted. Action Assertions are forwarded to recipients so clients can verify authorship themselves; a compromised server cannot forge a message that carries a valid assertion.
4. **Reads and writes are separated.** Reads (conversation lists, contacts, queue sync) never touch BAV. Only the write path pays the verification cost, which is one P-256 signature verification and two store round-trips.

### 8.2 High-level diagram

```mermaid
flowchart TB
    subgraph Clients
        IOS["iOS app<br/>Secure Enclave + LocalAuthentication"]
        AND["Android app<br/>StrongBox/TEE + BiometricPrompt"]
        WEB["Web app<br/>WebAuthn, UV required"]
    end

    subgraph Edge
        CDN["CDN / WAF / DDoS"]
        APIGW["API Gateway<br/>Envoy: TLS, session authN, rate limits,<br/>assertion-presence check"]
        WSGW["WebSocket Gateway<br/>persistent connections, presence"]
    end

    subgraph Trust["Trust plane (isolated account)"]
        AUTH["Auth / Device Service"]
        BAV["Biometric Attestation Verifier (BAV)"]
        KMS["KMS / HSM"]
    end

    subgraph Domain["Domain services"]
        MSG["Messaging Service"]
        KEYS["E2EE Key Directory<br/>prekeys, MLS KeyPackages"]
        CONTACTS["Contacts Service"]
        REL["Relationship Service"]
        MEDIA["Media Service"]
        NOTIF["Notification Service"]
        ABUSE["Abuse / Risk Service"]
    end

    subgraph Data["Data plane"]
        PG[("PostgreSQL<br/>users, devices, credentials,<br/>contacts, blocks")]
        SCY[("ScyllaDB<br/>message queue,<br/>action_assertions")]
        REDIS[("Redis Cluster<br/>challenges, presence,<br/>rate limits")]
        KAFKA{{"Kafka"}}
        S3[("S3 object storage")]
        AUDIT[("Audit archive<br/>S3 Object Lock + ClickHouse")]
    end

    PUSH["APNs / FCM / Web Push"]

    IOS --> CDN
    AND --> CDN
    WEB --> CDN
    CDN --> APIGW
    CDN --> WSGW
    CDN -. media GET .-> S3

    APIGW --> AUTH
    APIGW --> CONTACTS
    APIGW --> REL
    APIGW --> MEDIA
    APIGW --> KEYS
    WSGW --> MSG

    MSG -- VerifyAndConsume --> BAV
    AUTH -- IssueChallenge --> BAV
    BAV --> REDIS
    BAV --> SCY
    BAV --> PG
    AUTH --> PG
    AUTH --> KMS
    BAV --> KMS

    MSG --> SCY
    MSG --> REDIS
    CONTACTS --> PG
    REL --> PG
    MEDIA --> S3
    KEYS --> PG

    MSG --> KAFKA
    BAV --> KAFKA
    REL --> KAFKA
    KAFKA --> NOTIF
    KAFKA --> ABUSE
    KAFKA --> AUDIT
    NOTIF --> PUSH
    NOTIF --> WSGW
    ABUSE -. risk signals .-> BAV
```

### 8.3 Service responsibilities

| Service | Responsibilities | Owns | Notes |
|---|---|---|---|
| **API Gateway** (Envoy) | TLS termination; session-token validation; per-user, per-device and per-IP rate limits; request size limits; routing. Rejects intent-write routes that lack an `Action-Assertion` envelope. | Nothing | The presence check is a cheap pre-filter only. Cryptographic verification happens in BAV. |
| **WebSocket Gateway** | Holds 1–2 M connections per node; authenticates the socket with the session token; multiplexes message send, delivery, receipts, typing and presence frames. | Connection registry (Redis) | Stateless for content. A `MESSAGE_SEND` frame without an assertion envelope is dropped with an error frame. |
| **Auth / Device Service** | Account sign-up and login; device registration; credential enrollment (WebAuthn registration, Android Key Attestation, Apple App Attest); credential revocation; lost-device recovery; session issuance. Exposes `POST /v1/actions/challenge` and delegates to BAV. | `users`, `devices`, `credentials` | A session token proves "this device is logged in". It never authorizes an intent write. |
| **Biometric Attestation Verifier (BAV)** | Issues single-use challenges. Verifies Action Assertions: signature against the enrolled public key, UV flag, signature counter where available, nonce freshness, expiry, credential status, and payload binding against the hash recomputed by the caller. Atomically consumes the challenge, writes the `action_assertions` record, and emits an audit event. Also verifies attestation chains at enrollment. | `action_challenges` (Redis), `action_assertions` (ScyllaDB) | Internal gRPC only, with mTLS and an allowlist of caller identities. It has no public route. p99 target is under 15 ms. |
| **Messaging Service** | Accepts encrypted envelopes; recomputes the ciphertext hash; calls BAV; persists; fans out to recipient devices via the WebSocket Gateway or push. Handles delivery and read receipts, typing indicators and the offline queue. | `conversations`, `conversation_members`, `messages` | It never sees plaintext. It stores the compact Action Assertion next to the ciphertext and forwards it so recipients can verify the "biometrically verified" badge locally. Receipts and typing indicators are not intent writes and need no assertion. |
| **E2EE Key Directory** | Stores identity keys, signed prekeys and one-time prekeys (Signal) and MLS KeyPackages; key-transparency log. | Key bundles | Each device's E2EE identity key is cross-signed by its biometric-bound credential at enrollment. This links the two key hierarchies. |
| **Contacts Service** (Revision 3) | Owner-only contact list CRUD, imports and exact-match discovery (§10.5a, §11.6a). | `contacts` | Session only; never notifies the contact; respects blocks. |
| **Relationship Service** | Blocks, chat requests (message-request acceptance) and group membership; answers "may A message or call B?". | `blocks`, conversation acceptance flags | Domain services consult it for authorization before they call BAV. |
| ~~Feed Service~~ | Removed in Revision 3 (social feed dropped). | | |
| **Media Service** | Pre-signed upload URLs; opaque encrypted blobs for E2EE media only (there is no public media). | Media metadata, S3 | Media is uploaded first. Its SHA-256 is included in the `content_hash` of the action that references it, so the biometric signature covers the media. |
| **Notification Service** | Consumes events; applies preferences and collapsing; delivers via APNs, FCM, Web Push or in-app socket. | Notification inbox | E2EE message pushes carry only a wake-up; the client fetches and decrypts. |
| **Abuse / Risk Service** | Spam and automation detection (velocity, graph anomalies, device reputation). Feeds a risk score to BAV, which can refuse challenge issuance or require re-attestation. | Risk features | Biometric proof shows that a human approved the action. It does not show that the action is benign. |
| **Audit pipeline** | Kafka → S3 Object Lock (WORM, hash-chained batches) → ClickHouse for investigation queries. | Audit archive | Stores assertion metadata and hashes only. It holds no content and no biometric data. |

### 8.4 Write-path contract

Every intent-write handler follows this sequence:

1. Authenticate the session and authorize the action through the graph, membership and block checks.
2. Canonicalize the request and compute `content_hash`. For messages this is the hash of the ciphertext envelope.
3. Call `BAV.VerifyAndConsume(assertion, expected = {user_id, device_id, action_type, target_id, content_hash})`.
4. On `OK`, persist the row with the returned `assertion_id`, using it as the idempotency key.
5. Publish the event to Kafka.

BAV's audit record is written in step 3, before the domain row exists. If step 4 fails, the challenge is already burned. The client must obtain a new challenge and prompt the user again. This is deliberate: an assertion can never be replayed, even by Pulse's own retry logic. Client retries of the same request are safe because `assertion_id` is unique on the domain row. A duplicate call returns the original result.

---

## 9. Technology Stack

| Layer | Choice | Why |
|---|---|---|
| **Mobile clients** | **Native: Swift/SwiftUI for iOS, Kotlin/Compose for Android.** React Native is not used. | The product's core depends on platform security APIs: Secure Enclave access-control flags (`biometryCurrentSet`), `setUserAuthenticationRequired` with StrongBox, key attestation and App Attest. Bridged wrappers lag behind these APIs, hide error semantics, and add a JavaScript runtime as attack surface between the prompt and the signature. |
| **Shared client core** | **Rust** crate exposed through UniFFI (iOS, Android) and WASM (web). It contains canonical payload encoding, hashing, libsignal, OpenMLS and assertion verification for the badge. | One implementation of canonicalization on all platforms removes signature mismatches. The same crate is linked into BAV. |
| **Web client** | TypeScript, React, WebAuthn (`userVerification: "required"`), device-bound platform authenticators. | WebAuthn is the only viable biometric-bound key API on the web. |
| **Edge** | Cloudflare or CloudFront with WAF; **Envoy** as API Gateway. | Mature rate-limit and ext-authz filters; gRPC-native. |
| **Backend services** | **Go** for the Gateway glue, Auth, Messaging, Contacts, Relationship, Call, Media and Notification services. | Good concurrency for I/O-bound services, a large hiring pool, and fast builds. |
| **BAV** | **Rust** (tonic gRPC, `p256`/`ring`, `webauthn-rs`, an X.509 attestation parser). | BAV parses attacker-controlled CBOR, ASN.1 and X.509 on the most security-critical path, so memory safety is a requirement there. It also shares the canonicalization crate with clients. |
| **WebSocket Gateway** | Go (`epoll`-based, e.g. `gobwas/ws`), protobuf frames. | About 1 M or more connections per node with a small memory footprint per connection. |
| **Internal RPC** | gRPC and protobuf, mTLS with SPIFFE identities (Istio ambient or Linkerd). | Strong service identity lets BAV restrict its callers by allowlist. |
| **External API** | REST/JSON over HTTPS for account, device, contacts and call endpoints; WebSocket with protobuf for messaging. | REST is simple to cache and debug. Binary frames suit ciphertext. |
| **Relational store** | **PostgreSQL 16**, Patroni HA, partitioned by hash on `user_id`. Move to Citus when a single primary is exhausted. | Users, credentials, contacts and blocks need transactions, constraints and foreign keys. The `assertion_id NOT NULL` invariant lives here. |
| **Wide-column store** | **ScyllaDB** | Message queues and assertions are append-heavy, partition-keyed and very large. Scylla provides predictable p99 latency without JVM garbage-collection tuning. Lightweight transactions give the uniqueness guarantee on challenge consumption. |
| **Cache / ephemeral** | **Redis Cluster** 7 | Challenges (TTL 60 s, atomic `GETDEL`), presence, typing, rate-limit counters, grace chain state. |
| **Event bus** | **Kafka** (KRaft) | Durable fan-out to Notification, Abuse and Audit; replay for rebuilds. |
| **Blob storage** | S3 and CDN; S3 Object Lock for audit. | Standard choice. WORM storage gives a tamper-evident audit trail. |
| **Search** | None server-side. Contact discovery is exact-match only (§11.6a). | E2EE content is never indexed server-side. |
| **Analytics / audit query** | ClickHouse | Fast investigation queries over billions of assertion records. |
| **Secrets and keys** | Cloud KMS backed by HSM. BAV's receipt-signing key and the attestation root pins are stored there. | Limits the damage if a single service is compromised. |
| **Platform attestation** | Android Key Attestation and Play Integrity; Apple App Attest and DeviceCheck; WebAuthn attestation with FIDO MDS. | Shows that the key is hardware-backed and that the app binary is genuine. |
| **Orchestration and observability** | Kubernetes across 3 or more availability zones, Argo CD, OpenTelemetry, Prometheus/Grafana, Loki. | BAV runs in a dedicated node pool and cloud account with separate on-call and access control. |

**Rejected alternatives**

- **React Native or Flutter:** rejected for the reasons in the table above.
- **Cassandra:** Scylla is preferred for operational simplicity at equal scale.
- **MongoDB or DynamoDB for everything:** these lose the relational invariants this design relies on.
- **Server-side face-matching infrastructure:** not part of the default architecture. Raw biometrics never reach Pulse servers.

---

## 10. Data Model

**Conventions**

- IDs are UUIDv7 (time-ordered) unless noted.
- Hashes are raw SHA-256 (`BYTEA` or `blob`, 32 bytes).
- All timestamps are UTC.
- Relational tables use PostgreSQL DDL. High-volume tables (`action_assertions`, message queue tables) use ScyllaDB CQL.
- Cross-store references such as `assertion_id` are enforced by the write-path contract in §8.4, not by foreign keys.

### 10.1 Identity, devices and credentials (PostgreSQL)

```sql
CREATE TABLE users (
    id              UUID PRIMARY KEY,
    handle          CITEXT      NOT NULL UNIQUE,
    display_name    TEXT        NOT NULL,
    phone_e164      TEXT        UNIQUE,
    email           CITEXT      UNIQUE,
    avatar_media_id UUID,
    bio             TEXT,
    status          TEXT        NOT NULL DEFAULT 'ACTIVE'
                    CHECK (status IN ('ACTIVE','LOCKED','RECOVERY','SUSPENDED','DELETED')),
    region          TEXT        NOT NULL,            -- data-residency shard
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    deleted_at      TIMESTAMPTZ
);

CREATE TABLE devices (
    id                  UUID PRIMARY KEY,
    user_id             UUID        NOT NULL REFERENCES users(id),
    platform            TEXT        NOT NULL CHECK (platform IN ('IOS','ANDROID','WEB')),
    model               TEXT,
    os_version          TEXT,
    app_version         TEXT,
    app_attest_status   TEXT        NOT NULL DEFAULT 'UNVERIFIED'
                        CHECK (app_attest_status IN ('VERIFIED','UNVERIFIED','FAILED')),
    e2ee_identity_key   BYTEA       NOT NULL,        -- Signal/MLS identity public key
    e2ee_key_cross_sig  BYTEA       NOT NULL,        -- identity key signed by the biometric credential
    push_token          TEXT,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_seen_at        TIMESTAMPTZ,
    revoked_at          TIMESTAMPTZ
);
CREATE INDEX devices_user_idx ON devices (user_id) WHERE revoked_at IS NULL;

-- One biometric-bound, hardware-backed signing key per device (rotations create new rows).
CREATE TABLE credentials (
    id                   UUID PRIMARY KEY,
    user_id              UUID        NOT NULL REFERENCES users(id),
    device_id            UUID        NOT NULL REFERENCES devices(id),
    kind                 TEXT        NOT NULL
                         CHECK (kind IN ('WEBAUTHN','ANDROID_KEYSTORE','IOS_SECURE_ENCLAVE')),
    webauthn_cred_id     BYTEA       UNIQUE,          -- NULL for native keys
    public_key_cose      BYTEA       NOT NULL,
    alg                  INT         NOT NULL DEFAULT -7,   -- ES256
    key_security_level   TEXT        NOT NULL
                         CHECK (key_security_level IN ('STRONGBOX','TEE','SECURE_ENCLAVE','PLATFORM_AUTHENTICATOR')),
    biometric_bound      BOOLEAN     NOT NULL,        -- key invalidated on biometric set change
    aaguid               UUID,
    attestation_format   TEXT        NOT NULL,        -- 'android-key','apple-appattest','packed',...
    attestation_verified BOOLEAN     NOT NULL,
    attestation_blob     BYTEA,                       -- retained for re-verification
    backup_eligible      BOOLEAN     NOT NULL DEFAULT FALSE, -- synced passkeys are refused for action signing
    sign_count           BIGINT      NOT NULL DEFAULT 0,     -- WebAuthn only; native keys rely on nonces
    status               TEXT        NOT NULL DEFAULT 'ACTIVE'
                         CHECK (status IN ('ACTIVE','REVOKED','INVALIDATED','QUARANTINED')),
    revoke_reason        TEXT,
    created_at           TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_used_at         TIMESTAMPTZ,
    revoked_at           TIMESTAMPTZ,
    CHECK (attestation_verified AND NOT backup_eligible)  -- no unattested or syncable keys
);
CREATE UNIQUE INDEX credentials_one_active_per_device
    ON credentials (device_id) WHERE status = 'ACTIVE';
CREATE INDEX credentials_user_idx ON credentials (user_id);
```

New credentials enter `QUARANTINED` for a cooling-off period after recovery flows. BAV refuses assertions from any status other than `ACTIVE`.

### 10.2 Challenges and Action Assertions

`action_challenges` is the logical schema. Physically it is a Redis hash at `chal:{challenge_id}` with a 60 s TTL, consumed with an atomic `GETDEL`. A challenge that Redis loses can only cause a rejected write. It cannot cause an accepted replay, because consumption is also recorded durably in `consumed_challenges` below.

```sql
-- Logical schema; authoritative copy is in Redis (TTL = expires_at).
CREATE TABLE action_challenges (
    challenge_id   UUID PRIMARY KEY,
    user_id        UUID        NOT NULL,
    device_id      UUID        NOT NULL,
    credential_id  UUID        NOT NULL,
    action_type    TEXT        NOT NULL CHECK (action_type IN
                   ('MESSAGE_SEND','CALL_PLACE','CALL_ANSWER')),  -- or a management type
    nonce          BYTEA       NOT NULL CHECK (octet_length(nonce) = 32),  -- CSPRNG
    session_id     UUID        NOT NULL,      -- must match the session presenting the assertion
    issued_at      TIMESTAMPTZ NOT NULL,
    expires_at     TIMESTAMPTZ NOT NULL,      -- issued_at + 60 s
    consumed_at    TIMESTAMPTZ
);
```

```sql
-- ScyllaDB (CQL). Append-only evidence that a biometric-verified signature authorized each write.
CREATE TABLE action_assertions (
    user_id          uuid,
    day              date,            -- partition bucket
    assertion_id     timeuuid,
    device_id        uuid,
    credential_id    uuid,
    challenge_id     uuid,
    action_type      text,            -- MESSAGE_SEND | CALL_PLACE | CALL_ANSWER | management type
    target_id        text,            -- conversation_id / call_id
    content_hash     blob,            -- SHA-256 of canonical content (ciphertext for messages)
    payload_hash     blob,            -- SHA-256 of the canonical action payload that was signed
    client_ts        timestamp,
    signature        blob,
    authenticator_data blob,          -- WebAuthn authData, or the native equivalent
    client_data_json blob,            -- WebAuthn only
    uv_verified      boolean,         -- always true for accepted rows
    sign_count       bigint,
    verified_at      timestamp,
    bav_receipt_sig  blob,            -- BAV's KMS signature over the row (tamper evidence)
    resource_id      text,            -- id of the row created or modified (back-filled by the domain service)
    PRIMARY KEY ((user_id, day), assertion_id)
) WITH CLUSTERING ORDER BY (assertion_id DESC)
  AND default_time_to_live = 34128000;   -- 13 months; long-term copy in the WORM archive

-- Point lookup by assertion_id (badge verification, idempotency, dispute handling).
CREATE TABLE action_assertions_by_id (
    assertion_id timeuuid PRIMARY KEY,
    user_id      uuid,
    day          date
);

-- Durable single-use guarantee: INSERT ... IF NOT EXISTS (LWT) during VerifyAndConsume.
CREATE TABLE consumed_challenges (
    challenge_id uuid PRIMARY KEY,
    assertion_id timeuuid,
    consumed_at  timestamp
) WITH default_time_to_live = 86400;
```

BAV does not store rejected assertions in ScyllaDB. Rejections go only to the Kafka audit stream and the Abuse / Risk Service. This prevents an attacker from inflating storage with junk.

### 10.3 Messaging

> **Revision 2:** superseded by §17.12 (store-and-forward messaging tables). The DDL below is kept for reference only.

```sql
-- PostgreSQL
CREATE TABLE conversations (
    id              UUID PRIMARY KEY,
    kind            TEXT        NOT NULL CHECK (kind IN ('DIRECT','GROUP')),
    e2ee_protocol   TEXT        NOT NULL CHECK (e2ee_protocol IN ('SIGNAL_DR','MLS')),
    direct_key      TEXT        UNIQUE,     -- 'lowUserId:highUserId' for DIRECT; dedupes 1:1 chats
    title_enc       BYTEA,                  -- group title, encrypted to members
    mls_epoch       BIGINT,
    created_by      UUID        NOT NULL REFERENCES users(id),
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_message_at TIMESTAMPTZ
);

CREATE TABLE conversation_members (
    conversation_id   UUID        NOT NULL REFERENCES conversations(id),
    user_id           UUID        NOT NULL REFERENCES users(id),
    role              TEXT        NOT NULL DEFAULT 'MEMBER'
                      CHECK (role IN ('OWNER','ADMIN','MEMBER')),
    joined_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
    left_at           TIMESTAMPTZ,
    last_read_msg_id  UUID,                 -- read receipts (not an intent write, no assertion)
    muted_until       TIMESTAMPTZ,
    PRIMARY KEY (conversation_id, user_id)
);
CREATE INDEX conversation_members_user_idx
    ON conversation_members (user_id) WHERE left_at IS NULL;
```

```sql
-- ScyllaDB (CQL)
CREATE TABLE messages (
    conversation_id  uuid,
    bucket           int,             -- floor(days since epoch / 7); bounds partition size
    message_id       timeuuid,
    sender_user_id   uuid,
    sender_device_id uuid,
    assertion_id     timeuuid,        -- required; writes without it are rejected by the service
    ciphertext       blob,            -- E2EE envelope; server cannot decrypt
    content_hash     blob,            -- SHA-256(ciphertext envelope) == action_assertions.content_hash
    assertion_envelope blob,          -- compact Action Assertion forwarded to recipients for the badge
    media_refs       list<text>,      -- opaque encrypted blob keys
    kind             text,            -- TEXT | MEDIA | VOICE | SYSTEM (advisory metadata supplied by the client)
    server_ts        timestamp,
    deleted_at       timestamp,
    PRIMARY KEY ((conversation_id, bucket), message_id)
) WITH CLUSTERING ORDER BY (message_id DESC);

-- Per-device offline delivery queue; rows are deleted on ack.
CREATE TABLE device_inbox (
    device_id       uuid,
    message_id      timeuuid,
    conversation_id uuid,
    bucket          int,
    PRIMARY KEY ((device_id), message_id)
) WITH default_time_to_live = 2592000;   -- 30 days
```

### 10.4 Social content

Removed in Revision 3 (social feed dropped).

### 10.5 Social graph (PostgreSQL)

Removed in Revision 3 (social feed dropped).

### 10.5a Contacts (PostgreSQL, Revision 3)

A contact is a private, owner-only address-book entry. It is **not** a relationship: no row is written for, shown to or notified to the contact. Only the owner's sessions can read or write the owner's rows.

```sql
CREATE TABLE contacts (
    id               UUID        PRIMARY KEY,               -- UUIDv7; ctc_… on the wire
    owner_user_id    UUID        NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    display_name     TEXT        NOT NULL CHECK (char_length(display_name) BETWEEN 1 AND 100),
    phone_e164       TEXT        CHECK (phone_e164 ~ '^\+[1-9][0-9]{6,14}$'),
    username         TEXT        CHECK (username ~ '^[a-z0-9_]{3,32}$'),   -- without '@'
    note             TEXT        CHECK (char_length(note) <= 500),
    linked_user_id   UUID        REFERENCES users(id) ON DELETE SET NULL, -- set only by discovery or "save from chat"
    source           TEXT        NOT NULL CHECK (source IN ('MANUAL','CHAT','PICKER','VCF','CSV')),
    version          INTEGER     NOT NULL DEFAULT 1,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    CHECK (phone_e164 IS NOT NULL OR username IS NOT NULL)
);
CREATE UNIQUE INDEX contacts_owner_phone ON contacts (owner_user_id, phone_e164) WHERE phone_e164 IS NOT NULL;
CREATE UNIQUE INDEX contacts_owner_username ON contacts (owner_user_id, username) WHERE username IS NOT NULL;
CREATE INDEX contacts_owner ON contacts (owner_user_id, display_name);

-- Blocks survive Revision 3 unchanged in meaning (they are not contacts).
CREATE TABLE blocks (
    blocker_id  UUID        NOT NULL REFERENCES users(id),
    blocked_id  UUID        NOT NULL REFERENCES users(id),
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (blocker_id, blocked_id),
    CHECK (blocker_id <> blocked_id)
);
```

Rules:

- At most 5,000 contacts per account. Phone numbers are normalized to E.164 by the client and re-validated by the server; invalid rows in an import are reported, not stored.
- `linked_user_id` is never accepted from the client as-is. The server sets it from an exact discovery match (§11.6a) or from the peer of a conversation the owner is a member of ("save from chat"), and clears it when the matched handle changes owner or a block exists in either direction.
- Contact rows are user content: exported by data-subject access requests, deleted with the account, excluded from logs and analytics, and never used for ranking or suggestions to anyone else.
- Contact edits are session-only (no Action Assertion). A contact grants no authority: messaging and calling are still gated per action, and blocks still apply.
- Discovery rate-limit counters live in Redis (`disc:{user_id}:min`, `disc:{user_id}:day`).

### 10.6 Invariants enforced by the model

| Invariant | Mechanism |
|---|---|
| No intent write without an assertion | `assertion_id NOT NULL` on `queued_messages`, `message_assertions`, `calls`, `call_participants`, `call_modifications` and `grace_policies`. Rows are written only through service code paths that require a BAV `OK`. Database roles for other services have no write grants on these tables. |
| One assertion authorizes exactly one action (or one explicit batch) | `UNIQUE (assertion_id)` on relational rows; LWT on `consumed_challenges`; Redis `GETDEL`. |
| The assertion covers the exact content stored | `content_hash` is stored on the row and in `action_assertions`. A nightly reconciliation job recomputes and compares samples. |
| Only hardware-backed, attested, non-syncable keys can sign | `CHECK` on `credentials`; BAV rejects credentials whose status is not `ACTIVE`. |
| One active signing key per device | Partial unique index `credentials_one_active_per_device`. |
| Evidence is tamper-evident | `bav_receipt_sig` per row, plus hash-chained WORM batches in the audit archive. |

## 11. API Design

### 11.1 Conventions

| Aspect | Rule |
|---|---|
| Base URL | `https://api.pulse.example/v1` (REST/JSON). Real-time traffic uses `wss://rt.pulse.example/v1/ws` with frames that mirror the REST bodies. |
| Session auth | `Authorization: Bearer <access_token>` (short-lived, device-bound). A session token **alone never authorizes a write of user intent**; it only authorizes reads and requests for challenges. |
| Action authorization | Every `MESSAGE_SEND`, `CALL_PLACE` and `CALL_ANSWER` request carries an `action_assertion` object in the body. The gateway rejects requests without one (`428`) before they reach a domain service. |
| Canonicalization | The signed payload is serialized with RFC 8785 (JSON Canonicalization Scheme). `action_hash = SHA-256(JCS(signed_payload))`. |
| Encoding | Binary values are base64url without padding. Hashes are prefixed with the algorithm, e.g. `sha256:…`. |
| Errors | RFC 9457 `application/problem+json` with a stable `code` field. |
| Idempotency | The one-time challenge is the idempotency key. A byte-identical retry of an accepted request returns the original result; anything else that reuses the challenge is a replay. |

### 11.2 The Action Assertion wire format

```json
{
  "version": 1,
  "format": "pulse-native-v1",
  "credential_id": "cred_01HZX4T9M2Q8",
  "challenge_id": "chl_01J2F6K3ZV7P",
  "signed_payload": {
    "v": 1,
    "user_id": "usr_8f3a21",
    "credential_id": "cred_01HZX4T9M2Q8",
    "action_type": "MESSAGE_SEND",
    "target_id": "cnv_01J2A9W4",
    "content_hash": "sha256:9f2b6c0e…",
    "nonce": "q83vEjRWeJAbzev_3q2-7w",
    "client_ts": "2025-06-01T12:00:03.412Z",
    "counter": 4182
  },
  "signature": "MEUCIQDx…"
}
```

There are two formats:

| `format` | Used by | What is signed | How user verification (UV) is established |
|---|---|---|---|
| `pulse-native-v1` | iOS (Secure Enclave), Android (Keystore/StrongBox) | ECDSA P-256 over `"PULSE-AA-v1" ‖ 0x00 ‖ action_hash` | Guaranteed by the key's access policy (biometric required on every use, invalidated on biometric set change). The BAV verified this policy at enrollment through hardware key attestation where the platform offers it. `counter` is a monotonic value inside the signed payload. |
| `webauthn` | Web and FIDO2 authenticators | Standard WebAuthn assertion with `clientDataJSON.challenge = base64url(action_hash)`. Extra fields: `authenticator_data`, `client_data_json`. | The `UV` flag in `authenticatorData` must be 1. `rpIdHash` and `origin` are checked. `signCount` is checked when non-zero. |

`target_id` and `content_hash` are defined per action type. The server recomputes them from the request body and never trusts the client's values.

| Action type | Endpoint | `target_id` | `content_hash` input |
|---|---|---|---|
| `MESSAGE_SEND` | `POST /v1/messages` | `conversation_id` | Raw bytes of the E2E `ciphertext` (the server never sees plaintext) |
| `CALL_PLACE` | `POST /v1/calls` | `conversation_id` | §18.3 (`JCS({call_id, kind, media, offer_hash, …})`) |
| `CALL_ANSWER` | `POST /v1/calls/{id}/answer` | `call_id` | §18.3 (`JCS({call_id, place_action_hash, media, answer_hash, …})`) |

**BAV verification order** (fail fast, cheapest checks first):

1. Schema and version are valid.
2. The credential exists, is active, and belongs to the session's user.
3. The challenge is atomically consumed (Redis `GETDEL`) and is bound to the same user, credential and action type.
4. `nonce` equals the issued challenge.
5. `client_ts` is within ±120 s of server time.
6. The recomputed `target_id` and `content_hash` equal the signed values.
7. The signature is valid.
8. UV is established (flag or key policy).
9. `counter` is greater than the last seen value.
10. The assertion is written to `action_assertions`, and the write is then handed to the domain service.

### 11.3 Device enrollment

**`POST /v1/devices/enrollment/options`**

```json
// Request
{ "platform": "android", "device_name": "Pixel 9", "app_version": "1.4.0" }

// Response 200
{
  "enrollment_id": "enr_01J2F5ZK",
  "challenge": "b0tZ3k1mX2JtYy1hdHRlc3Q",
  "expires_at": "2025-06-01T12:05:00Z",
  "key_requirements": {
    "alg": "ES256",
    "hardware_backed": true,
    "strongbox_preferred": true,
    "user_auth": "BIOMETRIC_STRONG",
    "auth_validity_seconds": 0,
    "invalidate_on_biometric_change": true
  }
}
```

**`POST /v1/devices/enrollment/verify`**

```json
// Request
{
  "enrollment_id": "enr_01J2F5ZK",
  "public_key_spki": "MFkwEwYHKoZIzj0CAQ…",
  "attestation": {
    "type": "android-key",
    "cert_chain": ["MIIC…", "MIIB…", "MIIB…"],
    "integrity_token": "eyJhbGciOi…"
  },
  "proof_of_possession": "MEQCIF…"
}

// Response 201
{
  "credential_id": "cred_01HZX4T9M2Q8",
  "device_id": "dev_77c1",
  "attestation_level": "HARDWARE_STRONGBOX",
  "status": "ACTIVE",
  "key_transparency_index": 918273645
}
```

`proof_of_possession` is a signature over the enrollment challenge, produced after a biometric prompt.

Other device endpoints:

- `GET /v1/devices` lists the user's devices.
- `DELETE /v1/devices/{device_id}` revokes a device. It requires an Action Assertion from another active credential or the recovery flow.
- `POST /v1/devices/{device_id}/reenroll` is used after the OS invalidates a key because the biometric set changed.

### 11.4 `POST /v1/actions/challenge`

```json
// Request
{
  "action_type": "MESSAGE_SEND",
  "credential_id": "cred_01HZX4T9M2Q8",
  "count": 1
}

// Response 201
{
  "challenges": [
    {
      "challenge_id": "chl_01J2F6K3ZV7P",
      "nonce": "q83vEjRWeJAbzev_3q2-7w",
      "action_type": "MESSAGE_SEND",
      "expires_at": "2025-06-01T12:01:00Z"
    }
  ],
  "server_time": "2025-06-01T12:00:00.120Z"
}
```

Rules:

- The nonce is 128 bits from a CSPRNG, has a 60 s TTL, and is single-use.
- A challenge is bound to `(user_id, credential_id, action_type)`. It is deliberately not bound to the target, so it can be fetched before the user decides what to tap.
- A credential may hold at most 5 unconsumed challenges. `count` may be 1–5.
- **Round-trip elimination:** every successful write response includes `next_challenge`, and the WebSocket pushes a fresh challenge when a chat screen opens. In steady state the only added latency is the biometric prompt itself.
- A challenge carries no authority of its own. It is useless without a signature from the hardware key.

### 11.5 `POST /v1/messages` (`MESSAGE_SEND`)

```json
// Request
{
  "conversation_id": "cnv_01J2A9W4",
  "client_message_id": "0190a6c2-7b1e-7c3a-9f54-2f1d6f0f3a11",
  "protocol": "mls-1.0",
  "epoch": 42,
  "content_type": "application/pulse-e2e",
  "ciphertext": "AAEC…",
  "action_assertion": {
    "version": 1,
    "format": "pulse-native-v1",
    "credential_id": "cred_01HZX4T9M2Q8",
    "challenge_id": "chl_01J2F6K3ZV7P",
    "signed_payload": {
      "v": 1,
      "user_id": "usr_8f3a21",
      "credential_id": "cred_01HZX4T9M2Q8",
      "action_type": "MESSAGE_SEND",
      "target_id": "cnv_01J2A9W4",
      "content_hash": "sha256:9f2b6c0e…",
      "nonce": "q83vEjRWeJAbzev_3q2-7w",
      "client_ts": "2025-06-01T12:00:03.412Z",
      "counter": 4182
    },
    "signature": "MEUCIQDx…"
  }
}

// Response 201
{
  "message_id": "msg_01J2F6M8QK",
  "conversation_seq": 18844,
  "server_ts": "2025-06-01T12:00:03.650Z",
  "assertion_id": "aa_01J2F6M8R1",
  "biometric_verified": true,
  "next_challenge": {
    "challenge_id": "chl_01J2F6M8T4",
    "nonce": "Zk1u…",
    "action_type": "MESSAGE_SEND",
    "expires_at": "2025-06-01T12:01:03Z"
  }
}
```

Notes:

- The same body is accepted as the WebSocket frame `{"op":"message.send", "d":{…}}`, and the response arrives as `message.ack`.
- For 1:1 Signal sessions, the message body is encrypted once under a random content key, and the result is `ciphertext`. The content key is wrapped per recipient device in `recipient_envelopes[]`. `content_hash` covers only `ciphertext`, so every recipient verifies the same hash.
- Media and voice notes are encrypted client-side and uploaded through `POST /v1/media/uploads`, which needs no assertion because an upload is not a publication. The media key and digest sit inside the plaintext, so the single `MESSAGE_SEND` assertion transitively covers the media.
- The delivered frame includes the full `action_assertion`. Recipient clients verify it against the sender's credential public key from the key-transparency log, and only then show the "biometrically verified" badge. The server's `biometric_verified: true` is advisory and is never trusted by clients.
- Read receipts and typing indicators are not intent-expressing writes. They need only the session and are sent as E2E control messages.

### 11.6 Post endpoints

Removed in Revision 3 (social feed dropped).

### 11.6a Contacts API (Revision 3)

All endpoints are session-only (no Action Assertion), owner-scoped, and refused to onboarding-scope tokens (`403 ONBOARDING_SCOPE`). A request for another account's contact returns `404`.

| Method and path | Purpose |
|---|---|
| `GET /v1/contacts?cursor=` | List the caller's contacts. |
| `POST /v1/contacts` | Create `{display_name, phone_e164?, username?, note?}`. Duplicate phone or username returns `409` with the existing id. |
| `PATCH /v1/contacts/{id}` | Edit; carries `version`, a stale value gives `409 CONTACT_CONFLICT`. |
| `DELETE /v1/contacts/{id}` | Delete. Never notifies anyone; does not block. |
| `POST /v1/contacts/from-conversation` | `{conversation_id, display_name?}`: save the peer of a 1:1 conversation the caller is a member of; sets `linked_user_id`. |
| `POST /v1/contacts/import` | Up to 500 entries per request, already parsed by the client from the Contact Picker API (Android Chrome, `navigator.contacts.select(['name','tel','email'])`), a `.vcf` (vCard 3/4: `FN`, `TEL`, `NOTE`) or a `.csv` (`name,phone,username,note` header). Returns `{created, updated, skipped:[{index, reason}]}`. Merge-only: existing contacts are matched by phone or username and never deleted. Files are parsed on the client; the server never receives the raw file. |
| `POST /v1/contacts/discover` | `{phones_e164: [...]}` (1–100 per request). Returns `{matches: [{phone_e164, user_id, username, display_name}]}` for exact matches only. |

**Discovery rules (server-enforced).**

- Exact E.164 equality only; no prefix, fuzzy, username or email search, and no "people you may know".
- At most 100 numbers per request, 10 requests per minute and 1,000 distinct numbers per account per rolling 24 h (`429 RATE_LIMITED` with `Retry-After`); new accounts in their first 7 days get 25%.
- Accounts that blocked the caller, or that the caller blocked, are omitted from results, and the response is identical to "not on Pulse". Users who disabled "discoverable by phone number" are also omitted.
- Unmatched numbers are not stored, logged or retained; only the counts feed the rate limiter. Matches update `linked_user_id` on the caller's own contact rows.
- Results reveal only `user_id`, `username` and the public display name, never other handles, devices or last-seen.

**Interaction with chats and blocks.**

- A message from someone who is **not** in the recipient's contacts (by `linked_user_id`) and with whom no accepted conversation exists arrives as a **chat request**: the conversation is `REQUESTED`, grace never applies (§5.6.1), calls from them ring only after acceptance, and first-contact limits (§14.1) apply to the sender.
- Saving a contact does not auto-accept pending requests from them; accepting is an explicit, session-only action.
- A block hides the blocked user from the blocker's discovery and vice versa, rejects their messages and calls (`403 FORBIDDEN_TARGET`), and keeps the contact row (marked blocked in the UI) until the owner deletes it.

**Privacy and threats.**

| Threat | Mitigation |
|---|---|
| Discovery leaks membership: anyone who knows a number learns that it uses Pulse | Exact-match only, per-request, per-minute and daily caps, block-aware omission, an opt-out of phone discoverability, and abuse scoring on high miss ratios. Residual: a determined attacker with many accounts can still test numbers slowly; account creation needs OTP and attestation, which bounds this. |
| Enumeration by scanning number ranges | Caps above, plus refusal of sequential-range patterns and a `RATE_LIMITED` lock-out for the day. |
| Server learns the user's address book | Only the contacts the user chose to save or import are stored; discovery inputs are not retained. A private-set-intersection or enclave-based discovery is a future option (§16). |
| Contact list used as a social graph | No reverse index is exposed, rows are owner-only, and contacts never affect what other users see. |

### 11.7 Comment endpoint

Removed in Revision 3 (social feed dropped).

### 11.8 Reactions endpoint

Removed in Revision 3 (social feed dropped).

### 11.9 Read endpoints (session only, no assertion)

- `GET /v1/conversations`
- `GET /v1/conversations/{id}/messages?after_seq=`
- `GET /v1/users/{id}`
- `GET /v1/contacts` (owner only, §11.6a)
- `GET /v1/users/{id}/credentials` (public keys plus key-transparency proofs)
- `GET /v1/assertions/{assertion_id}` (visible to the actor and to parties allowed to see the action)

### 11.10 Error codes

```json
{
  "type": "https://api.pulse.example/problems/assertion-payload-mismatch",
  "title": "Signed payload does not match request",
  "status": 422,
  "code": "ASSERTION_PAYLOAD_MISMATCH",
  "detail": "content_hash differs from the hash computed over the request body",
  "request_id": "req_01J2FA"
}
```

| HTTP | `code` | Meaning | Client behavior |
|---|---|---|---|
| 401 | `SESSION_INVALID` | Access token missing, expired or revoked | Refresh the session |
| 428 | `ASSERTION_REQUIRED` | A write was sent without `action_assertion` | Client bug; fetch a challenge and prompt |
| 400 | `ASSERTION_MALFORMED` | Schema, version or encoding invalid | Do not retry |
| 404 | `CHALLENGE_UNKNOWN` | Challenge was never issued, or is bound to another user or credential | Fetch a new challenge and prompt again |
| 410 | `CHALLENGE_EXPIRED` | Used after the 60 s TTL | Fetch a new challenge and prompt again |
| 409 | `CHALLENGE_ALREADY_USED` | Replay with a different payload | Fetch a new challenge and prompt again; logged as a security event |
| 403 | `ASSERTION_ACTION_MISMATCH` | `action_type` differs from the endpoint or the challenge binding | Do not retry |
| 422 | `ASSERTION_PAYLOAD_MISMATCH` | `target_id` or `content_hash` does not match the body | Do not retry; security event |
| 403 | `ASSERTION_SIGNATURE_INVALID` | Signature fails against the credential public key | Do not retry; security event |
| 403 | `ASSERTION_UV_MISSING` | WebAuthn UV flag is 0 | Prompt again with `userVerification="required"` |
| 403 | `ASSERTION_COUNTER_REGRESSION` | Counter ≤ last seen (possible cloned key) | Credential is suspended; start re-enrollment |
| 400 | `ASSERTION_CLOCK_SKEW` | `client_ts` outside ±120 s | Sync with `server_time` and prompt again |
| 403 | `CREDENTIAL_REVOKED` | Credential revoked, suspended, or invalidated by a biometric change | Re-enroll the device |
| 403 | `ATTESTATION_REJECTED` | Enrollment attestation failed policy (software key, rooted device, unknown root) | Show the unsupported-device flow |
| 409 | `CONTACT_CONFLICT` | Contact edited concurrently (stale `version`) | Refetch and retry (no assertion involved) |
| 403 | `FORBIDDEN_TARGET` | The assertion is valid but the user may not act on the target (blocked, not a member) | Show an error |
| 429 | `RATE_LIMITED` | Limit hit per user, credential or action type; `Retry-After` is set | Back off |
| 503 | `BAV_UNAVAILABLE` | The verifier is down. Writes **fail closed**. | Retry with backoff using the same assertion if the challenge has not expired |

**Retry semantics.** A consumed challenge maps to `(action_hash, result)` for 24 h. A retry with the identical `action_hash` returns the stored result with `200`/`201` and no second prompt, which covers lost responses. Any other payload under the same challenge returns `409 CHALLENGE_ALREADY_USED`.

---

## 12. Sequence Diagrams

### 12.1 Device enrollment

```mermaid
sequenceDiagram
    autonumber
    actor U as User
    participant App as Pulse App
    participant HW as Secure Enclave / StrongBox
    participant GW as API Gateway
    participant AD as Auth/Device Service
    participant BAV as Biometric Attestation Verifier
    participant PG as PostgreSQL
    participant KT as Key Transparency Log

    U->>App: Sign in (phone OTP plus approval from an existing device, or recovery)
    App->>GW: POST /v1/devices/enrollment/options
    GW->>AD: Create enrollment
    AD-->>App: enrollment_id, challenge, key_requirements
    App->>HW: Generate P-256 key pair (biometric required per use, invalidated on biometric change, attestation challenge set)
    HW-->>App: Public key and attestation certificate chain
    App->>U: Biometric prompt "Enroll this device"
    U->>HW: Fingerprint or face match (on device only)
    HW-->>App: Proof of possession signature over challenge
    App->>GW: POST /v1/devices/enrollment/verify
    GW->>AD: Forward
    AD->>BAV: Verify attestation and proof of possession
    BAV->>BAV: Check cert chain to platform root, revocation list, key properties, app integrity verdict, challenge match
    alt Attestation meets policy
        BAV-->>AD: OK with attestation_level
        AD->>PG: INSERT device and credential (status ACTIVE, counter 0)
        AD->>KT: Append credential public key for user
        KT-->>AD: Inclusion proof
        AD-->>App: 201 credential_id, key_transparency_index
        AD-)U: Security notification to all other devices
    else Software key, rooted device, or UV policy missing
        BAV-->>AD: Reject
        AD-->>App: 403 ATTESTATION_REJECTED
    end
```

### 12.2 Sending an E2E-encrypted message (`MESSAGE_SEND`)

```mermaid
sequenceDiagram
    autonumber
    actor A as Alice
    participant App as Alice App
    participant HW as Secure Enclave / StrongBox
    participant WS as WebSocket Gateway
    participant MS as Messaging Service
    participant BAV as Biometric Attestation Verifier
    participant R as Redis
    participant DB as ScyllaDB
    participant K as Kafka
    participant Bob as Bob App

    Note over App,WS: Challenge was pre-issued via next_challenge or pushed when the chat opened
    A->>App: Type message and tap Send
    App->>App: Encrypt plaintext with MLS or Signal session, producing ciphertext
    App->>App: Build signed_payload (MESSAGE_SEND, conversation_id, SHA-256 of ciphertext, nonce, client_ts, counter) and compute action_hash
    App->>HW: Request signature over action_hash
    HW->>A: Biometric prompt
    A->>HW: Fingerprint or face match
    HW-->>App: Signature (key unusable without the match)
    App->>WS: message.send with ciphertext and Action Assertion
    WS->>MS: Forward with authenticated session context
    MS->>BAV: Verify(assertion, recomputed target_id and content_hash)
    BAV->>R: GETDEL challenge (atomic single use)
    R-->>BAV: Challenge record
    BAV->>BAV: Check binding, nonce, timestamp window, payload match, signature, UV policy, counter
    alt Valid
        BAV->>DB: Write action_assertions row
        BAV-->>MS: OK assertion_id
        MS->>DB: Persist ciphertext, assertion_id, conversation_seq
        MS->>K: Publish message.accepted
        MS-->>App: message.ack with message_id and next_challenge
        K-)WS: Fan out to recipient connections
        WS-)Bob: message.new with ciphertext and Action Assertion
        Bob->>Bob: Verify assertion signature against Alice credential key from the key transparency log
        Bob->>Bob: Check content_hash equals SHA-256 of received ciphertext, then decrypt
        Bob->>Bob: Show message with "biometrically verified" badge
    else Invalid, replayed, or expired
        BAV->>DB: Write rejected assertion audit row
        BAV-->>MS: Reject with code
        MS-->>App: Error (message is not stored and not delivered)
    end
```

### 12.3 Reaction sequence

Removed in Revision 3 (social feed dropped).

---

## 13. Scalability & Performance

### 13.1 Design-point load (assumptions for year-2 capacity)

| Metric | Value |
|---|---|
| DAU | 50 M |
| Messages | 40 per DAU per day → 2 B/day (≈23 k/s average, ≈70 k/s peak) |
| Calls placed and answered | ≈2 per DAU per day → 100 M/day (≈1.2 k/s average, ≈4 k/s peak) |
| Action Assertions to verify | ≈2.1 B/day (≈25 k/s average, ≈75 k/s peak) |
| Concurrent WebSocket connections | ≈15 M at peak |
| Contact discovery lookups | ≤ 1,000 numbers per account per day (capped, §11.6a) |

### 13.2 The biometric path is the hot path

| Concern | Design |
|---|---|
| **Signature verification CPU** | ECDSA P-256 verification costs roughly 50–100 µs per core. At ≈75 k/s peak (§13.1) that is about 4–8 cores of pure crypto. The BAV is stateless and autoscaled on CPU. It is provisioned at 3× peak across at least 3 availability zones, because it is a fail-closed dependency for every write. |
| **Credential lookup** | Public keys are cached in-process (LRU, 60 s TTL) and in Redis. Revocation is pushed through Kafka `credential.revoked` to bust caches within 2 s. A revoked credential therefore stops working within one cache TTL in the worst case. |
| **Challenge store** | Redis Cluster holds `chl:{id}` → `{user, cred, action_type, nonce}` with a 60 s TTL. At ≈75 k/s peak there are about 4.5 M live keys (around 1.3 GB). Consumption is a single atomic `GETDEL`. Challenges are region-local: the ID encodes the region, and the gateway routes the write to the issuing region. This avoids cross-region replication races that would open a replay window. |
| **Counter check** | The last counter per credential is updated with a compare-and-set Lua script (`if new > cur then set`) and flushed asynchronously to PostgreSQL. This tolerates out-of-order arrival of concurrent requests from one device, which the client serializes anyway because prompts are modal. |
| **Extra round trip** | Removed by `next_challenge` piggybacking and WebSocket pre-push (§11.4). Target server-side overhead of authorization is ≤ 5 ms at p50 and ≤ 15 ms at p99. |
| **Human latency** | The biometric prompt takes roughly 0.3–1.0 s, depending on sensor and modality, and dominates. The client starts encryption and media upload before the prompt and signs last, so the prompt is the only serial step. |
| **Assertion storage** | About 450 bytes per assertion × ≈2.1 B/day (§13.1) → about 0.95 TB/day raw. `action_assertions` lives in ScyllaDB, partitioned by `(user_id, day)` with time-window compaction. It stays hot for 90 days and is then compacted to Parquet in S3 (zstd, about 5× smaller) for the audit retention period. Message assertions are also stored inline with the message row, because recipients need them. |

### 13.3 Service-level scaling

- **WebSocket gateway.** Target about 500 k connections per node, so about 30 nodes at peak plus headroom. Nodes are stateless apart from the connection table. A Redis presence map routes `user → gateway node`. Kafka consumers are partitioned by `conversation_id` for ordered fan-out. The gateway checks only that an assertion is present; all verification happens in the BAV behind the Messaging service.
- **Messaging.** ScyllaDB is partitioned by `(conversation_id, bucket)` and clustered by `conversation_seq`. Each device has an offline queue with a 30-day TTL. Large-group fan-out is asynchronous through Kafka. MLS means one ciphertext per message regardless of group size.
- **Contacts and blocks.** PostgreSQL sharded by `owner_user_id`; discovery is a single indexed equality lookup on `users.phone_e164` per number, behind Redis rate-limit counters.
- **Media.** Uploads go directly to S3 through pre-signed URLs. All media is end-to-end encrypted and stored only as opaque ciphertext blobs; there is no public media and no CDN for it.

### 13.4 Availability and SLOs

| SLO | Target |
|---|---|
| Write API availability (including BAV) | 99.95% |
| BAV verify latency | p99 ≤ 15 ms |
| Message send → ack (server side) | p99 ≤ 150 ms |
| Message end-to-end delivery (both parties online, excluding the prompt) | p99 ≤ 500 ms |
| Contact discovery | p95 ≤ 200 ms per 100-number request |
| Credential revocation propagation | ≤ 5 s |

**Failure policy.** If the BAV or the challenge store is unavailable, writes are rejected with `503 BAV_UNAVAILABLE`. There is **no degraded mode that skips verification**. This makes the BAV and the Redis challenge cluster tier-0 systems: multi-AZ, deployed independently, with their own on-call rotation, and with chaos tests in every release train.

**Multi-region.** Regions are active-active, and each user has a home region for PostgreSQL data. ScyllaDB is multi-DC with `LOCAL_QUORUM`. Kafka uses MirrorMaker for cross-region events. Challenges never leave their region.

---

## 14. Abuse/Spam Prevention, Audit Logging & Privacy/Compliance

### 14.1 Abuse and spam prevention

Per-action biometrics raise the cost of automation, since each action needs a physical biometric match on an attested device. They do not prove that content is benign, and they do not stop device farms with paid humans. Further layers are therefore required:

| Layer | Controls |
|---|---|
| **Enrollment** | Hardware attestation is required where the platform offers it. Play Integrity and App Attest verdicts are required. There are caps of 5 active credentials per account and 3 accounts per attested device. Phone numbers are verified. Enrollment velocity is limited per IP, ASN and device model. |
| **Challenge issuance** | At most 5 outstanding challenges and 120 challenges per minute per credential. A challenge-to-assertion ratio below 20% triggers throttling, since it indicates probing. |
| **Action rate limits** (token buckets per user and per credential, held in Redis) | `MESSAGE_SEND` 60/min, with stricter limits toward non-contacts. `CALL_PLACE` per §18.10. Contact discovery per §11.6a. New accounts get 25% of these limits for 7 days. |
| **Behavioral signals** | Prompt-to-signature timing distribution, since sub-150 ms medians suggest instrumentation. Counter gaps, attestation level, integrity verdict drift, and graph-based spam clustering are also used. The outputs are risk scores that can force re-attestation or suspend a credential. |
| **No public content** | Since Revision 3 Pulse hosts no public posts or media; all user content is E2EE. Abuse handling relies on metadata, user reports with franking evidence (§7.2) and the limits in this table. |
| **E2E content** | There is no server-side scanning. **Assertion-based franking** is used instead: when a recipient reports a message, the client discloses the plaintext, the content key, the ciphertext and the Action Assertion. The server checks that the ciphertext hashes to the signed `content_hash` and decrypts to the reported plaintext. This is cryptographic proof that the sender's enrolled key authorized exactly that message, and no backdoor is needed. |
| **Metadata-level messaging defenses** | Chat requests and limits on first contact with people who have not saved you as a contact or accepted a chat, limits on forwarding fan-out, friction for group invites, and block or report from the first message. |
| **Enforcement** | Graduated: rate reduction, then forced re-attestation, then credential suspension, then account suspension. Every moderation decision produces a statement of reasons and an appeal path, as the DSA requires. |

### 14.2 Audit logging

**What is logged, with no content and no biometric data:**

| Stream | Fields |
|---|---|
| `action_assertions` (accepted) | `assertion_id`, `user_id`, `credential_id`, `action_type`, `target_id`, `content_hash`, `nonce`, `client_ts`, `server_ts`, `counter`, `signature`, `format`, `result=ACCEPTED`, resulting resource ID |
| Assertion rejections | Same fields as available, plus the rejection `code`, the IP /24 prefix and the app version |
| Credential lifecycle | Enroll, revoke, suspend and re-enroll events with the attestation summary and the actor |
| Recovery and fallback events | Method, verifier, and approvals |
| Admin and staff access | Who queried which user's audit data, with a ticket reference |

**Integrity.** Audit events flow through Kafka to an append-only store. Each partition is hash-chained. An hourly Merkle root is written to S3 with Object Lock in compliance mode and is cross-signed by a KMS key held in a separate cloud account. A compromised application server can refuse to log, which is detectable through resource rows that have no matching assertion. It cannot forge an assertion, because it holds no user private keys. A nightly reconciliation job asserts that every row in `queued_messages`, `message_assertions`, `calls`, `call_participants`, `call_modifications` and `grace_policies` references a valid, verifiable assertion, and any orphan pages security.

**User transparency.** Under Settings → "Verified activity", users see their own assertions (device, time, action type). An unrecognized entry leads to a one-tap revocation of that credential. The key-transparency log lets clients detect a server that injects rogue credentials for a user.

**Retention.** Assertions stay hot for 90 days and then move to cold storage, for 13 months in total by default (configurable per jurisdiction). Message-inline assertions live as long as the message does. Rejection logs are kept for 90 days. Staff access to audit data requires just-in-time approval and is itself logged.

### 14.3 Privacy

- **No biometric data leaves the device.** Pulse servers receive only public keys, attestation certificates and signatures. Templates remain in the OS secure hardware and are inaccessible even to the Pulse app.
- **Data minimization.** Assertions contain hashes, not content. IP addresses are truncated in audit streams. Device model data is coarsened.
- **E2E metadata.** The server learns who messaged which conversation and when, as in any server-routed messenger, and now holds a signature proving it. Metadata is retained minimally: delivery queues are deleted on ack, and sealed-sender-style delivery is a later hardening step (see §16).
- **Linkability.** `credential_id` is a per-account pseudonymous identifier, and the same device enrolled on two accounts produces two unrelated keys.
- **Deniability trade-off.** Recipients hold a transferable signature over the ciphertext. This is a deliberate product decision ("provably the owner") that removes Signal-style deniability, and it must be disclosed clearly in onboarding and in the privacy policy (see §16).

### 14.4 Compliance

| Regime | Position and required work |
|---|---|
| **GDPR Art. 9 (biometric data)** | With on-device matching only, Pulse does not collect or store biometric templates. A DPIA is still mandatory, because this is systematic, large-scale processing of security signals and the app design drives the on-device processing. Any optional server-side face matching would require explicit consent, a separate DPIA, EU processing, and a non-biometric alternative of equal standing. We recommend not shipping it. |
| **GDPR generally** | Lawful bases are contract (core service) and legitimate interest (security and audit logs). Data-subject access exports include assertion history. Erasure deletes content and the user-to-credential mapping. Audit records are retained only under the legal-obligation or legal-claims basis, pseudonymized, for the stated retention period. Standard Contractual Clauses and regional data residency apply. |
| **BIPA (Illinois), CUBIA (Texas), Washington MHMDA** | These laws target the collection, capture or possession of biometric identifiers. Pulse's position is that it never possesses them, because matching is done by the OS and only a signature leaves the device. Litigation risk remains (BIPA has a private right of action), so we still publish a biometric policy, obtain written informed consent at enrollment, and get an external legal opinion before US launch. Any server-side biometric option would bring these laws fully into scope. |
| **CCPA/CPRA** | Biometric information is sensitive personal information. The privacy notice states that none is collected. Access, deletion and correction rights cover assertion history and device records. No assertion or audit data is sold or shared. |
| **ePrivacy / device access** | Key generation and attestation are strictly necessary for the service the user requested, so no separate consent is needed. Integrity signals used for abuse scoring are documented in the DPIA. |
| **DSA (EU)** | Notice-and-action, statements of reasons, an appeal path, transparency reports and a point of contact. Assertion-based franking supports reports of E2E content without general monitoring. |
| **Children (COPPA, GDPR Art. 8, UK AADC)** | Age gate at sign-up; no accounts under 13 (or the higher local age of digital consent without parental consent). The DPIA covers minors using device biometrics. |
| **Accessibility and equality (ADA, EAA)** | Some users cannot enroll or reliably use biometrics. A non-biometric path of equal standing is legally and ethically required; its design is an open product question (§16), because it conflicts with the "every action is biometric" promise. |
| **Law-enforcement requests** | Pulse can produce metadata and assertions (hashes, signatures, timestamps), but not E2E plaintext. Because assertions are non-repudiable evidence, requests go through legal review, and aggregate numbers appear in the transparency report. |
| **Security assurance** | SOC 2 Type II and ISO 27001 are targeted after general availability. The BAV, the enrollment flow and the client key handling get an external cryptographic review and penetration test before public launch. |

---

## 15. Phased MVP Roadmap

Durations are planning estimates, to be revised after Phase 0. Revision 2 adds scope to every phase, so the estimates are longer than in Revision 1.

| Phase | Scope | Exit criteria |
|---|---|---|
| **0. Feasibility spike** (about 8 weeks) | <ul><li>Prototype per-use biometric keys on iOS (Secure Enclave) and Android (Keystore/StrongBox).</li><li>Measure prompt latency and failure rates on a range of real devices.</li><li>Prototype the BAV's signature and attestation verification.</li><li>**Grace:** prototype the Grace Key and chain (§5.6.3). Measure prompts per message with and without grace, by modality.</li><li>**Calls:** measure answer latency from a locked device, and biometric-sheet behaviour over the lock screen with CallKit and ConnectionService (§18.9).</li><li>**Backup:** test Argon2id parameters on low-memory devices (§19.5).</li><li>UX tests on prompt fatigue for messages and calls.</li><li>Start the DPIA and the legal review, including 35-day retention (§17.8) and hands-free answering (§18.15).</li></ul> | <ul><li>Measured prompt latency and failure rate per device class.</li><li>Go/no-go on per-action prompts for message reactions.</li><li>A recommendation on grace defaults, including whether Face ID users benefit (§5.2).</li><li>A lock-screen compatibility matrix.</li><li>A list of supported devices.</li></ul> |
| **1. Internal alpha** (about 4 months) | <ul><li>OTP onboarding sessions, first-device enrollment with attestation, the unified credential state machine (§6.6) and the device ledger.</li><li>The challenge service and the BAV.</li><li>`MESSAGE_SEND` for 1:1 E2EE chats (Signal protocol, Sealed Content and Key Capsules) on iOS and Android.</li><li>**Store-and-forward from day one:** the queue tables of §17.12, delivery sets, ack and nack, the reaper, 35-day `message_assertions`. No durable message table is ever built.</li><li>Recipient-side verification, badges, and local evidence tuples.</li><li>**Grace period behind a server flag:** `MESSAGE_SEND_GRACE`, `GRACE_POLICY_SET`, BAV chain state, the quick-send UI and the kill switch.</li><li>Basic audit. One region.</li></ul> | <ul><li>Every queued message resolves to a valid assertion (reconciliation job clean).</li><li>Deletion verified: the canary finds no content older than TTL plus 3 days.</li><li>The queue workload is load-tested at the §13.1 design point, including tombstone behaviour.</li><li>BAV p99 within target.</li><li>Fail-closed behaviour proven in chaos tests, including "no grace when the BAV or Redis is down".</li><li>Grace chain-breakers of §5.6.5 pass adversarial tests.</li></ul> |
| **2. Closed beta** (about 4 months) | <ul><li>Contacts (save, edit, import from Contact Picker / .vcf / .csv, rate-limited exact-match discovery), chat requests and blocks, the offline-outbox batch, media upload with the 30-day E2EE blob lifecycle, push notifications.</li><li>**Full device model:** Single Primary roles, flows A, B and C, hold, probation, veto, freeze, lost mode, recovery contacts, session list, re-enrollment grant, strict single-device mode (§6).</li><li>Device-to-device history transfer (§6.13).</li><li>**Manual backup export and import** (§19), with ledger-based verification.</li><li>Grace enabled for the beta cohort, with recipient and sender controls.</li><li>Rate limits and basic spam classifiers.</li><li>The "Verified activity" screen, with grace messages listed separately.</li></ul> | <ul><li>Retention and prompt-abandonment metrics acceptable.</li><li>A decision on the grace default (on, off, or fingerprint-only) from beta data.</li><li>Flows A to C and the veto tested end to end, including SIM-swap and QR-relay red-team exercises.</li><li>Hold lengths tuned from veto-timing data.</li><li>Measured backup record size, capacity and import time.</li><li>Measured SMS OTP cost.</li><li>External security review started.</li></ul> |
| **3. Public launch** (about 5 months) | <ul><li>Web and desktop **companions** (the phone signs, §6.5). Direct WebAuthn signing only for allow-listed biometric security keys.</li><li>Group messaging with MLS.</li><li>**1:1 audio and video calls** (§18): Call Service, TURN fleet, SFrame, CallKit and ConnectionService integration, `CALL_MODIFY`, call abuse limits.</li><li>Key-transparency log with client auditing, anchoring ledger heads and BAV receipt keys (§19.8).</li><li>Assertion-based franking from evidence tuples, moderation tooling, DSA processes.</li><li>Tamper-evident audit pipeline, with Merkle roots only for message assertions.</li><li>Multi-AZ tier-0 hardening and SLO dashboards.</li></ul> | <ul><li>External crypto review and pen test findings closed. The scope includes the grace chain, the call key schedule and the backup format.</li><li>DPIA signed off.</li><li>Legal opinions obtained on US biometric laws, 35-day retention, and ledger survival after erasure.</li><li>Call setup SLOs (§18.11) and write SLOs met for 30 days.</li><li>Disclosures on non-repudiation, grace and backups shipped in onboarding.</li></ul> |
| **4. Scale and hardening** (ongoing) | <ul><li>**Group calls** (SFU, roster verification), with evaluation of a per-call MLS subgroup.</li><li>Multi-region active-active.</li><li>Cold-storage tiering for non-message assertions.</li><li>Behavioural risk scoring.</li><li>Hybrid post-quantum backup suite (`suite_id` 2).</li><li>Native desktop clients with attested biometrics.</li><li>The accessibility path, if mandated (§5.5).</li><li>SOC 2 / ISO 27001.</li></ul> | <ul><li>Design-point load of §13.1 and §18.11 sustained in load tests.</li><li>Media-plane egress cost validated.</li><li>Compliance audits passed.</li></ul> |

**Sequencing notes.**

- Store-and-forward comes first because retrofitting deletion onto a durable archive is harder than never building the archive.
- Grace ships dark in Phase 1 so that the strict path is proven first and the two can be compared on the same cohort.
- Backup ships with recovery in Phase 2, because flow C without a backup means starting empty.
- Calls wait for Phase 3 because they depend on the lock-screen results of Phase 0 and on a stable signaling envelope.

**Explicitly out of the MVP:**

- server-side biometric matching;
- automatic, scheduled or Pulse-hosted backups, and media in backups;
- grace for groups, media, message reactions or any non-message action;
- hands-free call answering, voicemail, calls from web companions (undecided, §18.15) and emergency calling;
- disappearing messages;
- any social feed, posts, public pages or follower model (removed in Revision 3);
- third-party API access. A third-party client cannot be allowed to hold assertion authority without a separate design.

## 16. Open Questions & Risks

### 16.1 Status of the Revision 1 open questions

| # | Revision 1 question | Status in Revision 2 |
|---|---|---|
| 1 | Is per-action friction viable? | **Closed for 1:1 chat** by the grace period (§5.6). **Message reactions** are signed per reaction like any message; grace never applies. |
| 2 | What is the non-biometric path? | **Open.** The recommendation in §5.5 is unchanged. Such credentials could not anchor grace. |
| 3 | Account recovery | **Designed, not solved.** Flows B and C (§6.9) define the evidence, holds, veto and probation. Flow C is still the weakest path in the system. |
| 4 | Deniability | **Open, and wider.** Non-repudiation now also covers `CALL_PLACE`, and it persists in user-held backups. Grace messages carry weaker evidence. |
| 5 | Synced passkeys and counters on the web | **Closed.** Synced passkeys are refused. Browsers are companions and do not sign. The exception is allow-listed external biometric keys (§5.5, §6.5). |
| 6 | Attestation policy | **Mostly closed.** TEE and StrongBox are accepted. A failed re-attestation freezes the credential (§6.12). How policy should treat `IOS_APP_ATTESTED` differently is still open. |
| 7 | Message edits, blocks, profile changes | **Open.** "Delete for everyone" is now an ungated E2EE control message (§17.9). Security settings became management assertions (§6.14). The rest stay session-only. |
| 8 | Retention of assertions | **Changed, awaiting legal.** `MESSAGE_SEND` and `MESSAGE_SEND_GRACE` records are kept 35 days with no WORM copy (§17.8). `CALL_PLACE`, `CALL_ANSWER` and management assertions keep 13 months. |
| 9 | Offline composition | **Closed.** Drafts queue unsigned and are committed with one prompt on reconnect. There is no grace offline (§5.4). |

### 16.2 Open questions

**Guarantee and UX**

1. **Grace defaults.** Should grace be on by default for everyone, for fingerprint users only, or off? This is decided at Phase 2 exit from measured prompts per message (§5.2).
2. **Grace on probation credentials.** §5.6 does not say whether a `PROBATION` credential may anchor a grace chain. My recommendation is no after flows B and C, and yes after flow A. This needs a decision before Phase 2.
3. **Message-reaction friction.** Each reaction is a signed `MESSAGE_SEND`. Extending grace to reactions is not recommended and would need an explicit owner decision.
3a. **Private contact discovery.** Whether to replace exact-match discovery with private set intersection or an enclave (§11.6a).
4. **Non-biometric accessibility path** (§5.5), and its counterpart for calls: **hands-free answering** (CarPlay, Android Auto, headsets) is impossible under the §18.9 invariant. Product and legal must accept this or define a labelled exception.
5. **Answer latency.** Is the 30 s answering extension right, and is unlock-plus-biometric on a ringing phone tolerable (§18.15)?
6. **Deniability.** Are designated-verifier assertions worth their complexity, given that calls and backups now add to the transferable evidence?
7. **Which other actions become gated** (message edits, blocks, profile changes), and when?

**Devices and recovery**

8. **Hold and probation lengths.** The 24-hour, 72-hour and 7-day values are starting points (§6.16).
9. **Strict single-device mode.** Does uptake justify keeping it, given the slower recovery?
10. **OTP channel cost.** The SMS share and the pumping-fraud controls need Phase 2 data (§6.3).
11. **Web calling.** With the phone signing but the ephemeral key and DTLS certificate in the browser, is a companion call acceptable, or does it wait for attested desktop clients (§18.15)?

**Storage, backup and legal**

12. **35-day retention of message assertions** needs confirmation per jurisdiction. Where the law mandates longer, the longer period applies there (§17.8).
13. **Device-ledger survival after erasure.** Backup import and franking need old ledger entries permanently. Legal must confirm that erasure may leave them in place (§19.8).
14. **Passphrase slot.** Ship it off by default as specified, or remove it and accept more lost-key cases (§19.15)?
15. **Tombstone resurrection** after total device loss. The recommendation is to accept the residual rather than add a server-held deletion list.
16. **Disappearing messages.** When designed, the feature must honour the §19.10 exclusion and work with the 30-day queue.
17. **Group-call confidentiality.** Is the per-call MLS subgroup worth the extra commits, to keep non-joined members from deriving the call key (§18.4)?
18. **Periodic re-verification on long calls.** It is not recommended by default. Should it be a user option?
19. **Design-point mismatch.** §2.4 states 100M DAU and 60k writes/s, while §13.1 sizes for 50M DAU and about 75k assertions/s (as recomputed without the feed). One figure must be chosen before infrastructure spend. §17.3 and §18.11 use §13.1.

### 16.3 Risks

| Risk | Impact | Mitigation |
|---|---|---|
| **Prompt fatigue and churn** | Users abandon the app or approve prompts reflexively. | Phase 0 measurements; batching; grace for 1:1 chat; prompt text naming the action; go/no-go gate before general availability. |
| **Grace normalizes unverified sending** | Pressure builds to extend grace to groups, media or reactions, or to raise the maximums, which would erode the product's identity. | Maximums compiled into clients; grace messages never show the shield; any extension needs an explicit owner decision and a revision of §1. |
| **Phone snatched mid-chat with grace active** | Up to Y text messages (at most 10) to one recipient within X (at most 120 s). | Fixed window; server-enforced limits and connection binding; recipient and sender opt-out; labelled badges; activity log; kill switch (§5.6.6). |
| **Client-enforced chain-breakers** | A modified client can ignore backgrounding, leaving the chat or clock jumps. | The server still enforces X, Y, conversation, connection and policy. The Grace Key is treated as app-held in the threat model. |
| **"Provably the owner" is overstated** | A match does not prove freedom from coercion, a second enrolled person, or a spoofed sensor. Grace messages and ongoing calls prove even less. | Careful product and legal wording; distinct badges; evidence tooling that preserves the grace distinction; fast revocation. |
| **Compromised client or OS** | Malware shows one action and signs another. It can also inject grace messages, read the local store, or swap the backup recovery public key. | Attestation, integrity verdicts, risk scoring, activity log. Residual and not fully solvable (T8). |
| **Recovery abuse (flow C)** | An attacker who controls all handles, against a victim with no device to veto with, takes the account after the hold. | OTP on every handle, recovery contacts, vetoable hold, probation, alerts, "Security code changed" for contacts. Onboarding nudges users to add a linked device or security key. |
| **QR relay phishing (flow A)** | The owner approves an attacker's device. | OTP, BLE proximity, device description, 24-hour probation without entrenchment powers, alerts, revoke. |
| **Freeze and lost-mode abuse; SMS pumping** | A SIM-swapper interrupts service; OTP fraud inflates cost. | Denial only, reversed by one biometric. Per-prefix velocity limits, country allow-list, email default. |
| **Lockout and history loss** | Users with one device lose it, wait 72 hours or 7 days, and start with empty history unless they exported a backup. Media older than 30 days on no device is gone. | Onboarding disclosure; nudges for a second device; local backup reminders; device-to-device transfer. |
| **Loss of server-side forensics** | After 35 days Pulse cannot settle "I did not send that", and the offline auditor has nothing to check. | Self-contained evidence tuples; published BAV receipt keys; stated plainly to legal and trust-and-safety teams (§17.9). |
| **Deletion is not verifiable; queue loss** | Clients cannot prove the server deletes. A regional queue loss drops undelivered messages. | Canary and reconciliation jobs; E2EE as the real protection; senders keep copies and see missing receipts. |
| **Queue workload on ScyllaDB** | Tombstone-heavy tables and large-group pending rows degrade latency. | Day buckets, short `gc_grace_seconds`, TTL backstops; Phase 1 load test as an exit criterion. |
| **User-held archive** | Backups recreate a long-lived, signed archive without forward secrecy, possibly on a third-party cloud. A weak passphrase falls to offline guessing. | Recovery key by default and absent from the device; passphrase optional with Argon2id floors; plain-language disclosure; post-quantum suite later (§19.12). |
| **Open-ended call session** | The call continues after the phone changes hands. | Fresh biometric for every widening action (§18.8); verified badge tied to setup only; disclosure. |
| **Call-answer friction and platform variance** | Missed calls; lock-screen behaviour differs by OS and vendor; CallKit rules may change. | Phase 0 matrix; answering extension; fail to "verified missed call", never to an unverified answer. |
| **Media-plane cost** | About 200 Gbps peak egress is the largest new cost and is unmeasured. | Load tests; direct paths where allowed; group calls deferred to Phase 4. |
| **Call and device metadata** | Call records and TURN/SFU logs show who called whom and from which IP. | Forced relay hides IPs from peers only; retention per §14.2; transparency reporting. |
| **Platform dependency** | Key policies, attestation formats and integrity APIs vary and change. | Compatibility matrix; client abstraction layer; versioned formats; monitoring of failure rates per model. |
| **BAV as a single point of failure** | An outage stops all writes, new calls and grace. Established calls continue. | Tier-0 treatment (§13.4), 3× provisioning, multi-AZ, chaos tests; clients queue drafts. |
| **Device farms** | Paid humans with real devices defeat the automation barrier. | Layered abuse controls (§14.1, §18.10); cap of 4 signing credentials; probation rate limits; graph detection. |
| **Legal exposure on biometrics** | Regulators may treat Pulse as processing biometric data despite on-device matching. | DPIA, explicit consent, external legal opinion, no server-side biometrics. |
| **Non-repudiation harms users** | Signed messages and call records can be used against senders, now also from recipients' backups. | Clear disclosure; open question 6; legal review of requests. |
| **Estimates are assumptions** | Load, storage, queue, media-plane, backup-capacity and OTP figures are unmeasured. | Validate in Phases 0–2 and revise before committing spend. |
| **Cryptographic or protocol flaws** | Revision 2 adds three new constructions: the grace chain, the call key schedule and the backup format. A binding error in any of them could allow reuse or forgery. | Domain separation (`PULSE-AA-v1`, `PULSE-GA-v1`, `PULSE-CALL-v1`, `PULSE-BKP-v1`); shared Rust core with test vectors; external review of all three before public launch. |
| **Document consistency** | §§2–4 and §§7–14 are amended by tables, not rewritten. An implementer may follow stale text. | The Change Summary lists governing sections and corrections. A consolidated Revision 3 should fold the amendments in before Phase 1 ends. |

## 17. Server-Side Message Storage: Store-and-Forward Model

### 17.1 Summary

The current document contradicts itself on this point. §7.5 says the server deletes `C` after delivery to all devices or at queue expiry, while §10.3 defines a durable `messages` table with no TTL. This section resolves the contradiction in favour of §7.5.

**Decision: the server becomes a relay with a bounded queue (option C below).** It holds Sealed Content only until every device in the delivery set has acknowledged it, or for 30 days, whichever comes first. Message history lives on user devices only.

This does not weaken the biometric guarantee. Every `MESSAGE_SEND` is still verified by the BAV before acceptance and again by every recipient (§7.3). It does weaken two secondary properties, and both costs are accepted:

- **Server-side forensics.** After deletion, Pulse cannot re-verify content binding or produce a message.
- **History convenience.** A new device starts empty.

### 17.2 Options compared

| | A. Durable storage (§10.3 as written) | B. Pure store-and-forward | C. Bounded store-and-forward (recommended) |
|---|---|---|---|
| Content lifetime on server | Indefinite | Until *all* recipient devices ack, with no upper bound | Until all devices in the delivery set ack, capped at 30 days |
| Dormant device | Not relevant | Pins content indefinitely, so one forgotten tablet makes "ephemeral" untrue | Excluded from delivery sets after 30 days unseen, and the TTL caps the rest |
| `MESSAGE_SEND` assertion records | 13 months plus the WORM archive (§14.2) | Unspecified. If left at 13 months, the durable who-messaged-whom trail survives. | 35 days, kept out of the WORM archive |
| Server-side history sync | Yes | No | No. Device-to-device transfer or §19 backup. |
| Storage growth | Linear in time, without bound | Bounded for most traffic, with an unbounded tail | Bounded. It scales with DAU, not with time. |

### 17.3 Cost analysis

All figures are estimates built on the §13.1 design point and on assumptions that Phase 1 must measure (§16.2).

**Assumptions:**

- 2 B messages per day.
- About 2 KB server footprint per message: padded `C` ≈ 1 KB, capsules ≈ 0.5 KB, compact Action Assertion ≈ 0.45 KB. Ciphertext does not compress.
- ScyllaDB replication factor 3.
- 10% of messages reference media, averaging 500 KB of encrypted blob.
- For B and C, 85% of messages are fully acknowledged within a minute. The rest wait an average of 10 days for a slow device.
- Unit costs are about $250 per replicated TB-month on NVMe, fully loaded, and about $21 per TB-month in object storage.

| Cost item | A. Durable | C. Bounded store-and-forward |
|---|---|---|
| Message rows (ScyllaDB) | 4 TB/day logical, 12 TB/day replicated. About 4.4 PB replicated after one year, so about $1.1 M/month and rising by the same amount every year. | About 6 TB logical and 18 TB replicated in steady state. Allowing for index rows and tombstone overhead, 20–60 TB, or about $5–15 k/month. Flat over time. |
| Same, with cold tiering to object storage | About 1.5 PB per year, adding about $30 k/month for each accumulated year. Tiering adds a second read path. | Not needed. |
| E2EE media blobs (S3) | About 100 TB/day, so about 36 PB per year. That adds about $770 k/month for each accumulated year. | Fixed 30-day lifecycle. About 3 PB in steady state, or about $63 k/month. Flat. |
| `MESSAGE_SEND` assertion records | 0.9 TB/day. About 355 TB logical over 13 months, plus the archive. | About 32 TB logical over 35 days. |
| Cluster sizing driver | Storage: hundreds of nodes added per year, with long repairs and slow node replacement. | Throughput: tens of nodes. |
| Write and compaction load | One append per message plus inbox rows. | Roughly double the write operations, because every enqueue is followed by deletes, and a queue workload is tombstone-heavy. |

**Conclusions on cost:**

1. Text history alone does not force the decision. With cold tiering, option A's text storage is affordable.
2. Media and operations do weigh heavily. Durable media grows by tens of petabytes per year, and a multi-petabyte ScyllaDB cluster carries a large operational burden.
3. Option C replaces unbounded growth with a flat cost that tracks DAU. The price is a queue workload on ScyllaDB, which is a known anti-pattern. It is mitigated by day-bucketed partitions, short `gc_grace_seconds` and TTL backstops, and it must be load-tested in Phase 1.
4. Option B saves nothing meaningful over C and keeps an unbounded tail.

### 17.4 Security analysis

| Angle | A. Durable | B. Pure | C. Bounded |
|---|---|---|---|
| **Retention exposure** | A complete archive of every `C` and capsule for every user. Confidentiality depends on E2EE holding indefinitely, with no future flaw in the client, the ratchet, MLS key deletion or the primitives. | Small, except for content pinned by dormant devices, which is the oldest data and the least monitored. | At most 30 days of undelivered content. In practice most content is held for seconds. |
| **Server compromise (T5)** | The attacker takes the whole archive, the full historical communication graph and message sizes in one snapshot. | The attacker takes the current queue, and whatever passes through while they remain. | Same as B, with a hard upper bound on how old the queued data can be. |
| **Legal compulsion** | Pulse can be ordered to produce years of ciphertext and per-message metadata, signed by the sender (§7.5 on non-repudiation). | Pulse can produce only queued content. Assertion metadata is exposed if still retained for 13 months. | Pulse can produce at most 30 days of undelivered ciphertext and 35 days of signed send metadata. Nothing older exists. |
| **Metadata** | A permanent per-message record: sender, conversation, time, size. | Depends on assertion retention. | Per-message metadata expires at 35 days. Only conversation membership, the device ledger and a sequence counter persist. |
| **Backups and snapshots** | Database backups multiply the copies and the retention. | Queue tables must not be backed up. | Queue tables are excluded from snapshots and backups. Durability comes from replication only. |

Four limits apply to these claims:

- **Deletion is not verifiable by clients.** A compromised or compelled server can stop deleting or copy traffic in transit. Store-and-forward limits retrospective exposure. It gives no protection against prospective capture; that protection comes only from E2EE.
- **Deletion is logical first.** ScyllaDB removes data physically only after `gc_grace_seconds` and compaction. The target is physical removal within 48 hours of logical deletion. A canary job alerts on any SSTable in the queue tables older than TTL plus 3 days.
- **No backups means a small loss risk.** If a whole region's queue is lost, undelivered messages are lost. Senders' devices still hold them, and the missing delivery receipts make the failure visible. This is accepted.
- **Metadata does not disappear.** The server still sees every send as it happens (§7.5). Option C shortens how long the record survives.

### 17.5 Recommendation

Adopt **option C**. In concrete terms:

1. Sealed Content, capsules and the forwarded assertion envelope are deleted when the last device in the delivery set acknowledges, or 30 days after acceptance.
2. A device unseen for 30 days is marked dormant and left out of new delivery sets.
3. `MESSAGE_SEND` Action Assertion records are kept for 35 days and are not written to the WORM archive. Only the hourly Merkle root covering them is archived.
4. E2EE media blobs expire 30 days after upload, whatever their delivery state.
5. History moves by device-to-device transfer at link time, or through the manual backup in §19.

Option A is rejected. Its only benefits are convenient history sync and long-range server forensics, and it makes Pulse the custodian of a permanent archive of signed, attributable communication records. Option B is rejected because "until all devices ack" has no bound.

Since Revision 3 there is no public content; every user write that carries content goes through this model.

### 17.6 What "delivered" means

**Delivery set.** At acceptance, the Messaging service snapshots the set of devices that must receive the message: every non-revoked, non-dormant device (E2EE endpoint, including web companions) of every current conversation member, including the sender's sibling devices and excluding the sending device. The set is never extended. A device that joins after acceptance does not receive the message from the server.

**Missing capsules.** If the request lacks a capsule for a device in the set (the §7.4 mid-flight case), the server accepts the message and returns the list of missing devices. The sender's client supplies those capsules against the accepted `assertion_id` with no new prompt.

**Per-device acknowledgment.** A device acks a message only after it has:

1. decrypted the capsule;
2. passed all five checks of §7.3;
3. written the message and its evidence tuple (§17.9) to its local encrypted store.

The ack is an automatic signal. It is session-authenticated with the DPoP proof (T2) and is not biometric-gated. It is distinct from the E2EE delivery receipt shown to the sender, which the server cannot read.

**Negative acknowledgment.** If the capsule cannot be decrypted (session reset, epoch change), the device sends a nack. The row stays queued, and the sender's device is asked to re-encrypt the capsule under §7.4.

**Groups.** MLS produces one capsule per message, stored once with the content. Tracking is still per device. A 1,024-member group can mean a few thousand pending entries per message, and the content is released only when the last one clears or the TTL fires.

```mermaid
sequenceDiagram
    autonumber
    participant S as Sender device
    participant MS as Messaging Service
    participant BAV as BAV
    participant Q as Queue (ScyllaDB)
    participant D1 as Recipient phone
    participant D2 as Recipient tablet (offline)

    S->>MS: message.send {C, capsules, Action Assertion}
    MS->>BAV: VerifyAndConsume
    BAV-->>MS: OK assertion_id (record TTL 35 d)
    MS->>Q: Write queued_messages, message_pending and device_inbox rows for the delivery set
    MS-->>S: message.ack
    MS-)D1: message.new
    D1->>D1: §7.3 checks, persist locally
    D1->>MS: delivery ack
    MS->>Q: Delete D1 inbox and pending rows
    Note over Q,D2: Content stays, D2 still pending
    alt D2 reconnects within 30 days
        MS-)D2: message.new
        D2->>MS: delivery ack
        MS->>Q: Pending set empty, delete content
    else 30 days pass
        MS->>Q: Reaper deletes content, capsules and pending rows
        MS-)S: message.expired notice for D2
    end
```

**Concurrency.** Two final acks can race, and each may see the other's pending row. In that case neither deletes the content. The reaper and the 31-day table TTL are the backstop, so the worst case is that content lives until its TTL and not until the last ack.

### 17.7 Undelivered-queue TTL and expiry

| Parameter | Value | Rationale |
|---|---|---|
| Queue TTL | 30 days from acceptance | Matches the existing `device_inbox` TTL (§10.3). Shorter values lose messages over ordinary absences. |
| Table TTL backstop | 31 days | Deletes anything the reaper misses. |
| Dormancy threshold | 30 days since `last_seen_at` | After a full TTL of silence the device would receive nothing anyway. |
| E2EE media blob lifetime | 30 days from upload | The server holds no reference from message to blob. Devices must download within the window. |

**At expiry** the reaper does the following:

1. It reads the remaining pending devices for the message.
2. It deletes the content, the capsules and the pending rows.
3. It queues a `message.expired` notice to the sender's devices, naming the devices that never received the message. The sender's UI shows "Not delivered to Bob's tablet".
4. It never re-sends. Sending again is a new `MESSAGE_SEND` with a new biometric prompt, because the old challenge and the timestamp window are long gone.

**On the late device's side:**

- A device that reconnects after a gap sees missing `conversation_seq` values and shows "N messages were not delivered to this device".
- A dormant device, on reconnecting, is reactivated and told to restore from a sibling device or a §19 backup.
- The MLS client may also need to rejoin through an external commit if its epoch state is too old.

### 17.8 What the server still keeps

| Data | Retention | Why |
|---|---|---|
| Sealed Content `C`, capsules, forwarded assertion envelope | Until the final ack, at most 30 days | Delivery only |
| `MESSAGE_SEND` Action Assertion record (credential, conversation, `content_hash`, signature, timestamps, `bav_receipt_sig`) | 35 days, in `message_assertions`, outside the WORM archive | Covers the whole queue lifetime, so every queued row has a server-side record. Also serves abuse velocity signals, the "Verified activity" screen and the auditor. |
| Consumed challenge and idempotency result | 24 hours (§10.2, §11.10) | Replay protection and lost-response retries |
| Per-credential counter | Life of the credential | §4.6 step 8 |
| Hourly Merkle root over message assertions | Audit retention period | Tamper evidence for the 35-day window, without per-message records |
| Conversation, membership, `next_seq`, encrypted title, MLS epoch | Life of the conversation | Routing and authorization |
| Device ledger and key-transparency log | Permanent | Recipients and reporters must verify old assertions against historical keys |
| Rejection events | 90 days (§14.2) | Abuse detection |

The server no longer keeps `media_refs`, the `kind` hint, `last_message_at` or `last_read_msg_id`. Read state syncs between a user's own devices as E2EE control messages.

The 35-day figure replaces the 13-month default of §14.2 for `MESSAGE_SEND`, and `MESSAGE_SEND_GRACE` follows `MESSAGE_SEND` (35 days, in `message_assertions`). `CALL_PLACE`, `CALL_ANSWER` and management assertions keep 13 months. This needs legal confirmation per jurisdiction (§16.1 item 8). Where a law mandates longer retention of traffic data, the longer period applies there, and the transparency report says so.

### 17.9 Functions that used to rely on stored ciphertext

**Evidence tuple.** Each client keeps, for every message it holds: the padded plaintext `P`, the opening `r`, the content key `K_c`, the header of `C` (`ver`, `commit`, `iv`), and the full Action Assertion with its `bav_receipt_sig`. This amends the backups row of §7.5, which omitted `K_c`. With `K_c`, anyone given the tuple can rebuild `C` deterministically and recompute `content_hash`.

| Function | How it works without stored ciphertext |
|---|---|
| **Abuse reporting (§14.1 franking)** | The report is self-contained. The reporter discloses the evidence tuple. The server rebuilds `C`, checks `SHA-256(C)` against the signed `content_hash`, checks `commit = HMAC-SHA256(r, P)`, verifies the ASK signature against the device ledger as of the assertion timestamp, and verifies `bav_receipt_sig`. No stored message or assertion record is needed, so a report still works after 35 days. |
| **Offline auditor (§4.6)** | It samples queued rows and re-verifies both the signature and the content binding while `C` exists. For 35 days it can still re-verify signatures on assertion records. After that it has nothing to check for messages. The nightly reconciliation job (§14.2) changes to "every `queued_messages` row references a valid `message_assertions` row". A second job checks that deletion is really happening. |
| **Idempotency (§11.10)** | Unchanged in mechanism. It depends on the consumed challenge and the stored result, not on the message row. A retry that arrives after the content was delivered and deleted returns the original result and does **not** enqueue the message again. |
| **Capsule re-delivery (§7.4)** | Allowed only while the content row exists and only for devices in the delivery set. This is always the case when it matters, because a device that needs a new capsule has not acked, so the content is still held. |
| **Recipient verification (§7.3)** | Unchanged. All five checks run at receipt, when `C`, the capsule and the assertion are all present, and they are a precondition for the ack. Later re-verification, such as after a backup restore, uses the evidence tuple and the ledger. |
| **Disputes ("I did not send that")** | After 35 days Pulse holds no record. The evidence is on the participants' devices. This is a real loss of server-side forensic ability, stated here plainly. |
| **Message deletion (§2.3)** | The server has nothing to soft-delete. "Delete for everyone" becomes an E2EE control message that recipients' clients honour. If the message is still queued, the server also drops it. The 30-day server-side restore no longer applies to messages. |

### 17.10 History sync and new-device setup

The server cannot supply history. `GET /v1/conversations/{id}/messages` (§11.9) now returns only the calling device's undelivered queue.

| Situation | Outcome |
|---|---|
| Existing devices, going forward | They stay in sync. Sibling devices are in every delivery set, so sent and received messages reach all of them. |
| Linking a new device (§6.4) | The device starts empty. Because an existing device is present for the QR approval, the link flow offers a **direct history transfer**: an E2EE stream between the two devices, relayed by the server without being stored. The new device re-verifies each message from its evidence tuple. Media that is still on the old device transfers too. |
| Web or desktop companion that lost its local storage | It re-syncs from the phone over the inter-device channel. |
| Recovery with no remaining device (§6.5) | Server-side history does not exist. The user imports a manual encrypted backup (§19) or starts empty. That backup is text-only, so media older than 30 days that exists on no device is lost. |
| A device offline for more than 30 days | It has a gap. It fills the gap from a sibling device or a §19 backup. |

This is the largest UX cost of the decision. Onboarding should state it and point users to a second device (§6.4) and to §19.

### 17.11 Consequential changes to earlier sections

| Section | Change |
|---|---|
| §2.3 | The message-delete row follows §17.9. |
| §7.5 | The backups row adds `K_c`. The forward-secrecy row already matches this section. |
| §8.3 | The Messaging Service owns `conversations`, `conversation_members` and the queue tables of §17.12. It no longer owns a message archive. |
| §10.2 | `MESSAGE_SEND` rows go to `message_assertions` (§17.12), not `action_assertions`. |
| §10.3 | Replaced by §17.12. |
| §10.4 | (Removed in Revision 3.) Message reactions travel through the same queue. |
| §10.6 | The invariant for messages reads: "every queued message row carries a non-null `assertion_id` that resolves in `message_assertions`". |
| §13.2, §13.3 | Message storage sizing is replaced by the queue figures of §17.3. "Message assertions stored inline with the message row" now holds only while the message is queued. |
| §14.2 | Retention for `MESSAGE_SEND` assertions is 35 days with no WORM copy. |

### 17.12 Replacement for §10.3 Messaging

```sql
-- PostgreSQL. Routing and authorization state only; no per-message data.
CREATE TABLE conversations (
    id              UUID PRIMARY KEY,
    kind            TEXT        NOT NULL CHECK (kind IN ('DIRECT','GROUP')),
    e2ee_protocol   TEXT        NOT NULL CHECK (e2ee_protocol IN ('SIGNAL_DR','MLS')),
    direct_key      TEXT        UNIQUE,     -- 'lowUserId:highUserId' for DIRECT; dedupes 1:1 chats
    title_enc       BYTEA,                  -- group title, encrypted to members
    mls_epoch       BIGINT,
    next_seq        BIGINT      NOT NULL DEFAULT 1,   -- allocator for conversation_seq (gap detection)
    created_by      UUID        NOT NULL REFERENCES users(id),
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
    -- last_message_at removed: clients order conversations from local history
);

CREATE TABLE conversation_members (
    conversation_id   UUID        NOT NULL REFERENCES conversations(id),
    user_id           UUID        NOT NULL REFERENCES users(id),
    role              TEXT        NOT NULL DEFAULT 'MEMBER'
                      CHECK (role IN ('OWNER','ADMIN','MEMBER')),
    joined_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
    left_at           TIMESTAMPTZ,
    muted_until       TIMESTAMPTZ,          -- needed server-side to suppress pushes
    -- last_read_msg_id removed: read state syncs between own devices as E2EE control messages
    PRIMARY KEY (conversation_id, user_id)
);
CREATE INDEX conversation_members_user_idx
    ON conversation_members (user_id) WHERE left_at IS NULL;

-- Dormancy flag for delivery-set computation (amends §10.1 devices).
ALTER TABLE devices ADD COLUMN dormant_since TIMESTAMPTZ;   -- set when last_seen_at is older than 30 days
```

```sql
-- ScyllaDB (CQL). All tables below are excluded from snapshots and backups.

-- One row per accepted message, held only until the delivery set has fully acked or the TTL fires.
CREATE TABLE queued_messages (
    message_id         timeuuid PRIMARY KEY,
    conversation_id    uuid,
    conversation_seq   bigint,
    sender_user_id     uuid,
    sender_device_id   uuid,
    assertion_id       timeuuid,     -- required; the service rejects writes without a BAV OK
    sealed_content     blob,         -- C (§7.2); the server cannot decrypt it
    content_hash       blob,         -- SHA-256(C) == message_assertions.content_hash
    assertion_envelope blob,         -- compact Action Assertion + bav_receipt_sig, forwarded to recipients
    group_capsule      blob,         -- MLS PrivateMessage carrying the Key Capsule; NULL for Signal 1:1
    mls_epoch          bigint,
    server_ts          timestamp,
    expires_at         timestamp     -- server_ts + 30 days; the reaper acts at this time
) WITH default_time_to_live = 2678400     -- 31 days: backstop if the reaper or the final-ack delete is missed
  AND gc_grace_seconds = 86400;

-- Delivery set still outstanding for a message. An empty partition means the content can be deleted.
CREATE TABLE message_pending (
    message_id   timeuuid,
    device_id    uuid,
    user_id      uuid,
    nack_count   int,                -- capsule re-delivery requests (§7.4)
    PRIMARY KEY ((message_id), device_id)
) WITH default_time_to_live = 2678400
  AND gc_grace_seconds = 86400;

-- Per-device delivery queue. Rows are deleted on ack. Day buckets bound tombstone scans.
CREATE TABLE device_inbox (
    device_id        uuid,
    day              date,
    item_id          timeuuid,
    frame_kind       text,           -- MESSAGE | CONTROL | NOTICE
    message_id       timeuuid,       -- MESSAGE: points at queued_messages
    conversation_id  uuid,
    conversation_seq bigint,
    capsule          blob,           -- per-device Double Ratchet capsule (Signal 1:1); NULL for MLS
    inline_payload   blob,           -- CONTROL: E2EE receipt/read-sync/delete frame; NOTICE: message.expired etc.
    PRIMARY KEY ((device_id, day), item_id)
) WITH CLUSTERING ORDER BY (item_id ASC)
  AND default_time_to_live = 2678400
  AND gc_grace_seconds = 86400;

-- Work list for the expiry reaper: which messages reach their 30-day limit in a given hour.
CREATE TABLE queue_expiry (
    expiry_hour  timestamp,
    shard        smallint,           -- message_id hash mod 256; spreads the partition
    message_id   timeuuid,
    PRIMARY KEY ((expiry_hour, shard), message_id)
) WITH default_time_to_live = 2764800;    -- 32 days

-- MESSAGE_SEND Action Assertions. Same shape as action_assertions (§10.2), with 35-day retention
-- and no WORM archive copy. Only hourly Merkle roots over these rows are archived.
CREATE TABLE message_assertions (
    user_id            uuid,
    day                date,
    assertion_id       timeuuid,
    device_id          uuid,
    credential_id      uuid,
    challenge_id       uuid,
    action_type        text,         -- always MESSAGE_SEND (includes message reactions)
    target_id          text,         -- conversation_id
    content_hash       blob,         -- SHA-256(C)
    payload_hash       blob,
    client_ts          timestamp,
    signature          blob,
    authenticator_data blob,
    client_data_json   blob,
    uv_verified        boolean,
    sign_count         bigint,
    verified_at        timestamp,
    bav_receipt_sig    blob,
    resource_id        text,         -- message_id
    PRIMARY KEY ((user_id, day), assertion_id)
) WITH CLUSTERING ORDER BY (assertion_id DESC)
  AND default_time_to_live = 3024000;     -- 35 days

CREATE TABLE message_assertions_by_id (
    assertion_id timeuuid PRIMARY KEY,
    user_id      uuid,
    day          date
) WITH default_time_to_live = 3024000;
```

**Write and delete paths:**

- **Accept.** After the BAV returns `OK`, the service allocates `conversation_seq`. It then writes `queued_messages`, one `message_pending` row and one `device_inbox` row per device in the delivery set, and one `queue_expiry` row.
- **Ack.** Delete the device's `device_inbox` and `message_pending` rows. Then read the `message_pending` partition; if it is empty, delete the `queued_messages` row.
- **Nack.** Increment `nack_count` and ask the sender's device for a fresh capsule (§7.4). The new capsule overwrites the device's `device_inbox` row. After 5 nacks the device is told to restore the message from a sibling device, and its pending row is cleared.
- **Expiry.** The reaper walks `queue_expiry` for the hour just passed. For each message that still has a `queued_messages` row, it reads the pending devices, deletes the content and the pending rows, and enqueues a `NOTICE` row for the sender's devices. The 31-day table TTLs remove anything the reaper misses.
- **Device revocation or dormancy.** The device's inbox and pending rows are deleted. Content that it alone was holding is released by the same empty-partition check.

**Notes on the model:**

- No table holds per-message data beyond 35 days, and none holds content beyond 31 days.
- `queued_messages` is keyed by `message_id` alone, so there is no server-side per-conversation message index to enumerate. The only per-conversation state is `next_seq`.
- The `messages` table and its `media_refs` and `kind` columns from §10.3 are removed and have no replacement.
- The row counts for large groups (one pending and one inbox row per device per message) and the tombstone behaviour of these tables are the main performance unknowns. Both must be load-tested in Phase 1 at the §13.1 design point.

## 18. Audio & Video Calls

### 18.1 Scope and position

Pulse adds end-to-end encrypted audio and video calls, 1:1 and group. The biometric rule is symmetric:

- the caller authorizes placing the call with a fresh biometric (`CALL_PLACE`);
- every callee authorizes answering or joining with a fresh biometric (`CALL_ANSWER`).

The server enforces both, and the peer's client verifies both before any media key exists.

**What the biometric covers.** A call is a stream, not a discrete write. Each assertion authorizes *establishing* one specific media session, identified by call id, DTLS fingerprint and ephemeral key. It does not authorize each media frame. After connection, frames are authenticated by keys that can only be derived from values inside the two biometric signatures. A person who takes an unlocked phone mid-call can keep talking until hang-up. A call is therefore the one place in Pulse where a biometric authorizes an open-ended session; §18.8 bounds it by requiring fresh approval for anything that widens it.

**Changes to earlier sections.**

- The list of gated action types gains `CALL_PLACE` and `CALL_ANSWER`, in the enumerations in §2.3, §4.4, §10.2 and §11.2. The complete list is then `MESSAGE_SEND`, `MESSAGE_SEND_GRACE`, `CALL_PLACE` and `CALL_ANSWER`.
- §15 listed calls as out of the MVP. Recommended placement: 1:1 calls in Phase 3, group calls in Phase 4.

### 18.2 Architecture

| Component | Role | Sees |
|---|---|---|
| **Call Service** (Go, new domain service) | Call state machine, ring fan-out, SFU admission tokens and TURN credentials. Follows the write-path contract of §8.4: recompute `content_hash`, `BAV.VerifyAndConsume`, persist with `assertion_id`. | Call metadata, sealed offer and answer ciphertext, assertions. No SDP secrets, no media keys. |
| **WebSocket Gateway** (existing) | Carries all signaling frames (`call.place`, `call.ring`, `call.answer`, ICE candidates). Drops `call.place` and `call.answer` frames that lack an assertion envelope. | Opaque frames |
| **Notification Service** (existing) | Sends VoIP pushes (PushKit on iOS, high-priority FCM on Android) to devices with no live socket. | Push payload wrapped under a per-device push-encryption key, so APNs and FCM see opaque bytes |
| **STUN / TURN** (coturn fleet, new) | NAT discovery and UDP/TCP/TLS relay. Credentials are short-lived (HMAC, 10-minute TTL) and issued only against a BAV-accepted call. | Encrypted packets, IP addresses, sizes, timing |
| **SFU** (new, group calls only) | Selective forwarding with simulcast layer selection. Terminates DTLS-SRTP hop-by-hop. Admits a client only with a Call Service admission token bound to `(call_id, credential_id, client DTLS fingerprint)`. | RTP headers and SFrame ciphertext. It cannot decrypt audio or video. |
| **BAV** (existing) | Verifies `CALL_PLACE` and `CALL_ANSWER` assertions exactly like any other action type. | As in §4.6 |

**Media encryption layers.**

1. **Transport: WebRTC with DTLS-SRTP.**
   - In 1:1 calls the DTLS session runs peer to peer, directly or through TURN (TURN relays packets and does not terminate DTLS).
   - In group calls each client's DTLS session terminates at the SFU, so on its own it is hop-by-hop.
2. **End to end: SFrame (RFC 9605)**, cipher suite `AES_256_GCM_SHA512_128`, applied per encoded frame before packetization.
   - Native clients use libwebrtc's frame encryptor and decryptor hooks.
   - Web clients use encoded transforms (insertable streams) in a worker.
   - SFrame is mandatory in both topologies. In 1:1 it is defense in depth and keeps one code path. In group calls it is the only layer that keeps the SFU out.
3. **Signaling** is end-to-end encrypted with the Sealed Content and Key Capsule envelope of §7.2. Offers, answers and ICE candidates travel through the conversation's Double Ratchet sessions (1:1) or MLS group (group). The server never sees DTLS fingerprints, ICE credentials or ephemeral keys for 1:1 calls.

**Topology.**

- 1:1 calls attempt a direct path first.
- Calls between non-contacts, and calls from users who enable "always relay", are forced through TURN so the peer never learns the user's IP address.
- Group calls always use the SFU.

**Fail-closed scope.** A BAV outage blocks new calls and joins. It does not tear down established calls, because the media plane has no BAV dependency.

### 18.3 New gated action types

| Action | Action type | `target_id` | Prompt text (example) |
|---|---|---|---|
| Place a 1:1 call or start a group call | `CALL_PLACE` | `conversation_id` | "Video call Maya" |
| Answer a 1:1 call, or join a group call (ringing or in progress) | `CALL_ANSWER` | `call_id` | "Answer video call from Maya" |

Both use the wire format of §11.2 unchanged. Only the `content_hash` input is new.

**Sealed offer and answer (1:1).** These are built as Sealed Content `C` per §7.2 from plaintext `P`:

```json
// P_offer (caller)                         // P_answer (callee)
{                                           {
  "call_id": "call_01J9…",                    "call_id": "call_01J9…",
  "media": ["audio", "video"],                "media": ["audio", "video"],
  "dtls_fingerprint": "sha256:6b1f…",         "dtls_fingerprint": "sha256:c07a…",
  "ice": { "ufrag": "…", "pwd": "…" },        "ice": { "ufrag": "…", "pwd": "…" },
  "e_pub": "x25519:b64url(32B)"               "e_pub": "x25519:b64url(32B)"
}                                           }
```

- `dtls_fingerprint` is the hash of a certificate generated for this call only.
- `e_pub` is an ephemeral X25519 key generated for this call only. Its private half stays in memory and is erased at hang-up.

**`content_hash` inputs.** The server recomputes these from the request body:

| Action type | `content_hash` input |
|---|---|
| `CALL_PLACE` (1:1) | `JCS({call_id, kind:"DIRECT", media, offer_hash: SHA-256(C_offer)})` |
| `CALL_ANSWER` (1:1) | `JCS({call_id, place_action_hash, media, answer_hash: SHA-256(C_answer)})` |
| `CALL_PLACE` (group) | `JCS({call_id, kind:"GROUP", media, mls_epoch, key_fp, offer_hash: SHA-256(C_offer)})` |
| `CALL_ANSWER` (group) | `JCS({call_id, place_action_hash, media, mls_epoch, key_fp, leaf_index, dtls_fingerprint})` |

- `call_id` is a UUIDv7 chosen by the caller. It also serves as the idempotency key for the call.
- `place_action_hash` is the `action_hash` (§11.1) of the caller's `CALL_PLACE` assertion. It ties each answer to one specific signed offer, so an answer cannot be moved to another call.
- `key_fp` and `leaf_index` are defined in §18.4.
- In the group `CALL_ANSWER`, `dtls_fingerprint` is the joiner's client certificate toward the SFU, sent in clear because the SFU sees it anyway. The admission token works only for that certificate.

**Example signed payload (`CALL_ANSWER`, 1:1):**

```json
{
  "v": 1,
  "user_id": "usr_52c9d0",
  "credential_id": "cred_01J0BOB7K2",
  "action_type": "CALL_ANSWER",
  "target_id": "call_01J9QK2M7T",
  "content_hash": "sha256:4be1…",
  "nonce": "Xr7c…",
  "client_ts": "2025-06-01T12:30:21.007Z",
  "counter": 977
}
```

### 18.4 Key schedule: binding media to the biometric approvals

**1:1 calls.**

```text
dh            = X25519(e_priv_self, e_pub_peer)
call_secret   = HKDF-SHA256(ikm = dh,
                            salt = place_action_hash || answer_action_hash,
                            info = "PULSE-CALL-v1")
k_a2b, k_b2a  = HKDF-Expand(call_secret, "sframe" || direction)     ← SFrame base keys
```

The chain of commitment for each side is:

ASK signature → `content_hash` → `offer_hash` or `answer_hash` → `C` → `commit` → `P`, which contains `e_pub` and `dtls_fingerprint`.

Consequences:

- **Each client checks the DTLS handshake.** The peer certificate must hash to the `dtls_fingerprint` inside the peer's signed plaintext. A mismatch aborts the call.
- **The SFrame keys are bound to both approvals.** They can only be derived by a party holding an ephemeral private key whose public half sits inside a biometric-released signature. They are salted with both action hashes, so they are unique to this pair of approvals.
- **A compromised server cannot interpose.** It has no ASK, so it cannot substitute `e_pub` or a fingerprint (same argument as §7.3).
- **Stolen Signal keys do not help.** Malware holding the non-gated Signal keys can read the sealed offer. It cannot compute `dh` and cannot place or answer a call. Call confidentiality therefore has its own forward secrecy, independent of the ratchet.

**Group calls.** Keys come from the conversation's MLS group:

```text
call_base(E)   = MLS-Exporter("pulse-call-v1",    call_id, 32)   at epoch E
key_fp(E)      = SHA-256(MLS-Exporter("pulse-call-fp-v1", call_id, 32))
sender_key     = HKDF-Expand(call_base(E), "sframe" || leaf_index)
SFrame KID     = (E mod 2^16) || leaf_index
```

- `key_fp` is a public commitment to the epoch's call key. It reveals nothing about `call_base`. Each join assertion signs `(mls_epoch, key_fp, leaf_index)`, so other participants can check that the joiner holds the same key they do, at a leaf whose MLS signature key is cross-bound to the signing credential (§6.2 step 5).
- When the MLS epoch advances mid-call (a member is added to or removed from the conversation, or a key update occurs), all participants re-derive and switch KID. This is protocol maintenance (§7.4) and needs no new biometric. The join assertion was bound to the join epoch, and continuity afterwards rests on MLS.
- **DTLS fingerprints do not give end-to-end binding in group calls**, because DTLS ends at the SFU. The end-to-end binding is the SFrame key commitment.
- **Confidentiality boundary.** Any current member of the conversation can derive `call_base`, whether or not they joined the call. The SFU forwards media only to admitted participants. A conversation member colluding with the server could still decrypt a call they did not join. This is accepted for now. A per-call MLS subgroup would close it and is listed in §18.15.

### 18.5 Verification before ringing and before media

**Callee side: before the ring UI may say "biometrically verified".** The receiving client runs these checks locally, with no network round trip, using the cached device ledger:

1. Decrypt the Key Capsule. Check that `SHA-256(C_offer)` equals the capsule's hash and the `offer_hash` that reproduces the signed `content_hash`. Check `commit` (§7.3 steps 1–2).
2. Verify the `CALL_PLACE` signature against the caller's ASK from the device ledger. The credential must be ACTIVE at `client_ts`.
3. Check that `action_type` is `CALL_PLACE`, `target_id` is this conversation, and `call_id` in `P_offer` equals the signed `call_id`.
4. Check that the capsule arrived on the Signal session or MLS leaf cross-bound to that credential.
5. **Freshness.** `client_ts` is at most 90 s old by the local clock, and `call_id` has not been seen before. This stops a server from holding a signed offer and making the phone ring hours later.

Outcomes:

- All checks pass: the device rings and shows the caller with the verified badge.
- Checks 1–4 fail: the device does not ring and the event is reported (same rule as §7.3: never shown as unverified).
- Only check 5 fails (the offer is authentic but stale): no ring. It is recorded as a verified missed call.

**Caller side: before any media flows.** The caller's client runs the same checks on the `CALL_ANSWER` assertion, plus a check that `place_action_hash` equals its own. Only then does it derive `call_secret`, complete DTLS and open the microphone path. The call screen shows "Answered — biometrically verified" for the whole call.

**Server side.** BAV verifies each assertion as in §11.2. The Call Service adds the authorization checks:

- the caller may call the target (membership, blocks, limits in §18.10);
- the answerer is a ringed member;
- the call is `RINGING` (or `ACTIVE` for a group join);
- `place_action_hash` matches the stored value.

### 18.6 Ringing, timeouts, challenge TTL and missed calls

| Parameter | Value (default) | Notes |
|---|---|---|
| Caller challenge | Standard 60 s TTL (§11.4), bound to `CALL_PLACE` | Consumed at submission, before ringing starts. Ringing time never touches it. |
| Ring timeout | 45 s from `CALL_PLACE` acceptance | Then the state becomes `MISSED`. |
| Callee challenge | Bound to `CALL_ANSWER`, 60 s TTL | Carried in the `call.ring` frame. If the device was woken by push, it is fetched when the socket connects. The client silently replaces it if fewer than 10 s remain when the user taps Answer. A challenge has no authority without the ASK (§11.4). |
| Answering extension | One extension of 30 s | The session-only signal `call.answering` is sent when the user taps or slides to answer. It covers device unlock plus the biometric prompt. The caller sees "Verifying…". It is an ungated signal like a typing indicator and grants nothing. |
| Multi-device ringing | All of the callee's ACTIVE devices ring | The first accepted `CALL_ANSWER` wins. Later ones get `409 CALL_ALREADY_ANSWERED` with their challenge consumed. Sibling devices stop ringing when they receive `call.answered` and verify that the assertion belongs to their own account's ledger. |
| Glare | Both parties place a call to each other at once | The lower `call_id` survives. The other client auto-cancels and prompts its user to answer. |

**Session-only call controls.** Decline, cancel (the caller hangs up while ringing) and hang-up need only the session. They end or prevent communication and create nothing attributed to the user. This puts them in the same class as deletes (§2.3). The residual risk matches T1: someone holding the unlocked phone can decline or end calls.

**Missed calls.** A missed-call entry is the callee's stored, verified `CALL_PLACE` assertion. It needs no extra assertion and shows the verified badge. For offline devices, the sealed offer and assertion are queued like a message and delivered on reconnect. They arrive stale under check 5, so the device shows a missed call and never rings. There is no voicemail. Leaving a voice note is a `MESSAGE_SEND`.

### 18.7 Group calls

- **Start.** One member sends `CALL_PLACE` with `kind: GROUP`. The sealed offer is one MLS application message for the current epoch.
- **Ringing.** Groups of up to 32 members ring. Larger groups get a silent "Call started" notification and a Join banner, to prevent ring floods.
- **Join.** Every participant other than the starter submits `CALL_ANSWER`, whether they answer the ring or join a call in progress. The Call Service returns a 30-second SFU admission token after BAV accepts. Late joiners receive the original `CALL_PLACE` assertion with the call state and verify it first.
- **Roster verification.** The Call Service forwards each join assertion to all participants in `call.participant_joined`. A client renders audio or video for a `leaf_index` only after verifying that participant's assertion. Frames from an unverified leaf are discarded even if they decrypt. Each tile carries the verified badge.
- **Limits.** 32 concurrent participants per call. The SFU forwards at most 9 video streams per receiver, with simulcast.
- **Rejoin.** A participant whose media is lost for more than 30 s, or who moves the call to another device, must submit a new `CALL_ANSWER`. An ICE restart within 30 s on the same DTLS identity does not need one.

### 18.8 Mid-call actions

The rule: **anything that widens who is contacted or what is disclosed in the user's name needs a fresh biometric. Anything within what was already approved does not.**

Widening actions use a biometric-signed **management assertion** (`mgmt_type = CALL_MODIFY`). It goes through the same BAV pipeline as device linking (§6.4) and group changes (§7.4). Its `target_id` is the `call_id` and it carries a hash of the modification.

| Mid-call action | Fresh assertion? | Reason |
|---|---|---|
| Mute or unmute, speaker, hold, switch camera | No | Local device state within approved media. |
| Camera off, and back on, in a call the user approved as video | No | `media` in the user's signed payload already includes video. |
| **Upgrade audio → video** (first camera use in a call the user approved as audio-only) | **Yes**, `CALL_MODIFY {add_media: "video"}` | Discloses a new medium. The peer's client shows incoming video only after verifying it. The peer's own camera stays off until they approve their own upgrade. |
| **Start screen share** | **Yes**, every time sharing starts | Highest disclosure risk. Stopping is ungated. |
| **Ring another member into the call** | **Yes**, `CALL_MODIFY {ring: [user_id]}` from the inviter. The invitee joins with `CALL_ANSWER`. | A ring is a contact made in the inviter's name. |
| **Add someone who is not in the conversation** | **Yes**: the group membership change already requires a management assertion (§7.4). Then the row above applies. | In a 1:1 call this first creates a group conversation. |
| MLS epoch re-key, ICE restart, simulcast layer changes | No | Protocol maintenance (§7.4). |
| Hang up, leave | No | Session only (§18.6). |

These prompts are rare within a call, so they add little fatigue.

### 18.9 CallKit, ConnectionService and lock-screen answering

**Invariant.** The OS call UI's answer control is an *intent to answer*, not an answer. No media session exists until the callee's `CALL_ANSWER` assertion is signed after a biometric match and accepted by BAV. The device passcode never authorizes an answer.

**iOS (PushKit + CallKit).**

- A VoIP push must be reported to CallKit immediately, so the client reports the incoming call first and runs the §18.5 checks in parallel. The CallKit screen shows the caller's name only. If verification fails, the client ends the reported call at once and logs it. The "biometrically verified" badge appears only in Pulse's own UI.
- When the user answers on CallKit's screen, the client receives `CXAnswerCallAction`, sends `call.answering`, and requests the ASK signature. The action is fulfilled only after the server accepts the assertion; otherwise it is failed and the call ends.
- **Locked device.** The ASK is `WhenPasscodeSetThisDeviceOnly` and cannot sign while the device is locked. With Face ID, the unlock and the signing prompt are two matches, usually back to back. With Touch ID the user touches twice. If the device cannot present the biometric sheet over the lock screen, the user is taken to the app after unlock. The 30 s answering extension (§18.6) covers this. A passcode unlock re-arms the sensor but the signature still needs a biometric.
- The audio session is not activated and the microphone is not opened until the assertion is accepted.

**Android (ConnectionService / Telecom, full-screen intent).**

- The incoming-call activity uses a full-screen intent with `setShowWhenLocked(true)`. On Answer, `BiometricPrompt` with the `CryptoObject` is shown.
- Keys are created with `setUnlockedDeviceRequired(true)` (§6.2), so the device must be unlocked first. The client calls `requestDismissKeyguard`, then prompts. The connection moves to `ACTIVE` only after server acceptance.
- Answer buttons on notifications, Bluetooth headsets, wearables and car head units trigger the same flow: they send `call.answering` and the phone shows the prompt. They cannot complete an answer themselves.

**Consequences, stated honestly.**

- Answering takes about 1–3 s longer than on a conventional app, more from a locked phone. Phase 0-style measurements are needed on real devices before launch.
- Hands-free answering (CarPlay, Android Auto, headset button) is not possible without touching or looking at the phone. This is a safety and accessibility cost that product must accept or address (§18.15).
- Platform behavior for biometric sheets over the lock screen varies by OS version and vendor. It needs a compatibility matrix.

### 18.10 Abuse and spam calling

A ring is more intrusive than a message, so limits are tighter. They extend §14.1.

| Control | Value (default) |
|---|---|
| `CALL_PLACE` rate | 10/min and 60/h per user. New accounts get 25% for 7 days. |
| Calls to non-contacts | 5 distinct non-contacts per day. Unknown callers do not ring by default: they produce a silent verified missed call ("silence unknown callers" on by default). |
| Repeat ringing | After 3 unanswered or declined calls to the same user in 10 min, a 10-minute cooldown. |
| Group rings | Ring only in groups of ≤ 32. One group `CALL_PLACE` per conversation per 2 min per user. |
| Blocks | A blocked caller's `CALL_PLACE` gets `403 FORBIDDEN_TARGET` before any ring fan-out. |
| TURN and SFU | Credentials only against an accepted call; per-allocation bitrate caps; one allocation per `(call_id, credential_id)`. |
| Risk signals | Call-to-answer ratio, median call duration, non-contact fan-out. They feed the Abuse / Risk Service, which can refuse `CALL_PLACE` challenges. |
| Reporting | The callee can report from the ring screen or the missed-call entry. The report discloses the signed `CALL_PLACE` assertion, which proves the caller's key placed that call. Media is never recorded or disclosed. |

### 18.11 Media-plane scaling

These are unmeasured design points, on the §13.1 base of 50 M DAU. They need load testing before spend is committed.

| Metric | Assumption |
|---|---|
| Call minutes | 3 min per DAU per day → 150 M min/day |
| Peak concurrency | ≈ 800 k participants (≈ 300 k 1:1 calls, ≈ 40 k group calls averaging 5) |
| Mix | 70% audio (≈ 40 kbps), 30% video (≈ 1.2 Mbps), mean ≈ 400 kbps per leg |
| Call setup rate | ≈ 3 k `CALL_PLACE` + `CALL_ANSWER` per second at peak. Under 3% of BAV load (§13.1); no BAV change. |
| **TURN** | ≈ 20% of 1:1 calls relayed (more with forced relay) → ≈ 60 k calls, ≈ 50 Gbps. About 60 nodes at 1 Gbps planned load each, anycast, in ≥ 10 regions, N+2 per region. |
| **SFU** | ≈ 200 k participants, ≈ 150 Gbps egress. About 400 participants per 16-core node → ≈ 500 nodes plus 30% headroom. One call lives on one SFU; cascading is deferred. Placement is by region nearest the participant median. |
| SFU CPU | No transcoding and no decryption of payload, so cost is packet forwarding and SRTP only. |
| Egress | ≈ 200 Gbps at peak is the main new cost item in the system. |
| Signaling | Reuses the WebSocket Gateway. A call adds roughly 20 frames. |

**SLOs.**

| SLO | Target |
|---|---|
| `CALL_PLACE` accepted → first ring delivered (online callee) | p95 ≤ 1 s |
| `CALL_ANSWER` accepted → first media frame | p95 ≤ 1.5 s |
| Call setup success (excluding user decline and timeout) | ≥ 99% |
| Media plane availability | 99.9%; an SFU node failure triggers reconnect to another node within 30 s without a new assertion (§18.7) |

### 18.12 Data model additions

The `action_challenges` check constraint (§10.2) gains `'CALL_PLACE','CALL_ANSWER'`.

```sql
-- PostgreSQL. One row per call; no media, no keys.
CREATE TABLE calls (
    id                  UUID PRIMARY KEY,                -- call_id chosen by the caller (UUIDv7)
    conversation_id     UUID        NOT NULL REFERENCES conversations(id),
    kind                TEXT        NOT NULL CHECK (kind IN ('DIRECT','GROUP')),
    media               TEXT[]      NOT NULL,            -- as approved at placement: {audio} or {audio,video}
    caller_id           UUID        NOT NULL REFERENCES users(id),
    caller_device_id    UUID        NOT NULL REFERENCES devices(id),
    place_assertion_id  UUID        NOT NULL UNIQUE,     -- CALL_PLACE assertion
    place_action_hash   BYTEA       NOT NULL,
    offer_hash          BYTEA       NOT NULL,            -- SHA-256(C_offer)
    mls_epoch           BIGINT,                          -- GROUP only
    key_fp              BYTEA,                           -- GROUP only
    state               TEXT        NOT NULL DEFAULT 'RINGING'
                        CHECK (state IN ('RINGING','ACTIVE','ENDED','MISSED','DECLINED','CANCELLED','FAILED')),
    sfu_node            TEXT,                            -- GROUP only
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    ring_expires_at     TIMESTAMPTZ NOT NULL,
    connected_at        TIMESTAMPTZ,
    ended_at            TIMESTAMPTZ,
    end_reason          TEXT,
    CHECK ((kind = 'GROUP') = (mls_epoch IS NOT NULL AND key_fp IS NOT NULL))
);
CREATE INDEX calls_conversation_idx ON calls (conversation_id, created_at DESC);
CREATE INDEX calls_ringing_idx ON calls (ring_expires_at) WHERE state = 'RINGING';

-- One row per join (a rejoin creates a new row).
CREATE TABLE call_participants (
    call_id             UUID        NOT NULL REFERENCES calls(id),
    user_id             UUID        NOT NULL REFERENCES users(id),
    device_id           UUID        NOT NULL REFERENCES devices(id),
    join_seq            INT         NOT NULL DEFAULT 1,
    role                TEXT        NOT NULL CHECK (role IN ('CALLER','CALLEE')),
    assertion_id        UUID        NOT NULL UNIQUE,     -- CALL_PLACE (caller) or CALL_ANSWER
    action_hash         BYTEA       NOT NULL,
    answer_hash         BYTEA,                           -- DIRECT callee: SHA-256(C_answer)
    leaf_index          INT,                             -- GROUP
    dtls_fingerprint    BYTEA,                           -- GROUP only (client→SFU); never stored for DIRECT
    joined_at           TIMESTAMPTZ NOT NULL DEFAULT now(),
    left_at             TIMESTAMPTZ,
    PRIMARY KEY (call_id, user_id, device_id, join_seq)
);

-- Mid-call widening actions (§18.8).
CREATE TABLE call_modifications (
    id                  UUID PRIMARY KEY,
    call_id             UUID        NOT NULL REFERENCES calls(id),
    user_id             UUID        NOT NULL REFERENCES users(id),
    kind                TEXT        NOT NULL CHECK (kind IN ('ADD_VIDEO','SCREEN_SHARE','RING_MEMBER')),
    detail_hash         BYTEA       NOT NULL,
    assertion_id        UUID        NOT NULL UNIQUE,     -- management assertion
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now()
);
```

```sql
-- ScyllaDB (CQL). Per-user call log, including missed calls.
CREATE TABLE call_log (
    user_id          uuid,
    call_id          timeuuid,
    conversation_id  uuid,
    direction        text,        -- OUTGOING | INCOMING
    outcome          text,        -- ANSWERED | MISSED | DECLINED | CANCELLED | ANSWERED_ELSEWHERE
    media            set<text>,
    place_assertion_envelope blob, -- lets the client re-verify the badge
    started_at       timestamp,
    duration_s       int,
    PRIMARY KEY ((user_id), call_id)
) WITH CLUSTERING ORDER BY (call_id DESC)
  AND default_time_to_live = 34128000;   -- 13 months, aligned with §14.2
```

Sealed offers and answers are held only in the per-device delivery queue (`device_inbox`) and deleted on ack or after ring expiry. Invariants: no `calls` row without a `CALL_PLACE` assertion and no `call_participants` row without an assertion (`NOT NULL UNIQUE`). The nightly reconciliation job (§14.2) covers the three new tables. Call records are metadata; retention follows §14.2.

### 18.13 API

Signaling normally runs as WebSocket frames; the REST forms below have identical bodies. Errors follow §11.10.

| REST | WS op | Auth |
|---|---|---|
| `POST /v1/calls` | `call.place` | Session + `CALL_PLACE` assertion |
| `POST /v1/calls/{call_id}/answer` | `call.answer` | Session + `CALL_ANSWER` assertion |
| `POST /v1/calls/{call_id}/modify` | `call.modify` | Session + management assertion |
| `POST /v1/calls/{call_id}/answering` | `call.answering` | Session |
| `POST /v1/calls/{call_id}/decline`, `/cancel`, `/leave` | `call.decline`, `call.cancel`, `call.leave` | Session |
| `POST /v1/calls/{call_id}/signal` | `call.signal` (sealed ICE candidates, renegotiation) | Session; participant only |
| `GET /v1/calls/{call_id}`, `GET /v1/calls?cursor=` | n/a | Session |

**`POST /v1/calls` (`CALL_PLACE`, 1:1)**

```json
// Request
{
  "call_id": "call_01J9QK2M7T",
  "conversation_id": "cnv_01J2A9W4",
  "kind": "DIRECT",
  "media": ["audio", "video"],
  "sealed_offer": "AAEC…",
  "recipient_envelopes": [
    { "device_id": "dev_b0b1", "capsule": "Mwo…" },
    { "device_id": "dev_b0b2", "capsule": "Mwp…" }
  ],
  "action_assertion": {
    "version": 1,
    "format": "pulse-native-v1",
    "credential_id": "cred_01HZX4T9M2Q8",
    "challenge_id": "chl_01J9QK1A",
    "signed_payload": {
      "v": 1,
      "user_id": "usr_8f3a21",
      "credential_id": "cred_01HZX4T9M2Q8",
      "action_type": "CALL_PLACE",
      "target_id": "cnv_01J2A9W4",
      "content_hash": "sha256:7ad0…",
      "nonce": "Jq0e…",
      "client_ts": "2025-06-01T12:30:05.100Z",
      "counter": 4190
    },
    "signature": "MEUCIQ…"
  }
}

// Response 201
{
  "call_id": "call_01J9QK2M7T",
  "state": "RINGING",
  "assertion_id": "aa_01J9QK2N",
  "place_action_hash": "sha256:e19c…",
  "ring_expires_at": "2025-06-01T12:30:50Z",
  "ice_servers": [
    { "urls": ["stun:stun.pulse.example:3478"] },
    { "urls": ["turns:turn-fra.pulse.example:443?transport=tcp"],
      "username": "1748781605:call_01J9QK2M7T", "credential": "b64…", "ttl": 600 }
  ],
  "force_relay": false,
  "next_challenge": { "challenge_id": "chl_01J9QK2P", "nonce": "…", "action_type": "CALL_PLACE", "expires_at": "…" }
}
```

**`call.ring` frame (server → callee devices)**

```json
{
  "op": "call.ring",
  "d": {
    "call_id": "call_01J9QK2M7T",
    "conversation_id": "cnv_01J2A9W4",
    "kind": "DIRECT",
    "media": ["audio", "video"],
    "sealed_offer": "AAEC…",
    "capsule": "Mwo…",
    "place_assertion": { "…": "full CALL_PLACE action_assertion" },
    "ring_expires_at": "2025-06-01T12:30:50Z",
    "answer_challenge": { "challenge_id": "chl_01J9QK3B", "nonce": "Xr7c…", "action_type": "CALL_ANSWER", "expires_at": "2025-06-01T12:31:05Z" },
    "ice_servers": [ { "…": "…" } ]
  }
}
```

**`POST /v1/calls/{call_id}/answer` (`CALL_ANSWER`, 1:1)**

```json
// Request
{
  "media": ["audio", "video"],
  "place_action_hash": "sha256:e19c…",
  "sealed_answer": "AAED…",
  "recipient_envelopes": [ { "device_id": "dev_77c1", "capsule": "Nx1…" } ],
  "action_assertion": {
    "version": 1,
    "format": "pulse-native-v1",
    "credential_id": "cred_01J0BOB7K2",
    "challenge_id": "chl_01J9QK3B",
    "signed_payload": { "…": "as in §18.3: action_type=CALL_ANSWER, target_id=call_01J9QK2M7T" },
    "signature": "MEQCIF…"
  }
}

// Response 200
{
  "call_id": "call_01J9QK2M7T",
  "state": "ACTIVE",
  "assertion_id": "aa_01J9QK3D",
  "answer_action_hash": "sha256:19f4…",
  "connected_at": "2025-06-01T12:30:21.240Z"
}
```

For a group join the request carries `mls_epoch`, `key_fp`, `leaf_index` and `dtls_fingerprint` instead of `sealed_answer`, and the response adds:

```json
{ "sfu": { "url": "wss://sfu-fra-12.pulse.example", "admission_token": "eyJ…", "expires_in": 30 },
  "participants": [ { "user_id": "usr_8f3a21", "leaf_index": 3, "assertion": { "…": "…" } } ] }
```

**`POST /v1/calls/{call_id}/modify`**

```json
{ "modification": { "type": "SCREEN_SHARE" },
  "management_assertion": { "…": "mgmt_type=CALL_MODIFY, target_id=call_01J9QK2M7T, content_hash=sha256(JCS(modification))" } }
```

**Additional error codes**

| HTTP | `code` | Meaning | Client behavior |
|---|---|---|---|
| 409 | `CALL_ALREADY_ANSWERED` | Another device answered first | Stop ringing; show "answered elsewhere" |
| 410 | `CALL_NOT_RINGING` | Ring expired, cancelled or ended | Show missed call |
| 422 | `CALL_PLACE_HASH_MISMATCH` | `place_action_hash` differs from the stored call | Do not retry; security event |
| 409 | `CALL_EPOCH_STALE` | Group join signed for an old MLS epoch | Process commits, re-derive, prompt again |
| 403 | `CALL_NOT_PERMITTED` | Non-contact limit, cooldown or callee settings | Show reason |
| 409 | `CALL_FULL` | 32 participants reached | Show error |

In every rejection after BAV has run, the challenge is consumed and a retry needs a new prompt (§8.4).

### 18.14 Sequence diagram: 1:1 call from place to answer

```mermaid
sequenceDiagram
    autonumber
    actor A as Alice
    participant AA as Alice App
    participant AH as Alice Secure HW
    participant WS as WebSocket Gateway
    participant CS as Call Service
    participant BAV as Biometric Attestation Verifier
    participant NS as Notification Service
    participant BA as Bob App
    participant BH as Bob Secure HW
    actor B as Bob

    A->>AA: Tap Video call
    AA->>AA: Generate call_id, DTLS certificate, ephemeral X25519 key
    AA->>AA: Seal offer (C_offer), compute content_hash and action_hash
    AA->>AH: Request signature (CALL_PLACE)
    AH->>A: Biometric prompt "Video call Bob"
    A->>AH: Face or fingerprint match
    AH-->>AA: Signature
    AA->>AA: Encrypt key capsule per Bob device (Double Ratchet)
    AA->>WS: call.place (sealed offer, capsules, assertion)
    WS->>CS: Forward with session context
    CS->>CS: Authorize (blocks, limits), recompute content_hash
    CS->>BAV: VerifyAndConsume (CALL_PLACE)
    BAV-->>CS: OK assertion_id
    CS->>CS: Insert calls row, state RINGING
    CS-->>AA: 201 RINGING, TURN credentials
    CS->>WS: call.ring to Bob online devices
    CS->>NS: VoIP push to Bob offline devices
    WS-)BA: call.ring (sealed offer, capsule, assertion, answer challenge)
    BA->>BA: Decrypt capsule, check hashes and commit
    BA->>BA: Verify CALL_PLACE signature against Alice device ledger, check freshness
    alt Verification fails
        BA->>BA: Do not ring, report
    else Verified
        BA->>B: Ring, show "Alice, biometrically verified"
        B->>BA: Tap Answer (CallKit or in-app)
        BA->>WS: call.answering (session only)
        WS-)AA: Show "Verifying…"
        BA->>BA: Generate DTLS certificate and ephemeral key, seal answer
        BA->>BH: Request signature (CALL_ANSWER)
        BH->>B: Biometric prompt "Answer video call from Alice"
        B->>BH: Face or fingerprint match
        BH-->>BA: Signature
        BA->>WS: call.answer (sealed answer, capsule, assertion)
        WS->>CS: Forward
        CS->>BAV: VerifyAndConsume (CALL_ANSWER)
        BAV-->>CS: OK assertion_id
        CS->>CS: Insert participant, state ACTIVE
        CS-->>BA: 200 ACTIVE
        CS->>WS: call.answered
        WS-)AA: call.answered (sealed answer, capsule, assertion)
        AA->>AA: Verify CALL_ANSWER signature, place_action_hash, hashes
        AA->>AA: Derive call_secret and SFrame keys
        BA->>BA: Derive call_secret and SFrame keys
        AA-->BA: ICE, then DTLS handshake (direct or via TURN)
        AA->>AA: Check Bob certificate equals signed dtls_fingerprint
        BA->>BA: Check Alice certificate equals signed dtls_fingerprint
        AA-->BA: SRTP carrying SFrame-encrypted media
    end
```

### 18.15 Open questions and risks

1. **Answer latency and abandonment.** Unlock plus biometric on a ringing phone may cause missed calls. Measure before committing; the 30 s extension is a guess.
2. **Hands-free answering.** Not possible under the invariant. Product and legal must decide whether this is acceptable (driving, accessibility). Any exception is an exception to the requirement, like §5.5.
3. **Open-ended session.** A call continues after the phone changes hands. Optional periodic re-verification on long calls was considered and not recommended by default; it interrupts conversation and proves little.
4. **Group-call confidentiality boundary.** Non-joined conversation members can derive the call key (§18.4). A per-call MLS subgroup closes this at the cost of extra commits per join and leave.
5. **Web clients.** As companions (§6.4), browsers cannot sign. The phone signs the assertion, but the ephemeral key and DTLS certificate live in the browser. Whether that is acceptable, or whether web calling waits for attested desktop clients, is undecided.
6. **Lock-screen platform behavior** varies by OS version and vendor, and Apple's CallKit rules for VoIP pushes may change.
7. **Metadata.** Call records and TURN/SFU logs reveal who called whom, when, for how long, and IP addresses. Forced relay hides IPs from peers, not from Pulse.
8. **Non-repudiation.** A signed `CALL_PLACE` is transferable proof that a call was placed (§7.5). It must be disclosed with the messaging disclosure.
9. **Media-plane cost.** The §18.11 figures are assumptions; egress is the dominant cost and must be validated.
10. **Emergency calling.** Pulse calls are not a telephony replacement and cannot reach emergency services. This must be stated in the product.

## 19. Manual Encrypted Backup & Import

### 19.1 Summary

§17 removed message history from the server, so a user who loses every device loses their history. This section adds the only remedy that keeps Pulse out of the custody chain: a **manual, user-initiated, encrypted, text-only backup file** that the user stores wherever they choose and can import in-app later.

The decisions are:

1. **The file never touches Pulse servers.** It is written through the OS document picker to device storage or to a cloud drive the user selects. There is no automatic or scheduled backup.
2. **The file holds evidence tuples, not just text.** Each message is stored as the §17.9 evidence tuple, so the importing device re-verifies every message cryptographically. A backup is not a trusted source of history.
3. **Each file is capped at 256 MB.** History beyond the cap is truncated newest-first by default. The user can instead choose chats or a date range, or write older ranges to further independent files.
4. **Encryption is per-chunk XChaCha20-Poly1305 under a random per-file key.** That key is sealed to a 64-digit **Backup Recovery Key** whose secret half never stays on the device. A passphrase (Argon2id) is an optional second way in.
5. **Export and import each require one biometric prompt.** This gate is enforced by the app, not by the BAV, and is weaker than the gate on writes (§19.7).
6. **The backup contains no keys and no account authority.** Importing one restores readable history only. It does not recover an account, activate a credential or restore any E2EE state. Recovery is still §6.5.

The costs are stated in §19.12. The main one is that a backup file is a long-lived archive of signed, attributable messages without forward secrecy. §17 removed that archive from Pulse, and this feature lets the user recreate it under their own control.

### 19.2 What "text-only" includes

| Included | Detail |
|---|---|
| Message text | The plaintext `P` of each message in the selected chats, 1:1 and group, sent and received. |
| Reactions to messages | Each is a sealed envelope with its own evidence tuple (§7.2) and is stored as its own record. |
| Authorization evidence | Per message: `r`, `K_c`, the header of `C` (`ver`, `commit`, `iv`) and the full Action Assertion with `bav_receipt_sig`. Messages sent under the §18 grace period store whatever evidence §18 defines for them, verbatim. |
| Message metadata | `conversation_id`, `conversation_seq`, sender user and credential IDs, `client_ts`, local receive time. |
| Conversation metadata | Kind, group title, member list and display names as of export time. |
| Media placeholders | Type, file name, size, duration, caption and blob digest. These are already inside `P`. |
| Deletion tombstones | Hashed identifiers of messages the user deleted (§19.10). |
| Ledger pins | For each sender credential referenced, the hash of its device-ledger `ADD` entry (§6.3). |

| Excluded | Why |
|---|---|
| Images, video, voice notes, documents, thumbnails, stickers | Owner requirement. |
| E2EE identity keys, prekeys, ratchet and MLS state, the ASK | The ASK is non-exportable. Exporting the others would allow session cloning and state rollback. |
| Read state, delivery receipts, typing data, drafts | Not history. |
| Settings, contacts, block lists | These are server state or out of scope. |
| Messages with a disappearing timer, and deleted messages | §19.10. |
| Call history | Not in format v1. |

Two clarifications follow from storing `P` exactly:

- **Media keys and pointers remain in the file.** They are part of `P`, and `commit = HMAC-SHA256(r, P)` cannot be re-checked without them. They are harmless once the blob has expired (30 days, §17.7). If a blob is still on the server at import time, the client fetches it. Otherwise the placeholder is all that remains.
- **`P` must never embed media bytes.** §7.2 defines `P` as text or pointers. This section depends on that, so inline previews are prohibited in `P`. Thumbnails are separate blobs.

Padding in `P` must be deterministic so the file can store unpadded text plus the padded length. This is a small amendment to §7.2.

### 19.3 Size limit and what happens beyond it

**Limit: 256 MB per file**, measured on the final encrypted file. The importer rejects larger files.

- **Capacity estimate.** A record is roughly 0.6 KB after compression. Signatures, keys and hashes account for about 300 bytes of that and do not compress. That gives roughly 400,000 messages per file. At the §13.1 average this is many years of history, and for a very heavy group user it is one to two years. Phase 2 must measure these figures.
- **Why 256 MB.** The file must be accepted by every mainstream cloud drive through the document picker, upload over mobile data in reasonable time, and import on a low-end phone in minutes. Import is streamed, so memory use is not the constraint.

Before export the client estimates the size and shows it against the limit. If the selection exceeds it:

| Option | Behaviour |
|---|---|
| **Newest-first truncation (default)** | Messages are taken newest-first across all selected chats until the budget is reached. The manifest records the cut-off per chat, and the UI states "Messages before 14 Mar 2023 are not in this backup". |
| **Per-chat or date-range selection** | The user deselects chats or narrows the range until the estimate fits. |
| **Further files** | "Back up older messages to another file" writes the next-older range to a second, fully independent file. |

There are no linked multi-volume sets. Every file stands alone, and import is an idempotent merge (§19.9), so any number of files can be imported in any order. This avoids partially available sets and mixed-set attacks.

### 19.4 File format (`.pulsebackup`, format v1)

```text
┌ Header (plaintext, authenticated) ───────────────────────────────────────────┐
│ magic "PULSEBKP" | format_version = 1 | suite_id                             │
│ file_id (16 random bytes) | nonce_prefix (16 random bytes) | chunk_size      │
│ key_slots[]:                                                                 │
│   RK_X25519  : recovery_key_id, HPKE enc, sealed BFK          (always)       │
│   PASS_ARGON : salt, m, t, p, wrapped BFK                     (optional)     │
│ header_mac = HMAC-SHA256(BFK, "PULSE-BKP-v1 header" ‖ all bytes above)       │
├ Chunk 0: manifest ───────────────────────────────────────────────────────────┤
├ Chunks 1..n-1: records ──────────────────────────────────────────────────────┤
├ Chunk n (final flag set): trailer + export statement ────────────────────────┘
```

| Element | Design |
|---|---|
| **Backup File Key (BFK)** | 256 random bits per file. It is never reused and is never stored outside the key slots. |
| **Chunking** | Records are CBOR and are packed into chunks of at most 1 MiB of plaintext. |
| **Compression, then encryption** | Each chunk is compressed with zstd and then encrypted. The importer refuses any chunk that decompresses to more than 1 MiB, which defends against decompression bombs. |
| **AEAD** | XChaCha20-Poly1305 per chunk. The nonce is `nonce_prefix ‖ chunk_index (7 bytes) ‖ final_flag (1 byte)`. The AAD is `SHA-256(header)`. The index and final flag make reordering, duplication and truncation detectable. |
| **Key commitment** | Poly1305 is not key-committing. `header_mac` binds the file to one BFK and authenticates the header, including the KDF parameters. |
| **Manifest** (chunk 0) | Account `user_id`, exporting `credential_id`, `created_at`, app version, and the selection: each conversation with its range, record count and truncation cut-off. It also holds the list of exclusions applied. It lets the importer preview the file before processing it. |
| **Records** | `CONVERSATION`, `MESSAGE` (evidence tuple plus metadata), `TOMBSTONE`, `LEDGER_PIN`. |
| **Trailer** | Total record count and a running SHA-256 over all plaintext records. This is defence in depth on top of the per-chunk AEAD. |
| **Export statement** | An ASK signature over `"PULSE-BKP-EXPORT-v1" ‖ 0x00 ‖ JCS({file_id, header_hash, trailer_digest, record_count, user_id, credential_id, created_at})`. It is a management assertion, like device linking (§6.4). It is not one of the gated action types and is never sent to the BAV. |
| **Length padding** | The file is padded to a 64 KiB boundary. |
| **Versioning** | `format_version` and `suite_id` are in the header. Importers reject unknown versions and do not guess. |

- **Why XChaCha20-Poly1305 over AES-256-GCM.** It gives constant-time software performance on every device, its 192-bit nonce leaves room for the structured nonce above, and it is already in the shared Rust core (§9).
- **Plaintext exposure.** The header reveals only that this is a Pulse backup, its approximate size and the KDF parameters. Account and conversation identifiers are inside the encrypted manifest.
- **Compression side channel.** An attacker who can send the victim chosen messages and observe successive file sizes could in theory learn something. This requires repeated access to manually created files and is accepted.

### 19.5 Key management

The ASK and all other hardware keys are non-exportable, and the purpose of the feature is to restore after every device is lost. The key that opens a backup must therefore be something the user holds outside any device.

| Option | Strength | Lost-device restore | Main weakness |
|---|---|---|---|
| **A. Passphrase with Argon2id** | As strong as the passphrase. Open to offline guessing with no rate limit, indefinitely. | Yes | Users choose weak passphrases. |
| **B. 64-digit recovery key** | 256 bits. Brute force is infeasible. | Yes, if the user kept the key | Users lose the key, and nobody can reset it. |
| **C. Key wrapped by a hardware key** | Strong | **No.** The wrapping key is lost with the device. | Fails the feature's purpose. |

**Recommendation: B as the mandatory default, A as an optional addition chosen explicitly per file, C rejected.**

**Backup Recovery Key (option B).**

- At first backup setup the device generates an X25519 key pair. The private key is shown once as **64 hexadecimal digits** in 16 groups of 4, with a QR code to print or save in a password manager. The user confirms by re-entering two groups.
- The device then **discards the private key and keeps only the public key**. It shares the public key with the user's other devices over the inter-device E2EE channel.
- Export seals the BFK to the public key with HPKE (RFC 9180: DHKEM X25519, HKDF-SHA256, ChaCha20-Poly1305), with `info = "PULSE-BKP-v1" ‖ file_id`. Export needs no secret.
- A stolen unlocked phone therefore cannot reveal the recovery key or decrypt existing backup files.
- The key cannot be shown again. A user who has lost it rotates to a new key, which requires a biometric prompt. Older files stay bound to the old key.

**Passphrase slot (option A, optional).**

- Argon2id with `m = 128 MiB, t = 3, p = 4` as the baseline, calibrated upward to about one second on the exporting device. The salt is 16 bytes. Parameters are stored in the authenticated header.
- The importer rejects parameters below a floor of `m = 64 MiB, t = 3` and above a ceiling of `m = 1 GiB`, to prevent downgrade and denial of service.
- The client enforces a minimum strength: at least 12 characters and a strength-estimator check. It offers a generated six-word passphrase.
- The UI says plainly that a file with a passphrase slot is only as strong as the passphrase.

**No escrow.** Pulse holds neither key. If the user loses both, the file is unrecoverable and support cannot help.

### 19.6 Export flow

```mermaid
sequenceDiagram
    autonumber
    actor U as User
    participant App as Pulse App
    participant HW as Secure Enclave / StrongBox
    participant DP as OS document picker
    participant ST as User-chosen storage

    U->>App: Settings → Chats → Back up now
    App->>U: Choose chats and date range, show size estimate against 256 MB
    opt Passphrase slot requested
        U->>App: Enter passphrase (strength check)
    end
    App->>App: Generate BFK, seal it to the recovery public key (and Argon2id slot)
    App->>App: Stream local history: skip timed and deleted messages, compress and encrypt chunks into a sandbox temp file
    App->>HW: Sign export statement (file_id, header hash, trailer digest, record count)
    HW->>U: Biometric prompt "Export 48,210 messages from 37 chats"
    U->>HW: Fingerprint or face match
    HW-->>App: Signature
    App->>App: Append final chunk with trailer and export statement
    App->>DP: Create document (.pulsebackup)
    U->>DP: Pick device storage or a cloud drive
    DP->>ST: Write file
    App->>App: Delete temp file, record last-backup date locally
    Note over App,ST: No request to Pulse servers at any step
```

Following §5.3, the file is fully prepared before the prompt. Nothing leaves the app sandbox until the biometric match has released the export signature. A cancelled prompt deletes the temporary file.

### 19.7 Biometric prompts: recommendation and limits

| Operation | Prompt | Why |
|---|---|---|
| **Export** | **Required.** The ASK signs the export statement. | Without it, someone holding an unlocked phone (T1) could bulk-export all history under a passphrase of their choosing. Reading on screen is already possible for them, but a complete portable archive is a much larger loss. |
| **Import** | **Required.** The ASK signs a local import record containing `file_id` and a timestamp. | It prevents silent bulk insertion into a user's history and leaves a local audit entry under "Verified activity". |
| Setting up or rotating the Backup Recovery Key | Required | A substituted public key would direct future backups to an attacker. |

**Limits.** These gates are app-enforced policy. The BAV is not involved, and the local message store must be readable without a biometric so that chats can be displayed. A compromised OS (T8) can therefore read the store or substitute the recovery public key without any prompt. The export signature is verifiable. The gate itself is not hardware-enforced in the way the write gate is.

Import is allowed on a credential that is `PENDING` or `ACTIVE`, so a user inside the §6.5 recovery delay can read restored history while waiting. This gives an attacker nothing new, because anyone holding the file and its key can decrypt it offline anyway.

### 19.8 Import flow and verification

```mermaid
sequenceDiagram
    autonumber
    actor U as User
    participant App as Pulse App
    participant HW as Secure Enclave / StrongBox
    participant ST as User-chosen storage
    participant SV as Pulse API (reads only)

    U->>App: Onboarding or Settings → Import backup
    App->>ST: Open .pulsebackup via document picker
    U->>App: Scan or type the 64-digit key, or enter the passphrase
    App->>App: Unwrap BFK, check header_mac, decrypt manifest
    App->>SV: Fetch own device ledger and own conversation memberships (including left)
    App->>App: Check manifest user_id and export statement against own ledger
    App->>U: Preview: date, chats, message count, truncation cut-offs
    App->>HW: Sign local import record
    HW->>U: Biometric prompt "Import 48,210 messages from backup of 3 May"
    U->>HW: Fingerprint or face match
    loop Each chunk, streamed
        App->>App: Decrypt, decompress, apply tombstones
        App->>SV: Fetch senders' device ledgers (cached per credential)
        App->>App: Per message: run checks 1 to 4, dedupe, insert as "restored"
    end
    App->>App: Verify trailer digest and final flag
    App->>U: Summary: restored, duplicates skipped, pending, rejected
```

**File-level checks.** The import is refused if any of these fails:

- `header_mac`, any chunk tag, the chunk order, the final flag or the trailer digest.
- The manifest `user_id` is not the signed-in account.
- The export statement does not verify against a credential in the user's own device ledger. A credential that was later `REVOKED` or reset is acceptable if it was valid in its chain segment (§7.5).

**Per-message checks.** These are the §7.3 checks that can still be run:

1. Rebuild `C` from `P`, `r`, `K_c` and the stored header. Check that `SHA-256(C)` equals the `content_hash` in the Action Assertion and that `commit = HMAC-SHA256(r, P)`.
2. Verify the Action Assertion signature against the sender's ASK public key from the sender's device ledger (§6.3), and against its key-transparency anchoring once Phase 3 ships. The credential must have been `ACTIVE` at the time of the assertion. The ledger entry must match the `LEDGER_PIN` in the file, and a mismatch is reported.
3. Check that the assertion's target is a conversation the user is or was a member of, and that the message falls within the membership interval.
4. Verify `bav_receipt_sig`. This requires the BAV receipt public keys and their rotation history to be published in the key-transparency log, which is a new requirement on §8.3.

Check 5 of §7.3 cannot be repeated, because the capsule and its session no longer exist. That check showed the capsule arrived from the device that signed. What remains proves authorship and addressing, not the delivery channel.

**Outcomes:**

| Result | Handling |
|---|---|
| All checks pass | Inserted and shown with the status in §19.9. |
| A check fails | Dropped and counted in the summary, never rendered. This follows §7.3: nothing is shown as unverified. |
| The ledger is unreachable (offline, server error) | Held encrypted locally as pending and retried. Not rendered until verified. |
| Grace-period messages (§18) | Verified by the rules §18 defines for their evidence. They keep the status they had and are never upgraded. |

**Open decision for product.** If a sender's ledger becomes permanently unavailable, for example after account erasure, that sender's messages can never pass check 2 and are not shown. §17.8 keeps ledgers permanently, so this should not occur. Legal must confirm that erasure (§14.4) does not remove ledger entries.

### 19.9 Display, badges, merge and deduplication

**Display.**

- Every restored message carries a persistent **"Restored from backup"** marker. A divider in the thread reads "Restored from backup of 3 May 2025".
- A restored message that passed checks 1–4 shows **"Biometrically verified · restored"**. The badge survives because the signature, content binding and ledger status were all re-checked on this device. The qualifier survives because the delivery-channel check was not.
- Media appears as a placeholder, for example "Photo · 2.1 MB · not included in backup".
- Conversations the user has left, or that no longer exist, appear as read-only archived threads.
- Member display names come from the file, labelled as of the backup date.

**Identity for deduplication.** `evidence_id = SHA-256(assertion digest ‖ content_hash)`. It is unique per message, including for items of a batch assertion (§5.4).

| Source of a copy | Checks run | Rank |
|---|---|---|
| Live delivery from the §17 queue | All five of §7.3 | 1 |
| Device-to-device transfer (§17.10) | Evidence tuple re-verification, from an authenticated sibling device | 2 |
| Backup import | Checks 1–4 above | 2 |

Merge rules:

- **Import never deletes or overwrites.** It only fills gaps. An existing copy with the same `evidence_id` is kept and the imported one is skipped.
- **A higher-ranked copy replaces a lower one.** If the queue later delivers a message that was already restored, the live copy replaces it and the "restored" marker is removed.
- **Between transfer and backup, the first copy stays**, with its own provenance marker.
- **Ordering** within a conversation uses `conversation_seq`. This value is server-assigned and not signed, so gaps in restored history are indicative only.
- **Completeness is not provable.** A backup can omit messages without detection. The UI describes restored history as "messages from your backup", not as complete history.

### 19.10 Disappearing messages and deletions

| Case | Rule | Residual |
|---|---|---|
| **Disappearing messages** | Pulse does not define this feature yet. When it does, a message with a timer is never exported, whatever its remaining lifetime. | None from this feature. |
| **Deleted before export** ("delete for me" or an honoured "delete for everyone", §17.9) | Not exported. A `TOMBSTONE` record holding the hashed `evidence_id` is exported in its place. | None. |
| **Deleted after export** | The old file still contains the message, and Pulse cannot reach files it does not hold. On import, tombstones from the local store and from the file are applied first, so the message stays deleted if any device or any newer imported backup knows of the deletion. | If neither exists, the message reappears. This happens after a total device loss when only a backup older than the deletion is restored. |
| **"Delete for everyone" by the sender after the recipient exported** | The recipient's file keeps the message. | Accepted and disclosed. It is equivalent to a recipient who was offline or copied the text. |
| **Rollback to an old backup** | Import is merge-only and the file contains no keys, sessions, counters or settings. An old backup cannot remove newer messages or roll back any cryptographic or account state. | Only the resurrection case above. |

Recommended practice, stated in the UI: import the newest file first, so that its tombstones apply to older files.

### 19.11 Threats

| Threat | Mitigation | Residual risk |
|---|---|---|
| **Stolen backup file** (lost USB stick, breached cloud drive) | XChaCha20-Poly1305 under a random BFK, sealed to a 256-bit recovery key that is not on any device. | With a recovery-key-only file, none of practical significance today. X25519 is not post-quantum, so a harvested file could be opened by a future quantum adversary. A hybrid KEM is planned as `suite_id` 2. |
| **Offline passphrase brute force** | Argon2id with enforced parameter floors, a minimum-strength check, and the passphrase slot being optional. | **Real.** A weak passphrase will fall to offline guessing, with no rate limit and no way to revoke the file. This is why the recovery key is the default. |
| **Forged backup injecting fake history** | Every message must carry a valid Action Assertion from the claimed sender's ledgered credential, bound to the exact content. A forger cannot produce one. | None for fabricated messages. |
| **Injection of genuine messages from elsewhere** | Check 3 (conversation membership and interval), plus the account match and the export statement. | A member of a shared group could feed the user genuine group messages the user never received. They are authentic and correctly attributed. |
| **Tampered file** | Per-chunk AEAD, structured nonces, final flag, `header_mac`, trailer digest. | Tampering can only make the import fail. |
| **Malicious file as parser attack** | The parser is the Rust core, with strict size limits and the decompression cap. Nothing is parsed before `header_mac` verifies, except the bounded header. | Bugs in the header parser. |
| **Stolen unlocked phone** | The export prompt. The recovery secret is absent from the device. | See T1. |
| **Compromised OS** | None beyond T8. | Malware can read the local store directly or swap the recovery public key. |
| **Coerced disclosure of file and key** | Out of cryptographic scope (T9). | The holder obtains years of messages with transferable proof of authorship (§7.5). |

### 19.12 Impact on the §17 posture

**What holds.** Pulse servers still store no message content beyond the delivery queue. Nothing in this feature uploads to Pulse. In response to compulsion or after a breach, Pulse still has at most 30 days of undelivered ciphertext and 35 days of send metadata.

**What changes, stated plainly:**

- **The archive exists again, held by the user.** If the user picks a cloud drive, a third party holds years of ciphertext indefinitely. The retrospective exposure §17 removed from Pulse now sits with that provider and the user.
- **Forward secrecy is lost for backed-up messages.** Live messages are protected by ratchets that delete keys. A backup is protected by one long-term key. If that key is compromised at any later date, every message in every file sealed to it is exposed.
- **The file is a portable, signed record of other people's messages.** Each contains proof of authorship (§7.5). Senders cannot know or control whether recipients back up.
- **Legal process shifts target.** It can be directed at the user or their storage provider. Pulse can truthfully say it holds neither the file nor a key.
- **Import reveals a little to the server.** Ledger fetches show which senders' credentials are being checked. The server already knows conversation membership, so this adds little.

Onboarding and the backup screen must disclose the first three points in plain language.

### 19.13 API

There is no server API for backup content, keys or files. The feature uses only existing reads and the inter-device channel.

| Interaction | Endpoint or channel | Note |
|---|---|---|
| Sender and own ledgers | `GET /v1/users/{id}/credentials` (§11.9) | Existing. Must return historical chain segments. |
| Own conversation memberships, including left | `GET /v1/conversations?include=left` | Small extension, session only. |
| BAV receipt public keys | Key-transparency log | New publication requirement (§19.8, check 4). |
| Recovery public key sync between own devices | E2EE `CONTROL` frame through `device_inbox` (§17.12) | Opaque to the server. |
| Media still within its 30-day lifetime | Existing media download | Opportunistic. |
| Telemetry | Opt-in, aggregate only: `backup.export.completed` and `backup.import.completed`, with size bucket and outcome counts | No `file_id`, no conversation identifiers, no per-chat counts. |

The local import record and export statement are not sent to the server.

### 19.14 UX

**Setup (once).** Settings → Chats → Backup. A short explainer gives three statements: "Text only. Photos, videos and voice notes are not included." "Pulse cannot read or recover this file." "Anyone with the file and its key can read your messages." The 64-digit key is then shown and confirmed.

**Export.**

- The chat picker defaults to all chats, with a date range and a live size meter against 256 MB.
- If the selection is over the limit, the three options of §19.3 are offered and the resulting cut-off date is shown.
- The passphrase toggle is off by default and labelled "Easier to remember, weaker than your recovery key".
- One biometric prompt names the scope. The OS picker then opens.
- Because backup is manual, the app shows a local reminder such as "Last backup 43 days ago". The server neither knows nor sends this.

**Import.**

- It is offered at the end of device enrollment and recovery (§6.2, §6.5) and in Settings.
- The user picks a file, scans or types the key, sees the preview from the manifest, and passes one biometric prompt.
- Verification runs in the background with progress shown. Chats are usable throughout.
- The summary lists the counts restored, already present, awaiting verification and rejected. Rejections link to an explanation, not to the content.

**After total device loss.** The recovery flow (§6.5) and backup import are independent. The backup restores what the user can read. Only recovery restores the ability to write.

### 19.15 Consequential changes and open items

| Section | Change |
|---|---|
| §7.2 | Padding of `P` is deterministic. `P` never embeds media bytes. |
| §7.5 | The backups row refers to this section and to the evidence tuple of §17.9. |
| §8.3 | BAV receipt public keys and their rotation history are published in the key-transparency log. |
| §11.9 | `GET /v1/users/{id}/credentials` returns historical chain segments. `GET /v1/conversations` accepts `include=left`. |
| §14.2 | "Verified activity" gains local-only entries for export, import and recovery-key rotation. |
| §14.3, §14.4 | The privacy notice discloses the points in §19.12. Erasure must not remove device-ledger entries (to be confirmed by legal). |
| §15 | Export and import ship in Phase 2 with the first recovery flow. Check 2 uses key-transparency anchoring from Phase 3. The hybrid post-quantum suite is Phase 4. |
| §17.9, §17.10 | The evidence tuple is the shared record format for transfer and backup. Transfer also carries tombstones and the recovery public key. |
| §18 | Must define the stored evidence and display status for grace-period messages, which this section preserves unchanged. |

**Open items:**

1. **Size and capacity figures are estimates.** The record size, the 400,000-message capacity and import time on low-end devices must be measured in Phase 2. The 256 MB limit should be revised if they are wrong.
2. **Argon2id parameters.** The 128 MiB baseline may fail on low-memory devices. Phase 0 device testing should confirm the floor.
3. **Whether to offer the passphrase slot at all.** It is the only route to a practical offline attack. My recommendation is to ship it off by default, as specified. Removing it entirely is the safer choice if product accepts more lost-key cases.
4. **Ledger survival after erasure.** See §19.8. This needs a legal decision.
5. **Tombstone resurrection after total loss.** The only complete fix is a server-held deletion list, which would add durable per-message metadata that §17 removed. My recommendation is to accept the residual.
6. **Disappearing messages.** The exclusion rule in §19.10 is a constraint on that feature when it is designed.
