# Pulse — System Design Document

## 1. Executive Summary

Pulse combines WhatsApp-style end-to-end encrypted messaging with a Facebook-style social network. Its defining property is that **every write that expresses user intent is cryptographically authorized by a fresh biometric verification**, and the server enforces this, not the UI.

The core design decisions are:

1. **Biometrics stay on the device.** Pulse never collects, transmits or stores fingerprints, face images or templates. The OS matches the biometric inside secure hardware (Secure Enclave, TEE or StrongBox), and a successful match releases one signature from a non-exportable, hardware-bound P-256 key.
2. **Every gated write carries an Action Assertion.** This is a signature over a canonical description of the exact action: type, target, content hash, server-issued single-use challenge and timestamp. The five gated action types are `MESSAGE_SEND`, `POST_CREATE`, `POST_EDIT`, `COMMENT_CREATE` and `REACTION_SET`.
3. **A dedicated Biometric Attestation Verifier (BAV) sits on the synchronous write path.** No write service can commit a gated action without a BAV-verified assertion. The data model enforces this with non-null references to the assertion record.
4. **A session token alone is read-only.** A stolen token, a scripted API client or an unlocked phone in the wrong hands can read but cannot write.
5. **Assertions can be verified by third parties.** Recipients' clients verify them independently against a key-transparency log, so a compromised server cannot forge user actions without detection.
6. **Server-side face matching is rejected for action authorization.** It is weaker against deepfakes, creates GDPR Art. 9 and BIPA liability, and adds nothing the hardware-key design lacks. It is considered only as an opt-in account-recovery factor (§4.8).

**What the design guarantees:** a biometric enrolled on the user's device, at the time the device was enrolled into Pulse, was matched by secure hardware immediately before this specific action was signed.

**What it cannot guarantee:** protection against physical coercion of the owner, or against a fully compromised OS that shows the user one action while submitting another for signing. These residual risks are listed in §3.

## 2. Product Scope & Core Features

### 2.1 Messaging

- 1:1 and group chats (up to 1,024 members) with text, images, video, documents and voice notes.
- Delivery and read receipts, typing indicators and presence.
- End-to-end encryption, using the Signal protocol for 1:1 chats and MLS for groups.
- Multi-device support, where each device is an independent cryptographic endpoint.

### 2.2 Social network

- Profiles, a friend graph (mutual) and a follow graph (asymmetric).
- Posts (text and media), comments (threaded one level deep) and reactions.
- A ranked news feed, groups, pages and notifications (push and in-app).

### 2.3 Which actions are biometric-gated

| Action | Action type | Gated? |
|---|---|---|
| Send a 1:1 or group message (any content type) | `MESSAGE_SEND` | **Yes** |
| Create a post (profile, group or page) | `POST_CREATE` | **Yes** |
| Edit a post | `POST_EDIT` | **Yes** |
| Write a comment or reply | `COMMENT_CREATE` | **Yes** |
| Set, change or remove a reaction | `REACTION_SET` (`reaction: null` means remove) | **Yes** |
| Typing indicators, read and delivery receipts, presence | n/a | No. These are automatic signals, not expressed intent. They require a session only. |
| Reads (feed, profiles, message sync) | n/a | No. Session only. |
| Deleting own post, comment or message | n/a | No. Session only, soft-deleted with a 30-day restore and rate-limited. |
| Friend or follow requests, profile edits, group administration | n/a | Session only in the MVP. The assertion envelope is versioned so new action types can be added later. |
| Enrolling or revoking devices, account recovery | n/a | Requires a signature from an existing enrolled credential, or the recovery flow. |

### 2.4 Non-functional targets

- Design target is 100M DAU, with a peak of about 60k gated writes per second (dominated by `MESSAGE_SEND` and `REACTION_SET`).
- BAV verification p99 ≤ 15 ms.
- Latency added by the authorization protocol, excluding sensor time, is ≤ 1 network round trip, and 0 when challenges are pre-fetched.
- The gated write path fails closed: if the BAV is unavailable, writes are rejected and never waved through.

## 3. Threat Model

**Assets:** the integrity of user-attributed actions, message confidentiality, account ownership and biometric privacy.

**Trust assumptions:** the secure hardware (Secure Enclave, TEE, StrongBox) and the OS biometric stack are trusted. The network, the client application process, session tokens and the Pulse backend are not assumed trustworthy.

| # | Threat | Attack | Mitigations | Residual risk |
|---|---|---|---|---|
| T1 | **Stolen unlocked phone** | A thief opens Pulse and tries to message, post or react as the owner. | Every gated write needs a signature from a key whose use requires a biometric match *for each signature*. There is no passcode fallback (`.biometryCurrentSet` on iOS, `AUTH_BIOMETRIC_STRONG` only on Android). A thief who knows the passcode and adds their own biometric **invalidates the key** in the OS, which forces re-enrollment (T7). | The thief can read content on screen. Mitigated by an optional app lock, by remote device revocation and by the session-only deletes being soft and restorable (30 days). |
| T2 | **Stolen session token** | The token is exfiltrated by malware, a proxy or logs and replayed from the attacker's machine. | The token grants read scope only. Writes need an Action Assertion from a hardware key the attacker does not hold. Tokens are also sender-constrained: each request carries a DPoP-style proof from a non-biometric device key. | Read access until the token expires (15-minute access tokens with rotating refresh). |
| T3 | **Malicious client or API scripting** | A modified app, a bot farm or a script calls write endpoints directly. | Enforcement is server-side: no valid assertion, no write. The signing key is non-exportable. On Android, key attestation proves the key is hardware-backed and biometric-gated per use. On iOS, App Attest proves a genuine app instance on a genuine device. Signing cannot be automated because the secure hardware demands a live biometric match for each signature. | A user can still operate their own account quickly by hand. Covered by rate limits and abuse controls. |
| T4 | **Replay** | A captured assertion is resubmitted, or reused for a different target or content. | The challenge is single-use and consumed atomically. It is bound to user and credential and expires after 120 seconds. The signature covers action type, target, content hash and timestamp. The server *recomputes* the canonical payload from the actual request. `challenge_id` is unique in `action_assertions`, and `client_action_id` gives idempotent retries. | None of practical significance. |
| T5 | **Compromised server or insider** | An attacker with backend access fabricates posts or messages, or substitutes a user's public key. | The server holds no signing keys, so it cannot produce valid assertions. Credential public keys are published in an append-only **key-transparency log**, which clients audit for their own account and check for peers. Recipients' clients verify assertions independently. Message content is E2EE. | The server can drop or withhold content (denial of service). A key substitution is detectable but not preventable in real time. |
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
  "action_type": "COMMENT_CREATE",
  "actor_id": "usr_01HZX3Q9",
  "credential_id": "cred_01HZX4AB",
  "target": { "type": "post", "id": "pst_01J0A7KM" },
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
| `action_type` | One of `MESSAGE_SEND`, `POST_CREATE`, `POST_EDIT`, `COMMENT_CREATE`, `REACTION_SET`. |
| `target` | `MESSAGE_SEND`: the conversation. `POST_CREATE`: the destination timeline, group or page. `POST_EDIT`: the post. `COMMENT_CREATE`: the post or parent comment. `REACTION_SET`: the post, comment or message. |
| `content_hash` | SHA-256 of the **exact content bytes submitted to the server**. For plaintext content this is the canonical content object (text, media object digests, visibility). For E2EE messages it is the hash of the **ciphertext envelope**, so the server verifies the binding without reading content. For `REACTION_SET` it is the hash of `{"reaction":"love"}` or `{"reaction":null}`. |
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

**Prompt content.** The OS prompt's reason string summarizes the action, for example "Send to Maya: 'On my way…'" or "React ❤️ to Sam's post", so the user approves a specific action and not a generic "Verify".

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

### 5.1 Design goal

The requirement is absolute: no MESSAGE_SEND, POST_CREATE, POST_EDIT, COMMENT_CREATE or REACTION_SET is accepted unless a biometric verification authorized that exact action. The UX goal is to make the check cheap, not to make it rarer.

Latency targets, measured from tap to server-accepted:

| Modality | p50 | p95 |
|---|---|---|
| Face (iOS Face ID, Android Class 3 face) | ≤ 700 ms | ≤ 1.5 s |
| Fingerprint (the send button states "Touch sensor to send") | ≤ 1.0 s | ≤ 2.0 s |

### 5.2 Intent window vs. strict per-action signing

| Criterion | A. Time-based intent window (one biometric unlocks N seconds of writes) | B. Strict payload-bound signing (one biometric → one signature over explicit payload hashes) |
|---|---|---|
| Satisfies "fresh biometric for every write" | No. Actions 2..n in the window are authorized by a past check and are not bound to their content. | Yes. Every accepted action's hash is inside a signature the hardware released only after a biometric match. |
| Stolen unlocked phone | Thief can write until the window expires. | Thief can write nothing. |
| In-app malware or scripted client | Can inject arbitrary writes during the window. | Cannot obtain a signature without a prompt, and the signature covers only the listed payloads. |
| Hardware enforcement | Needs a time-bound key (Android `authTimeout > 0`, reused iOS `LAContext`) or a software session key, so enforcement moves partly into app code. | Auth-per-use key, so the secure hardware enforces "one match, one signature". |
| Server verification | Server must trust a client claim that a window is open. | Server verifies a self-contained signature per action. |
| Friction | Low | Higher, especially for fingerprint users in fast chats. |

**Recommendation: ship B only. Pulse has no time-based intent window, not even as an opt-in.** A window is a session with a short timeout, and the requirement exists to remove sessions as write authority. It would also force weaker key parameters, which would undermine the attestation claims the Biometric Attestation Verifier (BAV) depends on.

The honest cost is that rapid-fire chat is slower for fingerprint users than on WhatsApp. That is the product's identity and should be marketed, not hidden.

The only relaxation is **commit batching** (§5.4). One biometric check may authorize a finite list of actions that were already composed and are displayed to the user. It can never authorize a future or open-ended action.

### 5.3 Making strict signing fast

1. **Challenge pool.** The WebSocket gateway keeps up to 4 unused one-time challenges per active device. Each is single-use, bound to the credential, and subject to the TTL in §4. A write therefore costs zero extra round trips before the prompt. The pool refills after each use and is flushed on backgrounding.
2. **Prepare before prompting.** The client canonicalizes, encrypts (§7) and hashes the payload before showing the prompt. After the match only the signature and one request remain.
3. **The send button is the prompt.** Tapping Send, Post, Comment or a reaction immediately opens the OS biometric sheet, with no intermediate confirmation dialog.
   - Android: `BiometricPrompt` with a `CryptoObject` wrapping the `Signature`, `setAllowedAuthenticators(BIOMETRIC_STRONG)`, and no `DEVICE_CREDENTIAL`.
   - iOS: a fresh `LAContext` per signature with `touchIDAuthenticationAllowableReuseDuration = 0`, invalidated after use.
4. **Prompt text names the action.** Examples: "Send to Maya: 'On my way…'" or "React ❤️ to Sam's post". The text is supplied by the app, so it is a usability aid and not a trusted display. Security comes from payload binding.
5. **Optimistic UI is local only.** A pending message or reaction renders in a distinct "awaiting verification" style and is never visible to anyone else until the server accepts the Action Assertion.
6. **Failure handling.**
   - A failed or cancelled prompt leaves the content as a draft or pending item, and nothing is sent.
   - After an OS biometric lockout (for example 5 failed attempts), the user must unlock the device with the passcode to re-arm the sensor and then retry. The passcode never authorizes the write.
7. **Ungated signals.** Typing indicators, read receipts, presence and scrolling are not expressions of authored intent. They stay session-authenticated and are outside the five action types.

### 5.4 Commit batching

A batch Action Assertion extends the canonical payload of §4. The signed hash covers an ordered list of action items instead of one. A single action is the degenerate case of length 1.

```json
{
  "v": 1,
  "challenge": "b64url(32B)",
  "credential_id": "cred_01HV…",
  "timestamp": "2025-06-01T14:02:11.412Z",
  "actions": [
    {"action_type": "REACTION_SET", "target_id": "post_81f…", "content_hash": "sha256:…", "nonce": "…"},
    {"action_type": "REACTION_SET", "target_id": "post_c20…", "content_hash": "sha256:…", "nonce": "…"}
  ]
}
```

The device signs `SHA-256(canonical_json(above))`.

| Rule | Value (default) | Rationale |
|---|---|---|
| Batchable types | REACTION_SET, and MESSAGE_SEND from the outbox only | Posts, edits and comments are always signed singly. |
| Max items | 10 | The list must fit in a reviewable sheet. |
| Composition rule | Every item exists before the prompt opens, and the list is frozen when it opens | This is the difference from an intent window. |
| Max pending age | 60 s for reactions, then silently dropped. Outbox messages persist as drafts. | A stale like no longer reflects intent. |
| Server semantics | BAV verifies one signature. Each item is authorized, rate-limited and persisted independently, and partial success is reported per item. | One blocked target must not fail the rest. |
| Audit | One `action_assertions` row per item, sharing `assertion_id` plus `batch_index` | Every write maps to a signature. |

**Likes and reactions.**
- A tap marks the reaction as pending, shown as an outlined icon.
- The batch commits at the first of: 4 s of idle time, 10 pending items, or leaving the screen.
- The prompt reads "Confirm 6 reactions" and can be expanded to show the list.
- A single like with no follow-up commits after the 4 s debounce. A long-press "react now" commits immediately.
- Removing a reaction is a REACTION_SET with `reaction = none` and is gated the same way.

**Messages.**
- Online, each message is signed individually. An album or a message with attachments is one action, because the attachments are covered by the content hash.
- Messages composed offline cannot obtain a challenge. They queue unsigned and are committed on reconnect with one prompt: "Send 3 queued messages".

### 5.5 Accessibility and the "exclusively biometric" rule

Some users cannot use the built-in sensor because of worn or absent fingerprints, facial differences, motor impairments, or a device with no Class 3 sensor. The strategy is to **widen the biometric modalities and never weaken the factor**.

1. **Any strong modality on the device.** Fingerprint, 3D face, or iris all qualify where the platform rates them Class 3 (Android) or Secure Enclave biometry (iOS). Android Class 2 "convenience" face unlock is rejected at enrollment.
2. **External biometric FIDO2 security keys.** These are match-on-key fingerprint authenticators over USB-C or NFC, in the style of YubiKey Bio. They are enrolled through WebAuthn with `userVerification="required"`.
   - BAV accepts them only if the attestation AAGUID is on an allow-list of biometric models, checked against FIDO Metadata Service.
   - These keys also have a PIN fallback after repeated failed matches, and the UV flag does not say which method was used. Allow-listing therefore requires a per-model check of that behavior. Models whose PIN path cannot be excluded are either not listed or are labeled as the residual credential class described under the open decision below.
   - This also serves users whose phones lack a qualifying sensor.
3. **Assistive compatibility.** Prompts work with VoiceOver and TalkBack, give haptic confirmation, and have no timing requirement on the user beyond the challenge TTL. Expiry triggers a transparent re-challenge.

BAV has **no code path that accepts a PIN, password, SMS code or device passcode** as authorization for the five action types. Users with no usable biometric path can still read, receive and manage their account.

**Open decision for product and legal.** A residual population can use no biometric at all. Accessibility law (ADA, European Accessibility Act) may require Pulse to serve them. Any knowledge-factor path is an exception to the requirement and cannot be described as satisfying it. If legal mandates one, my recommendation is:
- a separately flagged credential class (`uv_class = NON_BIOMETRIC_ACCESSIBILITY`);
- granted per account after review;
- backed by a hardware key with a PIN;
- rate-limited;
- shown to recipients as "Verified (accessibility method)" and never as "Biometrically verified".

This path should not be built until that decision is made explicitly.

---

## 6. Device Enrollment, Multi-Device, Lost Device Recovery & Biometric Re-enrollment

### 6.1 Principles

- Each device holds its own **non-exportable** Action Signing Key (ASK). Keys are never synced, escrowed or backed up, and synced passkeys are not accepted as ASKs.
- A credential becomes write-capable only through (a) first enrollment at account creation, (b) a biometric-signed approval from an existing credential, or (c) the delayed recovery flow.
- "Account owner" means, operationally, the person whose biometrics are enrolled on an enrolled device. On-device biometrics prove continuity of that person. They do not prove civil identity.

### 6.2 Enrollment (first device)

The sequence diagram is in the later diagrams section. The normative steps are:

1. The account is created and a contact handle (phone or email) is verified. This yields a session only, with no write authority.
2. The client requests an enrollment challenge from the Auth/Device service.
3. The client generates the ASK (EC P-256) in secure hardware.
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
4. The client generates the E2EE keys (Signal identity key and prekeys, MLS signature key). These are not biometric-gated because they must work in the background.
5. **Proof of possession and key binding.** The user passes one biometric prompt. The ASK signs a binding statement over the challenge, the E2EE public keys and the device metadata. The identity key counter-signs the ASK public key.
6. BAV verifies the following.
   - **Android key attestation:** chain to a Google root, revocation status, security level TEE or StrongBox, biometric-only auth type, no auth timeout, `origin = GENERATED`, verified boot state, and app package and signing digest.
   - **iOS App Attest:** chain, app ID and key binding.
   - **Both:** the binding signature.
7. The credential becomes `ACTIVE` and is appended to the user's **device ledger** (§6.3).

**iOS limitation.** Apple provides no hardware attestation of a Secure Enclave key's access-control flags. The guarantee is: genuine, unmodified Pulse binary (App Attest) plus code that only creates biometry-gated keys. BAV records `attestation_strength = ANDROID_KEY_ATTESTED | IOS_APP_ATTESTED` so policy can differentiate.

### 6.3 Device ledger

The device ledger is a per-user, append-only, hash-chained log of credential events (`ADD`, `REVOKE`, `INVALIDATE`, `RECOVERY_RESET`).

- Every `ADD` after the first is signed by an existing ACTIVE ASK, so adding a device needs a biometric.
- Peers' clients fetch and verify the chain. A server cannot silently add a ghost device without breaking the chain.
- `RECOVERY_RESET` is the only legitimate chain break. It surfaces to all contacts as "Security code changed".
- Phase 3 anchors ledger heads in a key-transparency Merkle log that clients audit.

Credential states:

| State | Can sign writes | Entered by |
|---|---|---|
| `PENDING` | No | Key generated and attested, awaiting approval or delay |
| `ACTIVE` | Yes | First enrollment, peer approval, or completed recovery |
| `FROZEN` | No | User- or risk-initiated freeze (§6.5) |
| `INVALIDATED` | No | Biometric set changed (§6.6) |
| `REVOKED` | No (terminal) | User revocation, recovery reset, or attestation revocation |

### 6.4 Multi-device

- **Limit.** A user may have 5 ACTIVE credentials. Every ledger change notifies all devices and the contact handles.
- **Linking a phone or tablet.**
  1. The new device runs steps 2–5 of §6.2 and enters `PENDING`.
  2. It shows a QR code containing the link session ID and the ASK public-key hash.
  3. The existing device scans it and shows the new device's model and location.
  4. After a biometric prompt, the existing device signs a device-link statement. BAV verifies it through the same pipeline, but it is a management assertion and not one of the five action types.
  5. The new credential becomes `ACTIVE`.
- **Assertions are per device.** Each records its `credential_id`. Signature counters and nonce caches are per credential.
- **Web and desktop are companions and do not sign.**
  - A browser WebAuthn assertion with UV cannot prove that the verification was biometric and not a PIN, so the browser never holds write authority.
  - The companion composes and encrypts the action. It sends the preview and payload hash to the user's phone over the inter-device E2EE channel.
  - The phone shows the preview and prompts for the biometric. The phone's ASK signs the Action Assertion, and the companion submits it.
  - The exception is a browser used with an allow-listed external biometric key (§5.5).
  - Native desktop clients with attested platform biometrics are a later phase.
- **Backup authenticator.** Onboarding strongly nudges users to add a second authenticator, either another device or a biometric security key. This is the most effective way to avoid lockout.

### 6.5 Lost or stolen device

**Freeze is cheap and unfreeze is expensive.** Anyone with access to a verified contact handle, or any session, can freeze the account. A freeze blocks all writes and all credential additions. It can only deny service, so low assurance is acceptable. Unfreezing requires a biometric-signed statement from an ACTIVE credential or a completed recovery.

| Situation | Path |
|---|---|
| Another ACTIVE credential exists | Revoke the lost device from it with a biometric-signed statement. This takes effect immediately, the WebSocket sessions are killed, and the remaining devices rotate the E2EE sessions. |
| No other credential | Use the recovery flow below. |

**Recovery flow (no remaining credential):**

1. Enroll a new device to `PENDING` and verify the contact handle. The handle is necessary and never sufficient, which defends against SIM swap.
2. **Social attestation.** 3 of the 5 recovery contacts the user designated in advance approve. Each approval is a biometric-signed statement from that contact's own ASK, so recovery stays biometric end to end.
3. **Mandatory delay.** The default is 7 days, shortened to 72 hours with social attestation. During the delay, every old device and contact handle receives repeated alerts, and any still-ACTIVE credential can cancel with one biometric prompt.
4. On completion:
   - a `RECOVERY_RESET` entry is written;
   - all old credentials are `REVOKED`;
   - the new credential becomes `ACTIVE`;
   - new E2EE identity keys are issued and contacts see "Security code changed";
   - prior E2EE history is unavailable unless the user had an encrypted backup;
   - risk scoring is elevated for 7 days.
5. Whatever §4 decides about opt-in server-side face matching, recovery treats it as at most one additional signal. It is never sufficient alone.

Support staff cannot bypass the delay. No admin API activates a credential.

### 6.6 Biometric re-enrollment and key invalidation

Adding a fingerprint or re-enrolling a face permanently invalidates the ASK.
- On Android the client sees `KeyPermanentlyInvalidatedException`.
- On iOS the keychain item becomes unusable and `evaluatedPolicyDomainState` changes.

The client reports this and the credential moves to `INVALIDATED`. This is deliberate. A thief who knows the passcode can add their own fingerprint, but doing so destroys the key.

**Re-enrollment on the same device is therefore treated as adding a new device.** A session token plus a fresh key is never enough. The paths, in order of preference:

1. **Pre-authorized change.** Before changing biometrics, the user taps "I'm updating my biometrics" and passes a biometric prompt. The current ASK signs a 15-minute re-enrollment grant bound to this device's attestation identity. The new key activates immediately. A thief cannot produce this grant.
2. **Approval from another ACTIVE credential or a biometric security key**, using the §6.4 link flow.
3. **Recovery flow** (§6.5), with a 24-hour delay when the device attestation matches the previously enrolled hardware and the session is continuous. Otherwise the full delay applies.

**Attestation hygiene.** BAV re-checks Android attestation revocation lists daily. It requires a fresh App Attest or Play Integrity assertion on a rolling 24-hour basis. Devices that fail are moved to `FROZEN`.

---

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
- **Message reactions.** These are REACTION_SET with `target_id = message_id` and use the same sealing envelope, with the capsule sent over the conversation's existing ratchet or MLS group. In a batch (§5.4), each item has its own `C` and `content_hash`.
- **Offline outbox.** Queued messages are sealed at compose time. Their capsules are encrypted only after the batch signature on reconnect.

**Scope.** This envelope applies to E2EE conversations. Public posts and comments are not end-to-end encrypted, so their `content_hash` is taken over the canonical plaintext payload, and the server can check it directly.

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

1. **The biometric check is a server-side write precondition, not a UI feature.** No code path can persist a `MESSAGE_SEND`, `POST_CREATE`, `POST_EDIT`, `COMMENT_CREATE` or `REACTION_SET` without a verified, single-use Action Assertion. This is enforced at three independent layers:
   - **Edge:** the API Gateway and WebSocket Gateway reject any intent-write request that lacks an Action Assertion envelope, before it reaches a domain service.
   - **Domain service:** the owning service recomputes the canonical payload hash from the request it is about to execute. It then calls the Biometric Attestation Verifier (BAV) with `VerifyAndConsume`. The client's claimed hash is never trusted.
   - **Storage:** every intent-bearing row has a non-null `assertion_id`. The domain services' database roles have no `UPDATE` rights on content columns outside the assertion-carrying stored procedures and prepared statements.
2. **BAV is the only component that says "yes".** It is small, stateless apart from its stores, written in a memory-safe language, and deployed in its own namespace and account. It fails closed: if BAV or the challenge store is unavailable, writes are rejected and reads continue.
3. **The server is untrusted for content and for authorship.** Message content is end-to-end encrypted. Action Assertions are forwarded to recipients so clients can verify authorship themselves; a compromised server cannot forge a message that carries a valid assertion.
4. **Reads and writes are separated.** Reads (feed, timelines, history sync) never touch BAV. Only the write path pays the verification cost, which is one P-256 signature verification and two store round-trips.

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
        POST["Post / Comment / Reaction Service"]
        GRAPH["Social Graph Service"]
        FEED["Feed Service"]
        MEDIA["Media Service"]
        NOTIF["Notification Service"]
        ABUSE["Abuse / Risk Service"]
    end

    subgraph Data["Data plane"]
        PG[("PostgreSQL<br/>users, devices, credentials,<br/>posts, comments, graph")]
        SCY[("ScyllaDB<br/>messages, reactions,<br/>action_assertions")]
        REDIS[("Redis Cluster<br/>challenges, presence,<br/>feed cache, rate limits")]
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
    APIGW --> POST
    APIGW --> GRAPH
    APIGW --> FEED
    APIGW --> MEDIA
    APIGW --> KEYS
    WSGW --> MSG

    MSG -- VerifyAndConsume --> BAV
    POST -- VerifyAndConsume --> BAV
    AUTH -- IssueChallenge --> BAV
    BAV --> REDIS
    BAV --> SCY
    BAV --> PG
    AUTH --> PG
    AUTH --> KMS
    BAV --> KMS

    MSG --> SCY
    MSG --> REDIS
    POST --> PG
    POST --> SCY
    GRAPH --> PG
    FEED --> REDIS
    FEED --> GRAPH
    MEDIA --> S3
    KEYS --> PG

    MSG --> KAFKA
    POST --> KAFKA
    BAV --> KAFKA
    GRAPH --> KAFKA
    KAFKA --> FEED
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
| **Post / Comment / Reaction Service** | CRUD for posts, comments and reactions. Canonicalizes content, computes `content_hash`, calls BAV, writes the row with its `assertion_id`, and emits events. | `posts`, `post_revisions`, `comments`, `reactions` | Edits create a new revision with its own assertion. |
| **Social Graph Service** | Friend requests, follows, blocks, group and page membership; answers "can A see or write to B?". | `friendships`, `follows`, `blocks` | Domain services consult it for authorization before they call BAV. |
| **Feed Service** | Hybrid fan-out: fan-out-on-write for authors with fewer than 10k followers, fan-out-on-read for larger accounts. Ranking; per-user timeline cache. | Timeline cache (Redis), feed index | Read-only with respect to user intent. Consumes Kafka. |
| **Media Service** | Pre-signed upload URLs; malware scanning and transcoding for public media; opaque encrypted blobs for E2EE media. | Media metadata, S3 | Media is uploaded first. Its SHA-256 is included in the `content_hash` of the action that references it, so the biometric signature covers the media. |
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
| **Backend services** | **Go** for the Gateway glue, Auth, Messaging, Post, Graph, Feed, Media and Notification services. | Good concurrency for I/O-bound services, a large hiring pool, and fast builds. |
| **BAV** | **Rust** (tonic gRPC, `p256`/`ring`, `webauthn-rs`, an X.509 attestation parser). | BAV parses attacker-controlled CBOR, ASN.1 and X.509 on the most security-critical path, so memory safety is a requirement there. It also shares the canonicalization crate with clients. |
| **WebSocket Gateway** | Go (`epoll`-based, e.g. `gobwas/ws`), protobuf frames. | About 1 M or more connections per node with a small memory footprint per connection. |
| **Internal RPC** | gRPC and protobuf, mTLS with SPIFFE identities (Istio ambient or Linkerd). | Strong service identity lets BAV restrict its callers by allowlist. |
| **External API** | REST/JSON over HTTPS for the social features; WebSocket with protobuf for messaging. | REST is simple to cache and debug. Binary frames suit ciphertext. |
| **Relational store** | **PostgreSQL 16**, Patroni HA, partitioned by hash on `user_id`. Move to Citus when a single primary is exhausted. | Users, credentials, posts, comments and graph edges need transactions, constraints and foreign keys. The `assertion_id NOT NULL` invariant lives here. |
| **Wide-column store** | **ScyllaDB** | Messages, reactions and assertions are append-heavy, partition-keyed and very large. Scylla provides predictable p99 latency without JVM garbage-collection tuning. Lightweight transactions give the uniqueness guarantee on challenge consumption. |
| **Cache / ephemeral** | **Redis Cluster** 7 | Challenges (TTL 60 s, atomic `GETDEL`), presence, typing, rate-limit counters, timeline cache. |
| **Event bus** | **Kafka** (KRaft) | Durable fan-out to Feed, Notification, Abuse and Audit; replay for rebuilds. |
| **Blob storage** | S3 and CDN; S3 Object Lock for audit. | Standard choice. WORM storage gives a tamper-evident audit trail. |
| **Search** | OpenSearch (public posts, people, pages only). | E2EE content is never indexed server-side. |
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
- Relational tables use PostgreSQL DDL. High-volume tables (`action_assertions`, `messages`, `reactions`) use ScyllaDB CQL.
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
                   ('MESSAGE_SEND','POST_CREATE','POST_EDIT','COMMENT_CREATE','REACTION_SET')),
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
    action_type      text,            -- MESSAGE_SEND | POST_CREATE | POST_EDIT | COMMENT_CREATE | REACTION_SET
    target_id        text,            -- conversation_id / post_id / comment_id, etc.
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

```sql
-- PostgreSQL
CREATE TABLE posts (
    id                 UUID PRIMARY KEY,
    author_id          UUID        NOT NULL REFERENCES users(id),
    container_type     TEXT        NOT NULL DEFAULT 'PROFILE'
                       CHECK (container_type IN ('PROFILE','GROUP','PAGE')),
    container_id       UUID,
    visibility         TEXT        NOT NULL DEFAULT 'FRIENDS'
                       CHECK (visibility IN ('PUBLIC','FRIENDS','GROUP','ONLY_ME')),
    body               TEXT        NOT NULL DEFAULT '',
    media              JSONB       NOT NULL DEFAULT '[]',  -- [{media_id, sha256, type}]
    content_hash       BYTEA       NOT NULL,               -- over canonical(body, media hashes, visibility)
    assertion_id       UUID        NOT NULL UNIQUE,        -- POST_CREATE assertion; also the idempotency key
    revision           INT         NOT NULL DEFAULT 1,
    last_edit_assertion_id UUID,                           -- latest POST_EDIT assertion
    created_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
    edited_at          TIMESTAMPTZ,
    deleted_at         TIMESTAMPTZ,
    CHECK ((revision = 1) = (last_edit_assertion_id IS NULL))
);
CREATE INDEX posts_author_idx ON posts (author_id, created_at DESC) WHERE deleted_at IS NULL;
CREATE INDEX posts_container_idx ON posts (container_type, container_id, created_at DESC);

-- Immutable edit history: every revision is individually biometric-authorized.
CREATE TABLE post_revisions (
    post_id       UUID        NOT NULL REFERENCES posts(id),
    revision      INT         NOT NULL,
    body          TEXT        NOT NULL,
    media         JSONB       NOT NULL,
    content_hash  BYTEA       NOT NULL,
    assertion_id  UUID        NOT NULL UNIQUE,   -- POST_CREATE (rev 1) or POST_EDIT (rev > 1)
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (post_id, revision)
);

CREATE TABLE comments (
    id                UUID PRIMARY KEY,
    post_id           UUID        NOT NULL REFERENCES posts(id),
    parent_comment_id UUID        REFERENCES comments(id),
    author_id         UUID        NOT NULL REFERENCES users(id),
    body              TEXT        NOT NULL,
    media             JSONB       NOT NULL DEFAULT '[]',
    content_hash      BYTEA       NOT NULL,
    assertion_id      UUID        NOT NULL UNIQUE,   -- COMMENT_CREATE assertion
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    deleted_at        TIMESTAMPTZ
);
CREATE INDEX comments_post_idx ON comments (post_id, created_at);
```

```sql
-- ScyllaDB (CQL). One reaction per user per target, by construction of the primary key.
CREATE TABLE reactions (
    target_type   text,            -- POST | COMMENT
    target_id     uuid,
    user_id       uuid,
    reaction      text,            -- LIKE | LOVE | HAHA | WOW | SAD | ANGRY | NONE (removed)
    assertion_id  timeuuid,        -- REACTION_SET assertion; not unique if a batched assertion covers several targets
    updated_at    timestamp,
    PRIMARY KEY ((target_type, target_id), user_id)
);

CREATE TABLE reaction_counts (
    target_type text,
    target_id   uuid,
    reaction    text,
    cnt         counter,
    PRIMARY KEY ((target_type, target_id), reaction)
);
```

Removing a reaction is a `REACTION_SET` with `reaction = 'NONE'`. It also expresses intent, so it requires an assertion. Reactions to E2EE messages are ordinary encrypted messages (`MESSAGE_SEND`) and do not use this table.

### 10.5 Social graph (PostgreSQL)

```sql
-- Symmetric friendship stored once per pair.
CREATE TABLE friendships (
    user_low      UUID        NOT NULL REFERENCES users(id),
    user_high     UUID        NOT NULL REFERENCES users(id),
    status        TEXT        NOT NULL
                  CHECK (status IN ('PENDING','ACCEPTED','DECLINED','BLOCKED')),
    requested_by  UUID        NOT NULL REFERENCES users(id),
    blocked_by    UUID        REFERENCES users(id),
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    responded_at  TIMESTAMPTZ,
    PRIMARY KEY (user_low, user_high),
    CHECK (user_low < user_high),
    CHECK (requested_by IN (user_low, user_high))
);
CREATE INDEX friendships_high_idx ON friendships (user_high, status);

-- Asymmetric follow edges (pages, public profiles).
CREATE TABLE follows (
    follower_id  UUID        NOT NULL REFERENCES users(id),
    followee_id  UUID        NOT NULL,              -- user or page id
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (follower_id, followee_id)
);
CREATE INDEX follows_followee_idx ON follows (followee_id);
```

Friend requests and follows are outside the five mandated action types, so they are session-authorized in the MVP. Bringing them under biometric authorization later would mean adding an action type to the canonical payload and the `action_challenges` check constraint, with no structural change.

### 10.6 Invariants enforced by the model

| Invariant | Mechanism |
|---|---|
| No intent write without an assertion | `assertion_id NOT NULL` on `posts`, `post_revisions` and `comments`. The `messages` and `reactions` rows are written only through service code paths that require a BAV `OK`. Database roles for other services have no write grants on these tables. |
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
| Action authorization | Every `MESSAGE_SEND`, `POST_CREATE`, `POST_EDIT`, `COMMENT_CREATE` and `REACTION_SET` request carries an `action_assertion` object in the body. The gateway rejects requests without one (`428`) before they reach a domain service. |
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
| `POST_CREATE` | `POST /v1/posts` | Container: `usr_…`, `grp_…` or `page_…` | `JCS({text, media:[{media_id, sha256}], audience})` |
| `POST_EDIT` | `PATCH /v1/posts/{id}` | `post_id` | Same as `POST_CREATE`, plus `base_version` |
| `COMMENT_CREATE` | `POST /v1/comments` | `post_id` (or the parent `comment_id` for replies) | `JCS({text, media})` |
| `REACTION_SET` | `POST /v1/reactions` | `post_id` or `comment_id` | `JCS({reaction})`, where `reaction` may be `"NONE"` (removing a reaction is also an intent and also requires an assertion) |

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
  "action_type": "REACTION_SET",
  "credential_id": "cred_01HZX4T9M2Q8",
  "count": 1
}

// Response 201
{
  "challenges": [
    {
      "challenge_id": "chl_01J2F6K3ZV7P",
      "nonce": "q83vEjRWeJAbzev_3q2-7w",
      "action_type": "REACTION_SET",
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

### 11.6 `POST /v1/posts` and `PATCH /v1/posts/{post_id}`

```json
// POST /v1/posts — Request
{
  "container_id": "usr_8f3a21",
  "text": "Shipping Pulse today.",
  "media": [{ "media_id": "med_5521", "sha256": "sha256:ab41…" }],
  "audience": "FRIENDS",
  "action_assertion": {
    "version": 1,
    "format": "webauthn",
    "credential_id": "cred_01HZY7WEB",
    "challenge_id": "chl_01J2F7A1",
    "signed_payload": {
      "v": 1,
      "user_id": "usr_8f3a21",
      "credential_id": "cred_01HZY7WEB",
      "action_type": "POST_CREATE",
      "target_id": "usr_8f3a21",
      "content_hash": "sha256:1c7d…",
      "nonce": "pX2c…",
      "client_ts": "2025-06-01T12:10:00.000Z"
    },
    "authenticator_data": "SZYN5YgOjGh0NBcPZHZgW4_krrmihjLHmVzzuoMdl2MFAAAAEw",
    "client_data_json": "eyJ0eXBlIjoid2ViYXV0aG4uZ2V0Iiwi…",
    "signature": "MEYCIQC…"
  }
}

// Response 201
{
  "post_id": "pst_01J2F7B9",
  "version": 1,
  "created_at": "2025-06-01T12:10:00.412Z",
  "assertion_id": "aa_01J2F7BA",
  "biometric_verified": true,
  "next_challenge": { "challenge_id": "chl_01J2F7BC", "nonce": "…", "action_type": "POST_CREATE", "expires_at": "…" }
}
```

`PATCH /v1/posts/{post_id}` takes `{ "base_version": 1, "text": "...", "media": [...], "audience": "...", "action_assertion": {…} }` with `action_type = POST_EDIT` and `target_id = post_id`. Each post version stores its own `assertion_id`, so edit history is individually provable. A stale `base_version` returns `409 VERSION_CONFLICT`. The challenge is still consumed, and the client must prompt again.

### 11.7 `POST /v1/comments`

```json
// Request
{
  "post_id": "pst_01J2F7B9",
  "parent_comment_id": null,
  "text": "Congrats!",
  "action_assertion": { "…": "action_type=COMMENT_CREATE, target_id=pst_01J2F7B9" }
}

// Response 201
{ "comment_id": "cmt_01J2F8", "created_at": "2025-06-01T12:11:09Z", "assertion_id": "aa_01J2F8A", "biometric_verified": true, "next_challenge": { "…": "…" } }
```

### 11.8 `POST /v1/reactions` (`REACTION_SET`)

```json
// Request
{
  "target_id": "pst_01J2F7B9",
  "reaction": "LIKE",
  "action_assertion": {
    "version": 1,
    "format": "pulse-native-v1",
    "credential_id": "cred_01HZX4T9M2Q8",
    "challenge_id": "chl_01J2F9C2",
    "signed_payload": {
      "v": 1,
      "user_id": "usr_8f3a21",
      "credential_id": "cred_01HZX4T9M2Q8",
      "action_type": "REACTION_SET",
      "target_id": "pst_01J2F7B9",
      "content_hash": "sha256:5e0a…",
      "nonce": "m4Qx…",
      "client_ts": "2025-06-01T12:12:00.101Z",
      "counter": 4183
    },
    "signature": "MEQCIG…"
  }
}

// Response 200
{
  "target_id": "pst_01J2F7B9",
  "reaction": "LIKE",
  "previous_reaction": "NONE",
  "assertion_id": "aa_01J2F9D",
  "biometric_verified": true,
  "next_challenge": { "…": "…" }
}
```

The call is an upsert, and `reaction: "NONE"` removes the reaction.

**Batch variant, `POST /v1/reactions/batch`.** This endpoint supports the rapid-like batching UX. The client queues up to 10 reactions for at most 5 s and shows one prompt that lists them ("Like 4 posts"). It signs one assertion with `target_id = "batch"` and `content_hash = SHA-256(JCS([{target_id, reaction}, …]))`. The server verifies the assertion once and applies the items atomically per item. Every reaction row references the same `assertion_id` with a `batch_index`. Every reaction is still explicitly enumerated in a payload signed after a fresh biometric check, so no reaction is authorized that the user did not see listed.

### 11.9 Read endpoints (session only, no assertion)

- `GET /v1/feed?cursor=`
- `GET /v1/posts/{id}`
- `GET /v1/posts/{id}/comments`
- `GET /v1/conversations`
- `GET /v1/conversations/{id}/messages?after_seq=`
- `GET /v1/users/{id}`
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
| 409 | `VERSION_CONFLICT` | `POST_EDIT` on a stale `base_version` | Refetch, then prompt again |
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

### 12.3 Liking a post (`REACTION_SET`)

```mermaid
sequenceDiagram
    autonumber
    actor U as User
    participant App as Pulse App
    participant HW as Secure Enclave / StrongBox
    participant GW as API Gateway
    participant RS as Reaction Service (Social)
    participant BAV as Biometric Attestation Verifier
    participant R as Redis
    participant DB as ScyllaDB
    participant K as Kafka
    participant FN as Feed and Notification Services

    U->>App: Tap Like on post
    App->>App: Optimistic UI shows pending state (not yet counted)
    opt No cached challenge
        App->>GW: POST /v1/actions/challenge (REACTION_SET)
        GW-->>App: challenge_id and nonce
    end
    App->>App: Build signed_payload (REACTION_SET, post_id, hash of reaction LIKE, nonce, client_ts, counter)
    App->>HW: Request signature over action_hash
    HW->>U: Biometric prompt "Like this post"
    U->>HW: Fingerprint or face match
    HW-->>App: Signature
    App->>GW: POST /v1/reactions with Action Assertion
    GW->>GW: Session check, rate limit, reject if assertion absent (428)
    GW->>RS: Forward
    RS->>BAV: Verify(assertion, post_id, hash of reaction)
    BAV->>R: GETDEL challenge
    BAV->>BAV: Verify binding, freshness, payload, signature, UV, counter
    alt Valid
        BAV->>DB: Write action_assertions row
        BAV-->>RS: OK assertion_id
        RS->>DB: Upsert reaction (user_id, post_id, LIKE, assertion_id)
        RS->>K: Publish reaction.set
        RS-->>App: 200 with next_challenge
        App->>App: Confirm like in UI
        K-)FN: Update counters, ranking signals, notify post author
    else Invalid
        BAV-->>RS: Reject with code
        RS-->>App: 4xx error
        App->>App: Roll back pending like
    end
```

---

## 13. Scalability & Performance

### 13.1 Design-point load (assumptions for year-2 capacity)

| Metric | Value |
|---|---|
| DAU | 50 M |
| Messages | 40 per DAU per day → 2 B/day (≈23 k/s average, ≈70 k/s peak) |
| Reactions, comments and posts | ≈24 per DAU per day → 1.2 B/day (≈14 k/s average, ≈45 k/s peak) |
| Action Assertions to verify | ≈3.2 B/day (≈37 k/s average, ≈115 k/s peak) |
| Concurrent WebSocket connections | ≈15 M at peak |
| Feed reads | ≈500 M/day |

### 13.2 The biometric path is the hot path

| Concern | Design |
|---|---|
| **Signature verification CPU** | ECDSA P-256 verification costs roughly 50–100 µs per core. At 115 k/s peak that is about 12 cores of pure crypto. The BAV is stateless and autoscaled on CPU. It is provisioned at 3× peak across at least 3 availability zones, because it is a fail-closed dependency for every write. |
| **Credential lookup** | Public keys are cached in-process (LRU, 60 s TTL) and in Redis. Revocation is pushed through Kafka `credential.revoked` to bust caches within 2 s. A revoked credential therefore stops working within one cache TTL in the worst case. |
| **Challenge store** | Redis Cluster holds `chl:{id}` → `{user, cred, action_type, nonce}` with a 60 s TTL. At peak there are about 7 M live keys (around 2 GB). Consumption is a single atomic `GETDEL`. Challenges are region-local: the ID encodes the region, and the gateway routes the write to the issuing region. This avoids cross-region replication races that would open a replay window. |
| **Counter check** | The last counter per credential is updated with a compare-and-set Lua script (`if new > cur then set`) and flushed asynchronously to PostgreSQL. This tolerates out-of-order arrival of concurrent requests from one device, which the client serializes anyway because prompts are modal. |
| **Extra round trip** | Removed by `next_challenge` piggybacking and WebSocket pre-push (§11.4). Target server-side overhead of authorization is ≤ 5 ms at p50 and ≤ 15 ms at p99. |
| **Human latency** | The biometric prompt takes roughly 0.3–1.0 s, depending on sensor and modality, and dominates. The client starts encryption and media upload before the prompt and signs last, so the prompt is the only serial step. |
| **Assertion storage** | About 450 bytes per assertion → about 1.4 TB/day raw. `action_assertions` lives in ScyllaDB, partitioned by `(user_id, day)` with time-window compaction. It stays hot for 90 days and is then compacted to Parquet in S3 (zstd, about 5× smaller) for the audit retention period. Message assertions are also stored inline with the message row, because recipients need them. |

### 13.3 Service-level scaling

- **WebSocket gateway.** Target about 500 k connections per node, so about 30 nodes at peak plus headroom. Nodes are stateless apart from the connection table. A Redis presence map routes `user → gateway node`. Kafka consumers are partitioned by `conversation_id` for ordered fan-out. The gateway checks only that an assertion is present; all verification happens in the BAV behind the Messaging service.
- **Messaging.** ScyllaDB is partitioned by `(conversation_id, bucket)` and clustered by `conversation_seq`. Each device has an offline queue with a 30-day TTL. Large-group fan-out is asynchronous through Kafka. MLS means one ciphertext per message regardless of group size.
- **Feed.** Hybrid fan-out. Fan-out-on-write goes into Redis timelines for authors with fewer than 10 k followers, and fan-out-on-read merges in high-follower authors and pages. Ranking features are consumed from Kafka.
- **Reactions and counters.** The reaction row is written synchronously as the source of truth and references `assertion_id`. Counts are aggregated asynchronously through Kafka into a Redis and ScyllaDB counter table and are eventually consistent within 2 s.
- **Social graph.** PostgreSQL is sharded by `user_id` (Citus or application-level sharding), with read replicas and a Redis adjacency cache.
- **Media.** Uploads go directly to S3 through pre-signed URLs, and a CDN serves public media. E2E media is stored as opaque ciphertext blobs.

### 13.4 Availability and SLOs

| SLO | Target |
|---|---|
| Write API availability (including BAV) | 99.95% |
| BAV verify latency | p99 ≤ 15 ms |
| Message send → ack (server side) | p99 ≤ 150 ms |
| Message end-to-end delivery (both parties online, excluding the prompt) | p99 ≤ 500 ms |
| Feed load | p95 ≤ 300 ms |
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
| **Action rate limits** (token buckets per user and per credential, held in Redis) | `MESSAGE_SEND` 60/min, with stricter limits toward non-contacts. `REACTION_SET` 120/min. `COMMENT_CREATE` 20/min. `POST_CREATE` 30/h. New accounts get 25% of these limits for 7 days. |
| **Behavioral signals** | Prompt-to-signature timing distribution, since sub-150 ms medians suggest instrumentation. Counter gaps, attestation level, integrity verdict drift, and graph-based spam clustering are also used. The outputs are risk scores that can force re-attestation or suspend a credential. |
| **Public content** | Posts and comments are plaintext to the server. They pass through ML classifiers, hash matching (for example PhotoDNA for CSAM), URL reputation checks and human review queues. |
| **E2E content** | There is no server-side scanning. **Assertion-based franking** is used instead: when a recipient reports a message, the client discloses the plaintext, the content key, the ciphertext and the Action Assertion. The server checks that the ciphertext hashes to the signed `content_hash` and decrypts to the reported plaintext. This is cryptographic proof that the sender's enrolled key authorized exactly that message, and no backdoor is needed. |
| **Metadata-level messaging defenses** | Limits on first contact with non-friends, limits on forwarding fan-out, friction for group invites, and block or report from the first message. |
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

**Integrity.** Audit events flow through Kafka to an append-only store. Each partition is hash-chained. An hourly Merkle root is written to S3 with Object Lock in compliance mode and is cross-signed by a KMS key held in a separate cloud account. A compromised application server can refuse to log, which is detectable through resource rows that have no matching assertion. It cannot forge an assertion, because it holds no user private keys. A nightly reconciliation job asserts that every row in `messages`, `posts`, `post_versions`, `comments` and `reactions` references a valid, verifiable assertion, and any orphan pages security.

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

Durations are planning estimates, to be revised after Phase 0.

| Phase | Scope | Exit criteria |
|---|---|---|
| **0. Feasibility spike** (about 6 weeks) | Prototype per-use biometric keys on iOS (Secure Enclave) and Android (Keystore/StrongBox). Measure prompt latency and failure rates on a range of real devices. Prototype BAV signature and attestation verification. Run UX tests on prompt fatigue for messages and likes. Start the DPIA and the legal review. | Measured prompt latency and failure rate per device class; a go/no-go decision on per-action prompts for reactions; a list of supported devices. |
| **1. Internal alpha** (about 3 months) | Enrollment with attestation, the challenge service, the BAV, and `MESSAGE_SEND` for 1:1 E2E chats (Signal protocol) on iOS and Android. Recipient-side verification and badge. `action_assertions` storage and basic audit. One region. | Every stored message has a verifiable assertion (reconciliation job clean); BAV p99 within target under load test; fail-closed behavior proven in chaos tests. |
| **2. Closed beta** (about 3 months) | Posts, comments, reactions (single and batch), feed with fan-out-on-write, media upload, push notifications. Device management, re-enrollment after a biometric change, and a first recovery flow. Rate limits and basic spam classifiers. "Verified activity" screen. | Beta cohort retention and prompt-abandonment metrics acceptable; recovery flow tested end to end; external security review started. |
| **3. Public launch** (about 3–4 months) | Web client through WebAuthn. Group messaging with MLS. Key-transparency log with client auditing. Assertion-based franking and reporting, moderation tooling, DSA processes. Tamper-evident audit pipeline. Multi-AZ tier-0 hardening and SLO dashboards. | External crypto review and pen test findings closed; DPIA signed off; legal opinion on US biometric laws obtained; SLOs met for 30 days. |
| **4. Scale and hardening** (ongoing) | Multi-region active-active, hybrid feed fan-out, cold-storage tiering for assertions, behavioral risk scoring, sealed-sender-style delivery, accessibility path, SOC 2 / ISO 27001. | Design-point load of §13.1 sustained in load tests; compliance audits passed. |

**Explicitly out of the MVP:** server-side biometric matching, voice and video calls, ads, public pages at celebrity scale, and third-party API access (a third-party client cannot be allowed to hold assertion authority without a separate design).

---

## 16. Open Questions & Risks

### 16.1 Open questions

1. **Is per-action friction viable for reactions?** A prompt per like may sharply reduce engagement. The batch variant (§11.8) is a mitigation, but it needs user testing. The fallback option, a short "authorization window" after one biometric match, would weaken the core promise and needs an explicit product decision.
2. **What is the non-biometric path?** Users who cannot use biometrics, and devices without qualifying hardware, need an alternative (device PIN bound to the same hardware key, or a FIDO2 security key). Should such actions carry a different badge?
3. **Account recovery.** If all devices are lost, what proves ownership well enough to enroll a new credential? Candidates are recovery codes, trusted contacts, a waiting period, or ID verification. Recovery is the weakest link of the whole scheme and the natural target for account takeover.
4. **Deniability.** Is removing deniability for private messages acceptable to users and in all launch markets? An alternative is to make message assertions verifiable only by the server and the recipients (for example with designated-verifier techniques), at the cost of complexity and weaker franking.
5. **Counters on multi-device and WebAuthn.** Many passkey providers always report `signCount = 0`, and synced passkeys are not device-bound. Do we accept synced passkeys on the web, or require device-bound authenticators?
6. **Attestation policy.** Which attestation levels are accepted (StrongBox only, or TEE too)? How are devices handled whose attestation keys are leaked or revoked after enrollment?
7. **Edits and deletes of messages, follows, blocks, profile changes.** These express intent too. Which of them join the list of asserted action types, and when?
8. **Retention of assertions.** The 13-month default trades auditability against data minimization. It needs confirmation from legal per jurisdiction.
9. **Offline composition.** A 60 s challenge prevents signing while offline. Do we queue unsigned drafts and prompt on reconnect (current assumption), or design a longer-lived offline challenge?

### 16.2 Risks

| Risk | Impact | Mitigation |
|---|---|---|
| **Prompt fatigue and churn** | Users abandon the app, or approve prompts reflexively, which empties the guarantee of meaning | Phase 0 UX measurements; batching; clear prompt text naming the action; go/no-go gate before building the social features |
| **"Provably the owner" is overstated** | A biometric match proves that an enrolled biometric was presented on an enrolled device. It does not prove freedom from coercion, a sleeping user's finger, a second person enrolled in the device's biometric set, or sensor spoofing | Careful product and legal wording; invalidate keys on biometric set change; user-visible activity log; fast revocation |
| **Compromised client or OS** | Malware could show one action and have another signed, since the OS prompt cannot display trusted transaction details on most platforms | Attestation and integrity verdicts, risk scoring, the activity log; evaluate platform "protected confirmation" features where available. This is a residual risk and is not fully solvable server-side |
| **Platform dependency** | Behavior of biometric key policies, attestation formats and integrity APIs varies by vendor and OS version, and can change | Device compatibility matrix from Phase 0; abstraction layer in the client; versioned `format` field; monitoring of attestation failure rates per model |
| **BAV as a single point of failure** | Fail-closed means that a BAV or challenge-store outage stops all writes | Tier-0 treatment (§13.4), 3× provisioning, multi-AZ, chaos tests; the client queues drafts locally |
| **Recovery and enrollment abuse** | An attacker who enrolls their own device gets fully "verified" actions | Approval from an existing device, notifications to all devices, waiting periods on recovery, key-transparency monitoring |
| **Device farms** | Paid humans with real devices defeat the automation barrier | Layered abuse controls (§14.1); per-device account caps; graph and behavioral detection |
| **Legal exposure on biometrics** | Regulators or courts may treat Pulse as processing biometric data despite on-device matching | DPIA, explicit consent, external legal opinion, no server-side biometrics |
| **Non-repudiation harms users** | Signed messages can be used as evidence against senders, including by hostile parties | Clear disclosure; revisit open question 4; legal review of requests |
| **Cost and capacity estimates are assumptions** | The load figures, storage sizes and latency targets in §13 are unmeasured design points | Validate with load tests in Phase 1 and revise before committing to infrastructure spend |
| **Cryptographic or protocol flaws** | A canonicalization mismatch or binding error could allow a signature to be reused for a different action | Domain-separated signing, strict JCS test vectors across all clients, external review before launch |
