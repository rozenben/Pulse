// Web onboarding (D-15): OTP → WebAuthn registration bound to the E2EE keys
// and the DPoP key → PENDING LINKED credential → QR → primary DEVICE_LINK
// approval → session.
import { api, call } from "./api.js";
import { b64url, unb64url } from "./b64.js";
import { dpopKey } from "./dpop.js";
import { loadState, patchState } from "./state.js";
import { pulseCore } from "./wasm.js";

export async function startOnboarding(handle: string): Promise<string> {
  const r = await call<{ onboarding_id: string }>("POST", "/v1/onboarding/sessions", { handle });
  patchState({ handle, onboardingId: r.onboarding_id });
  return r.onboarding_id;
}

export async function verifyOtp(code: string): Promise<void> {
  const st = loadState();
  const r = await call<{ tokens: { access_token: string } }>(
    "POST",
    `/v1/onboarding/${st.onboardingId}/otp/verify`,
    { code },
  );
  patchState({ onboardingToken: r.tokens.access_token });
}

/** Validates a display name like the server: 1–40 characters after trimming,
 *  no control, invisible or bidi-override characters. Returns "" if valid. */
export function displayNameError(raw: string): string {
  const s = raw.trim().replace(/[ \t\u00a0\u3000]+/g, " ");
  if (!s) return "Enter your name.";
  if ([...s].length > 40) return "Use at most 40 characters.";
  if (/[\p{Cc}\p{Zl}\p{Zp}\u115f\u1160\u3164\uffa0\u2800\u180e\u034f]/u.test(s) || /[\p{Cf}]/u.test(s.replace(/[\u200c\u200d]/g, "")))
    return "Your name contains invisible or control characters.";
  return "";
}

/** The account's current display name, if this number already has an account (prefill). */
export async function existingDisplayName(): Promise<string | null> {
  const st = loadState();
  if (!st.onboardingId || !st.onboardingToken) return null;
  const r = await call<{ display_name?: string | null }>("GET", `/v1/onboarding/${st.onboardingId}`, undefined, st.onboardingToken);
  return r.display_name ?? null;
}

export function setDisplayName(name: string): void {
  patchState({ displayName: name.trim().replace(/[ \t\u00a0\u3000]+/g, " ") });
}

/** After approval: save the sign-up name to the profile (session-authenticated). */
export async function saveSignupName(): Promise<void> {
  const name = loadState().displayName;
  if (!name) return;
  await api("PATCH", "/v1/me", { display_name: name });
  patchState({ displayName: undefined });
}

/** Register the WebAuthn credential (UV required) and enroll it PENDING. */
export async function enrollWebAuthn(name: string): Promise<{ credential_id: string; qr: string }> {
  const st = loadState();
  const tok = st.onboardingToken;
  const core = await pulseCore();
  const opts = await call<{ challenge_id: string; challenge: string }>(
    "POST",
    "/v1/devices/enrollment/options",
    { platform: "webauthn" },
    tok,
  );
  const keys = JSON.parse(core.webE2eeKeys()) as { public: unknown; secrets: Record<string, string> };
  const binding = {
    v: 1,
    enrollment_challenge: opts.challenge,
    platform: "webauthn",
    e2ee: keys.public,
    device: { model: "Web browser", os_version: navigator.platform || "web", app_version: "pulse-web/0.1", name },
    dpop_jkt: (await dpopKey()).jkt,
  };
  const challenge = unb64url(core.webBindingChallenge(JSON.stringify(binding)));
  const userId = new Uint8Array(16);
  crypto.getRandomValues(userId);
  const cred = (await navigator.credentials.create({
    publicKey: {
      rp: { id: location.hostname, name: "Pulse" },
      user: { id: userId, name: st.handle ?? "pulse", displayName: st.displayName ?? name },
      challenge: challenge as BufferSource,
      pubKeyCredParams: [{ type: "public-key", alg: -7 }],
      authenticatorSelection: { userVerification: "required", residentKey: "discouraged" },
      attestation: "direct",
      timeout: 120_000,
    },
  })) as PublicKeyCredential | null;
  if (!cred) throw new Error("registration cancelled");
  const att = cred.response as AuthenticatorAttestationResponse;
  const spki = att.getPublicKey();
  if (!spki) throw new Error("authenticator returned no public key");
  const xsig = core.identityXsig(keys.secrets.identity_seed!, b64url(spki));
  const v = await call<{ credential_id: string }>(
    "POST",
    "/v1/devices/enrollment/webauthn/verify",
    {
      challenge_id: opts.challenge_id,
      binding,
      credential_id: b64url(cred.rawId),
      attestation_object: b64url(att.attestationObject),
      client_data_json: b64url(att.clientDataJSON),
      identity_xsig: xsig,
    },
    tok,
  );
  const link = await call<{ qr: string }>("POST", "/v1/devices/link-sessions", { kind: "SIGNING" }, tok);
  patchState({ credentialId: v.credential_id, webauthnId: b64url(cred.rawId), qr: link.qr, e2eeSecrets: keys.secrets });
  return { credential_id: v.credential_id, qr: link.qr };
}

/** Poll once: returns true when the primary approved and a session exists. */
export async function tryComplete(): Promise<boolean> {
  const st = loadState();
  try {
    const r = await call<{ user_id: string; device_id: string; tokens: { access_token: string; refresh_token: string } }>(
      "POST",
      `/v1/onboarding/${st.onboardingId}/complete`,
      {},
      st.onboardingToken,
    );
    patchState({
      userId: r.user_id,
      deviceId: r.device_id,
      accessToken: r.tokens.access_token,
      refreshToken: r.tokens.refresh_token,
      onboardingToken: undefined,
    });
    // Kept in state on failure; the app shell retries (saveSignupName).
    await saveSignupName().catch(() => undefined);
    return true;
  } catch (e: any) {
    if (e?.code === "CREDENTIAL_ON_HOLD") return false;
    throw e;
  }
}
