// Device-local client state (localStorage). The DPoP private key is in
// IndexedDB as a non-extractable CryptoKey; the WebAuthn private key never
// leaves the authenticator. E2EE secrets are kept here in the dev web client
// (see docs/DEVIATIONS.md).

export interface WebState {
  handle?: string;
  onboardingId?: string;
  onboardingToken?: string;
  credentialId?: string; // cred_… wire id
  webauthnId?: string; // b64url raw credential id
  userId?: string;
  deviceId?: string;
  accessToken?: string;
  refreshToken?: string;
  qr?: string;
  displayName?: string; // the 'Your name' step; saved to the profile after approval
  e2eeSecrets?: Record<string, string>;
}

const KEY = "pulse.web.state";

export function loadState(): WebState {
  try {
    return JSON.parse(localStorage.getItem(KEY) ?? "{}") as WebState;
  } catch {
    return {};
  }
}

export function saveState(s: WebState): void {
  localStorage.setItem(KEY, JSON.stringify(s));
}

export function patchState(p: Partial<WebState>): WebState {
  const s = { ...loadState(), ...p };
  saveState(s);
  return s;
}
