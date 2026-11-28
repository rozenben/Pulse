// Gated writes (§4.6): challenge → canonical payload → WebAuthn get() with
// userVerification "required" over the PULSE-AA-v1 digest → envelope →
// submit. Nothing is sent unless the authenticator produced an assertion.
import { api } from "./api.js";
import { b64url, unb64url, uuidv7 } from "./b64.js";
import { buildPayload, type Challenge, type SignedPayload, type Target } from "./payload.js";
import { loadState } from "./state.js";
import { pulseCore } from "./wasm.js";
import { buildRequestOptions } from "../webauthn.js";

/** The user cancelled (or the authenticator refused) the biometric prompt. */
export class PromptCancelled extends Error {
  constructor(cause: unknown) {
    super("verification cancelled");
    this.cause = cause;
  }
}

export interface Envelope {
  version: 1;
  format: "webauthn";
  credential_id: string;
  challenge_id: string;
  signed_payload: SignedPayload;
  signature: string;
  authenticator_data: string;
  client_data_json: string;
}

const MGMT_TYPES = new Set([
  "GRACE_POLICY_SET",
  "ONBOARDING_VETO",
  "DEVICE_REVOKE",
  "DEVICE_LINK",
  "UNFREEZE",
]);

export async function fetchChallenge(actionType: string): Promise<Challenge> {
  const r = await api<{ challenges: Challenge[] }>("POST", "/v1/actions/challenge", {
    action_type: actionType,
    count: 1,
  });
  const c = r.challenges[0];
  if (!c) throw new Error("no challenge issued");
  return c;
}

/** Sign a payload with the enrolled WebAuthn credential. */
export async function signAssertion(
  actionType: string,
  target: Target,
  contentHash: string,
  extra: Record<string, unknown> = {},
): Promise<Envelope> {
  const st = loadState();
  if (!st.credentialId || !st.webauthnId || !st.userId) throw new Error("this browser is not enrolled");
  const challenge = await fetchChallenge(actionType);
  const payload = buildPayload({
    actionType,
    actorId: st.userId,
    credentialId: st.credentialId,
    target,
    contentHash,
    challenge,
    clientActionId: uuidv7(),
    clientTs: Date.now(),
  });
  // Optional signed members (e.g. a `grace` request on MESSAGE_SEND).
  Object.assign(payload, extra);
  if (MGMT_TYPES.has(actionType)) {
    // Management assertions carry `mgmt_type` in place of `action_type` (§2.2).
    const p = payload as unknown as Record<string, unknown>;
    delete p.action_type;
    p.mgmt_type = actionType;
  }
  const core = await pulseCore();
  const digest = unb64url(core.assertionChallenge(JSON.stringify(payload)));
  const opts = buildRequestOptions({
    digest,
    rpId: location.hostname,
    allowCredentialIds: [unb64url(st.webauthnId)],
  });
  let cred: PublicKeyCredential | null;
  try {
    cred = (await navigator.credentials.get({
      publicKey: {
        ...opts,
        allowCredentials: opts.allowCredentials.map((c) => ({ type: c.type, id: c.id as BufferSource })),
        challenge: opts.challenge as BufferSource,
      },
    })) as PublicKeyCredential | null;
  } catch (e) {
    throw new PromptCancelled(e);
  }
  if (!cred) throw new PromptCancelled(null);
  const resp = cred.response as AuthenticatorAssertionResponse;
  return {
    version: 1,
    format: "webauthn",
    credential_id: st.credentialId,
    challenge_id: challenge.challenge_id,
    signed_payload: payload,
    signature: b64url(resp.signature),
    authenticator_data: b64url(resp.authenticatorData),
    client_data_json: b64url(resp.clientDataJSON),
  };
}

/** Sign then submit `body` + action_assertion to a gated route. */
export async function gatedWrite<T = any>(
  method: string,
  path: string,
  actionType: string,
  target: Target,
  contentHash: string,
  body: Record<string, unknown>,
): Promise<T> {
  const env = await signAssertion(actionType, target, contentHash);
  return api<T>(method, path, { ...body, action_assertion: env });
}
