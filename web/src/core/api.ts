// HTTP client for pulsed: every authenticated call carries an access token
// and a fresh DPoP proof. Errors surface the RFC 9457 `code`.
import { dpopProof } from "./dpop.js";
import { loadState, saveState } from "./state.js";

export class ApiError extends Error {
  constructor(
    public status: number,
    public code: string,
    public body: unknown,
  ) {
    super(`${status} ${code}`);
  }
}

function htu(path: string): string {
  return location.origin + path.split("?")[0];
}

async function raw(method: string, path: string, body: unknown, token?: string): Promise<Response> {
  const headers: Record<string, string> = { "Content-Type": "application/json" };
  headers.DPoP = await dpopProof(method, htu(path), token);
  if (token) headers.Authorization = `DPoP ${token}`;
  return fetch(path, { method, headers, body: body === undefined ? undefined : JSON.stringify(body) });
}

async function parse<T>(res: Response): Promise<T> {
  const text = await res.text();
  let j: unknown = undefined;
  try {
    j = text ? JSON.parse(text) : {};
  } catch {
    j = { raw: text };
  }
  if (!res.ok) {
    const code = (j as { code?: string })?.code ?? "HTTP_" + res.status;
    throw new ApiError(res.status, code, j);
  }
  return j as T;
}

/** Unauthenticated or onboarding-scoped call with an explicit token. */
export async function call<T = any>(method: string, path: string, body?: unknown, token?: string): Promise<T> {
  return parse<T>(await raw(method, path, body, token));
}

let refreshing: Promise<void> | undefined;

async function refresh(): Promise<void> {
  const st = loadState();
  if (!st.refreshToken) throw new ApiError(401, "SESSION_INVALID", {});
  const r = await call<{ tokens?: { access_token: string; refresh_token: string } } & Record<string, any>>(
    "POST",
    "/v1/sessions/refresh",
    { refresh_token: st.refreshToken },
  );
  const t = r.tokens ?? (r as any);
  saveState({ ...st, accessToken: t.access_token, refreshToken: t.refresh_token });
}

/** Session-scoped call; refreshes the access token once on 401. */
export async function api<T = any>(method: string, path: string, body?: unknown): Promise<T> {
  const res = await raw(method, path, body, loadState().accessToken);
  if (res.status === 401 && loadState().refreshToken) {
    refreshing ??= refresh().finally(() => (refreshing = undefined));
    await refreshing;
    return parse<T>(await raw(method, path, body, loadState().accessToken));
  }
  return parse<T>(res);
}
