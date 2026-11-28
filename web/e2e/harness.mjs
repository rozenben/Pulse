// Shared e2e harness: brings the stack up through `make run` (on test
// ports), drives Chromium with a CDP virtual authenticator and uses
// pulse-devprimary (a pulse-sim phone) as the approving primary.
import { createRequire } from "node:module";
import { execFile, spawn } from "node:child_process";
import { readFileSync, mkdtempSync, openSync } from "node:fs";
import { tmpdir } from "node:os";
import { connect } from "node:net";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";

const require = createRequire(import.meta.url);
function loadPlaywright() {
  for (const p of ["playwright", "/opt/node-tools/node_modules/playwright"]) {
    try {
      return require(p);
    } catch {}
  }
  throw new Error("playwright not found");
}
export const { chromium } = loadPlaywright();

export const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..", "..");
const run = promisify(execFile);

export const PORTS = {
  web: Number(process.env.PULSE_E2E_WEB_PORT ?? 5273),
  api: Number(process.env.PULSE_E2E_API_PORT ?? 8180),
  bav: Number(process.env.PULSE_E2E_BAV_PORT ?? 7571),
};
export const WEB = `http://localhost:${PORTS.web}`;
export const API = `http://127.0.0.1:${PORTS.api}`;
const RUN_DIR = join(ROOT, ".dev", "run-stack-e2e");
const stackEnv = {
  ...process.env,
  PULSE_RUN_WEB_PORT: String(PORTS.web),
  PULSE_RUN_API_PORT: String(PORTS.api),
  PULSE_RUN_BAV_PORT: String(PORTS.bav),
  PULSE_RUN_DIR: RUN_DIR,
};

export function devEnv() {
  const env = { ...process.env };
  for (const line of readFileSync(join(ROOT, ".dev", "env"), "utf8").split("\n")) {
    const m = /^([A-Z_]+)=(.*)$/.exec(line.trim());
    if (m) env[m[1]] = m[2].replace(/^"|"$/g, "");
  }
  return env;
}

/** `make run` on the test ports (the documented manual path). */
export async function startStack() {
  const log = openSync(join(tmpdir(), `pulse-e2e-run-${process.pid}.log`), "w");
  const p = spawn("make", ["-s", "run"], { cwd: ROOT, env: stackEnv, stdio: ["ignore", log, log] });
  const code = await new Promise((res) => p.on("exit", res));
  if (code !== 0) throw new Error(`make run failed (${code}); see ${tmpdir()}/pulse-e2e-run-${process.pid}.log`);
}

/** True if something accepts TCP connections on `port` (IPv4 or IPv6 loopback). */
function portOpen(port) {
  const probe = (host) =>
    new Promise((res) => {
      const s = connect({ host, port });
      s.once("connect", () => (s.destroy(), res(true)));
      s.once("error", () => res(false));
      s.setTimeout(1000, () => (s.destroy(), res(false)));
    });
  return Promise.all([probe("127.0.0.1"), probe("::1")]).then((r) => r.some(Boolean));
}

/** `make stop`, then prove nothing it started is still listening. */
export async function stopStack() {
  await run("make", ["-s", "stop"], { cwd: ROOT, env: stackEnv });
  for (const [name, port] of Object.entries(PORTS)) {
    if (await portOpen(port)) throw new Error(`make stop left ${name} listening on port ${port}`);
  }
}

/** A fresh simulated phone primary; returns its identity and CLI wrapper. */
export async function newPrimary(...createArgs) {
  const dir = mkdtempSync(join(tmpdir(), "pulse-dp-"));
  const state = join(dir, "primary.json");
  const bin = join(ROOT, ".dev", "bin", "pulse-devprimary");
  const cli = async (cmd, ...args) => {
    const { stdout } = await run(bin, [cmd, "--url", API, "--state", state, ...args], {
      env: devEnv(),
      timeout: 60_000,
    });
    return JSON.parse(stdout.trim().split("\n").pop());
  };
  const info = await cli("create", ...createArgs);
  return { ...info, cli, state, bin };
}

export async function latestOtp(recipient) {
  const r = await fetch(`${API}/v1/dev/outbox?limit=500&recipient=${encodeURIComponent(recipient)}`);
  const j = await r.json();
  const otps = (j.entries ?? []).filter((e) => e.kind === "otp").sort((a, b) => b.id - a.id);
  if (!otps.length) throw new Error("no OTP for " + recipient);
  return otps[0].body.code;
}

/** Chromium page with a CTAP2 internal virtual authenticator (UV capable). */
export async function newBrowser({ isUserVerified = true } = {}) {
  const browser = await chromium.launch();
  const context = await browser.newContext();
  const page = await context.newPage();
  const cdp = await context.newCDPSession(page);
  await cdp.send("WebAuthn.enable");
  const { authenticatorId } = await cdp.send("WebAuthn.addVirtualAuthenticator", {
    options: {
      protocol: "ctap2",
      transport: "internal",
      hasResidentKey: true,
      hasUserVerification: true,
      isUserVerified,
      automaticPresenceSimulation: true,
    },
  });
  const setUV = (v) => cdp.send("WebAuthn.setUserVerified", { authenticatorId, isUserVerified: v });
  return { browser, context, page, cdp, authenticatorId, setUV };
}

/** The mandatory 'Your name' step: keeps a prefilled name (existing account)
 *  unless `name` is given; otherwise types a default. */
export async function fillName(page, name) {
  const input = page.getByTestId("display-name");
  await input.waitFor({ timeout: 30_000 });
  if (!name) {
    await page.waitForFunction(() => document.querySelector('[data-testid="display-name"]')?.value, null, { timeout: 2500 }).catch(() => undefined);
    if (!(await input.inputValue())) name = "Pulse Web User";
  }
  if (name) await input.fill(name);
  await page.getByTestId("save-name").click();
}

/** Full web onboarding: OTP, WebAuthn create (UV), primary DEVICE_LINK approval. */
export async function enroll(page, primary, name) {
  await page.goto(WEB + "/");
  await page.getByTestId("handle").fill(primary.phone);
  await page.getByTestId("start").click();
  await page.getByTestId("otp").waitFor();
  await page.getByTestId("otp").fill(await latestOtp(primary.phone));
  await page.getByTestId("verify-otp").click();
  await fillName(page, name);
  await page.getByTestId("enroll").click();
  await page.locator('[data-testid="qr"], [data-testid="error"]').first().waitFor({ timeout: 30_000 });
  if (await page.getByTestId("error").count()) {
    throw new Error("enrollment failed: " + (await page.getByTestId("error").textContent()));
  }
  const qr = (await page.getByTestId("qr").textContent({ timeout: 30_000 })).trim();
  await primary.cli("approve", "--qr", qr);
  // After sign-in the app lands on Chats.
  await page.locator('[data-testid="app-shell"][data-route="chats"]').waitFor({ timeout: 30_000 });
}

/** Start (or reopen) a 1:1 chat via the "New chat" sheet; returns the conversation id. */
export async function startChat(page, handle) {
  await page.getByTestId("nav-chat").click();
  await page.getByTestId("new-chat").click();
  if (String(handle).trim().startsWith("+")) {
    await page.getByTestId("peer-id").fill(handle); // PhoneInput: a pasted +number picks the country
  } else {
    await page.getByTestId("new-chat-mode-username").click();
    await page.getByTestId("peer-id-username").fill(handle);
  }
  await page.getByTestId("start-chat").click();
  await page.getByTestId("chat").waitFor({ timeout: 20_000 });
  return page.getByTestId("chat").getAttribute("data-conversation-id");
}

/** Run a session-scoped API call inside the page (browser DPoP key). */
export async function pageApi(page, method, path, body) {
  return page.evaluate(
    async ([m, p, b]) => {
      try {
        return { ok: true, body: await window.pulseDev.api(m, p, b) };
      } catch (e) {
        return { ok: false, status: e.status, code: e.code, body: e.body };
      }
    },
    [method, path, body],
  );
}

