# Pulse review guide (checkpoint after UI2)

This build has the full backend for 1:1 messaging and the social feed, plus a **web app** you can use in your browser. Every post, comment, like, edit and message needs a fresh biometric check: the browser asks for your fingerprint or face before it signs the action, and the server refuses anything that isn't signed.

The build is paused here so you can try it. Send your feedback in the chat, then say **continue** to build the rest.

## What's in this build

| Area | Status |
|---|---|
| Sign-up with a one-time code, biometric passkey, linking the browser to your phone | Built (M08, M18, M23) |
| Posts, edits, comments, likes, feed, each signed with a biometric | Built (M16, M17, M23) |
| 1:1 end-to-end encrypted chat with "Biometrically verified" badges | Built (M10–M13, M24) |
| Chat grace period ("quick send") with server-enforced limits | Built (M14, M15, M24) |
| Delete-after-delivery message storage | Built (M11, M12) |
| Device list, the "This wasn't me" veto button, verified activity log | Built (M18, M24) |
| Recovery flows, lost-device mode, re-enrollment (M19, M20) | Not yet |
| Encrypted backup and import (M21, M22) | Not yet |
| Group chats (M25) and audio/video calls (M26, M27) | Not yet |
| Key-transparency log, audit pipeline (M28, M29), final end-to-end suite | Not yet |

**What changed since the first review (UI1, UI2):** a new mobile-first design with light and dark themes; Chats, Feed, Friends and Settings tabs that work from every screen (bottom bar on a phone, sidebar on a desktop); the app opens on Chats; start a chat or add a friend by **phone number or @username**; plain-language error messages.

| Chats | Conversation | Feed | Friends | Settings |
|---|---|---|---|---|
| ![Chats](review/ui2-phone-chats.png) | ![Conversation](review/ui2-phone-conversation.png) | ![Feed](review/ui2-phone-feed.png) | ![Friends](review/ui2-phone-friends.png) | ![Settings](review/ui2-phone-settings.png) |

![Desktop conversation](review/ui2-desktop-conversation.png)

**Things to know before you start:**

- **A simulated phone plays your main device.** The design makes your phone the main ("primary") device and a browser a linked one. There are no phone apps yet, so a simulated phone approves your browser automatically.
- **Using it from real phones** (yours and a friend's, over the internet) is the next milestone, PUB1. In this review everything runs on your computer at http://localhost:5173.
- **Simulated users have generated names** like `devprimary58955c38`.
- **Dev-only pieces are visible:** the "Dev outbox" page shows the one-time codes that a real app would send by SMS.

## Start it

You need a computer with a fingerprint reader or face unlock (Touch ID, Windows Hello), or a security key. Without one, the browser may offer a phone or PIN instead.

### Option A: with Docker (nothing else to install)

Needs Docker Desktop (Windows/Mac) or Docker Engine (Linux), running. `make` is **not** needed.

**Windows (Git Bash):**

1. Get the latest code. If you cloned before this guide existed, also switch the checkout to Linux line endings once. That step discards uncommitted changes in the folder.
```bash
git pull origin claude/dazzling-bohr-3qvdot
```
```bash
git config core.autocrlf false && git rm -rq --cached . && git reset -q --hard
```
2. Start the review:
```bash
bash scripts/docker-review.sh
```

**Mac / Linux:** the same `bash scripts/docker-review.sh`, or `make docker-review`.

The first run builds the toolbox image and compiles everything, which takes about 10–20 minutes. Later runs start in about a minute. Then open http://localhost:5173. `bash scripts/docker-review.sh shell` opens a shell inside the toolbox, and `bash scripts/docker-review.sh test` runs all the tests. This option was written without a Docker daemon available, so it hasn't been run end to end yet. If it fails, send the output.

### Option B: native (Linux or WSL2)

Install Go 1.24, Rust (stable), Node 22, PostgreSQL 16 and Redis 7. Then:

```bash
make setup
```
```bash
make review
```

## The walkthrough

`make review` (or `make docker-review`) starts everything and guides you in the terminal:

1. **Open http://localhost:5173** and enter the phone number the terminal prints.

   ![Sign in](review/01-sign-in.png)

2. **Enter the 6-digit code** from the Dev outbox page (http://localhost:5173/#/outbox).

   ![One-time code](review/02-one-time-code.png)

3. **Create the passkey.** Your browser asks for your fingerprint or face.

   ![Create passkey](review/03-create-passkey.png)

4. **Wait a few seconds.** The page shows "Waiting for your primary device", and the simulated phone approves your browser by itself. Nothing to copy. Then the Home feed opens.

   ![Approve on phone](review/04-approve-on-phone.png)

5. **Post, comment and like.** Each one asks for your biometric first and then shows "✔ verified".

   ![Feed](review/05-feed-post-comment-like.png)

6. **Cancel the biometric prompt** (or fail it). Nothing is sent and your draft is kept.

   ![Blocked post](review/06-biometric-failed-post-blocked.png)

7. **Chat.** The terminal prints a demo partner's phone number. In Chats press **New chat**, type it and press Start chat. Every message, yours and its replies, shows "Biometrically verified"; tap the shield to see what it means.

   ![Chat](review/07-chat-verified-badges.png)

8. **Security page:** your devices, the quick-send (grace period) setting, and the verified activity list.

   ![Security](review/08-security-settings.png)

Press Enter in the terminal when you are done; it stops everything. Your data stays in `.dev/` (or the `pulse-dev` Docker volume) for next time.

## Checklist

| Try this | Expected |
|---|---|
| Post, comment, like, edit | A biometric prompt every time, then the item appears marked verified |
| Cancel the prompt | "Verification cancelled — nothing was sent; your draft is kept" |
| Send a chat message | A prompt, then the 🛡 badge on both sides |
| Quick send: set **Off** on the Security page and save | A prompt to sign the change. Afterwards every incoming message must be individually verified |
| Run `make demo-peer DEMO_PEER_QUICK=1` instead of the default partner | Replies arrive as an anchor plus a "🔗 Grace · linked to verified message" follow-up |
| "Forget this browser", then sign up again | Starts over with a new link to the phone |
| Reload the page mid-chat | The conversation and its badges come back from local storage |

The same flows also run as automated browser tests: `make test-web` and `make test-web-messaging`. `make test` runs everything.

## If something goes wrong

- **"port already in use":** run `make stop`, then try again.
- **Start from scratch:** `scripts/dev-down.sh --purge` (native) or `docker volume rm pulse-dev` (Docker), then `make setup`.
- **No biometric prompt appears:** use Chrome, Edge or Safari on a device with Touch ID or Windows Hello. Firefox on Linux usually has no platform authenticator.
- **Logs:** `.dev/run-stack/*.log`, and the demo partner's log is `.dev/review/demo-peer.log`.

## Giving feedback

Write it in the chat in any form, for example "the chat should look like WhatsApp", "posts need photos", or "this step was confusing". For each item, tell me whether it should be fixed **before** continuing or added to the plan for later. Then say **continue** and the build resumes with M19.

## Use it from your phone and a friend's phone

1. On your PC run `make review-public` (natively), or `bash scripts/docker-review.sh public` (Docker toolbox; works from Windows Git Bash).
2. The terminal prints a **public HTTPS URL** (Cloudflare quick tunnel by default; set `NGROK_AUTHTOKEN` and `NGROK_DOMAIN` for a stable ngrok URL), a **review password** (generated, or `PULSE_REVIEW_PASSWORD`), and a **QR code** of the URL.
3. Scan the QR code with your phone. The browser asks for a user name and password: any user name works, and the password is the one printed. Send the URL and password to a friend.
4. Sign up with your real phone number. There is no SMS, so the code appears on the **Dev outbox** page, and that page only shows codes for the number you are signing up with in that browser.
5. Native apps are not part of this build, so the review helper creates a simulated primary device for any new number and approves your browser's link automatically. Your phone browser still signs every action with its own passkey, unlocked by your fingerprint or face.
6. Find your friend by phone number, chat (messages show the verified badge) and post.
7. Press Enter in the terminal to shut everything down.

**Install as an app:** in Settings, the "Install Pulse" card has these steps. On Android (Chrome), open the browser menu and choose *Install app*. On iPhone (Safari), tap Share, then *Add to Home Screen*. The app opens full-screen at Chats. Its service worker caches only the app shell, never API responses, keys or messages.

Account binding: the simulated primary for a number belongs to the browser that first signed up with it. Only that browser sees the number's OTP on the Dev outbox, and only link sessions that browser creates are auto-approved. A friend (or anyone else with the password) typing your number gets no code and is never linked; the page tells them so ("This number already has a Pulse account that was set up from a different browser…") instead of waiting. Signing in again from another browser is not supported in review mode.

### Running it again (stop, then start later)

A passkey only works on the web address it was created on, so what happens on the next run depends on the URL:

- **New URL every run (the default Cloudflare quick tunnel).** Nobody can sign in to the previous run's accounts any more: the passkeys belong to the old address. At start the helper therefore **retires the review accounts it created under the old URL and releases their phone numbers** (the terminal prints how many). Sign up again with the same number; you get a fresh account, and the old one's posts and friends do not come along. Accounts the helper did not create are never touched.
- **Same URL every run (`NGROK_AUTHTOKEN` + `NGROK_DOMAIN`).** Accounts are kept. Your phone browser normally just opens the app, still signed in. If you sign up again with your number from the **same browser**, it works (the code is shown and the link is approved) even though the password changed, because the gate remembers browsers across restarts with a signing key stored in `.dev/review-public/gate.key`. A different browser still cannot claim your number.
- **Start clean on purpose:** `PULSE_REVIEW_RESET=1 make review-public` (or `PULSE_REVIEW_RESET=1 bash scripts/docker-review.sh public`) retires every review account the helper created and releases all their numbers, whatever the URL. Use this if you cleared your browser's data or switched browsers on a stable URL.
- The password is new on every start unless you set `PULSE_REVIEW_PASSWORD`. An old password, or a browser that only knew the old one, no longer gets in.
- Codes are limited to 3 per number per hour (the design's OTP limit). If you tap "Start over" several times you will see "too many codes"; wait, or use another number.

Safety: the password gate and auto-provisioning refuse to start unless `PULSE_ENV=dev`, and clock advance is disabled in public mode.
