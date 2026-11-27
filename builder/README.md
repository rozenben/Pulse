# pulse-builder

Builds the Pulse reference implementation from [`docs/DESIGN.md`](../docs/DESIGN.md), one milestone at a time. Every model call goes through the cheaperinference API.

## The routine

```
            ┌────────────── once ──────────────┐
 DESIGN.md ─▶ 0a Digest (planner)  ─▶ 0b Plan (planner) ─▶ buildstate/digest.md, plan.json
            └──────────────────────────────────┘
 for each milestone, in dependency order:
   1 Implement  coding agent with repo tools (read/write/edit/run/search/read_design)
   2 Verify     pipeline runs scripts/dev-up.sh + the milestone's verify_commands
                └ fail → output fed back to step 1 (next attempt)
   3 Review     independent reviewer model, read-only tools, sees diff + verify output
                └ changes_required → issues fed back to step 1
   4 Commit     git commit + push to the session branch; state saved
   (4 attempts max, then the milestone is marked blocked)
 when all milestones are done:
   5 Acceptance `make acceptance`; on failure a FIXnn milestone is added and the loop continues
   6 Complete   exit 0 once `make acceptance` passes
```

| Role | Default model | Override |
|---|---|---|
| Planner (digest, plan) | `claude-fable-5.2` (runs once; a bad plan hurts every milestone) | `PULSE_MODEL_PLANNER` |
| Implementer (coding agent) | `claude-opus-5.5` | `PULSE_MODEL_IMPLEMENTER` |
| Escalation implementer | `claude-fable-5.2`, used from attempt 3 after 2 failed attempts | `PULSE_MODEL_ESCALATION`, `PULSE_ESCALATE_AFTER` |
| Reviewer | `claude-fable-5.2` (a different model from the coder, for an independent check) | `PULSE_MODEL_REVIEWER` |
| Probe (funds check, smoke test) | `claude-haiku-5.5` | `PULSE_MODEL_PROBE` |

**What gets built.** Everything in the design that can be built and tested in this Linux container: Go services, the Rust BAV and assertion core, PostgreSQL and Redis, a TypeScript web client that uses WebAuthn, and a device simulator that stands in for phones. Production components that can't run here (Scylla, Kafka, S3, KMS, SMS) get documented local stand-ins in `docs/DEVIATIONS.md`. The native iOS and Android apps are out of scope, because they need Xcode, the Android SDK and real devices. "Functions as intended" means every milestone passed verification and review, and `make acceptance` passes. That target is an end-to-end suite covering every gated action, the negative security cases, the grace limits, store-and-forward deletion, the device onboarding flows, backup tamper rejection and call assertions.

## Commands

```bash
builder/pb doctor      # check API key, models, git push access and tools
builder/pb smoke       # check the agent loop on a scratch repo (costs about $0.001)
builder/pb plan        # stage 0 only: write the digest and plan
builder/pb run [--max-milestones N] [--budget-usd X]
builder/pb status      # progress, blockers and spend
builder/pb probe       # exit 0 if the API accepts requests, 75 if the account is out of funds
builder/pb continue    # release a review checkpoint
builder/pb retry M07 --note "hint for the agent"   # re-open a blocked milestone
builder/loop.sh        # run until complete; on out-of-funds, probe every 30 min and resume
```

Exit codes from `run`: `0` complete, `10` progress made and more remains, `30` a review checkpoint was reached (a milestone with `"checkpoint": true` in the plan finished; `pb continue` releases it), `20` blocked (needs a human, see `status`), `75` paused because the API account is out of funds, `77` API key rejected, `1` error. The last output line is `PULSE_BUILDER_RESULT=<status>`.

## API key

The key is never written to disk or to the repository. It is resolved in this order:

1. the `CHEAPERINFERENCE_API_KEY` environment variable;
2. otherwise a placeholder is sent, and the cloud session's network-secret proxy replaces it with the key saved for `platform.cheaperinference.com`. This is the recommended setup.

Shell commands run by the coding agent get an environment with no API key, and the agent may not call the API host.

## Durability, pausing and resuming

- `buildstate/state.json`, `plan.json` and `digest.md` are committed with every milestone, so a fresh session can resume from the branch. Logs and per-call usage are local only, in `buildstate/logs/` and `usage.jsonl`.
- **Out of funds.** Before each milestone the builder reads the wallet balance (needs the `account:read` scope) and pauses if it is below `PULSE_MIN_BALANCE_USD` (default $3). Likewise, when the API reports insufficient funds (HTTP 402, or an error that mentions balance, credit or top-up), the run saves state, commits the work in progress, pushes, and exits with `75`. The next `run` resumes the same milestone at the same stage, and an interrupted attempt does not count against the attempt limit.
- Transient errors (overloaded, rate limits, 5xx responses, dropped streams) are retried with backoff.

## Cost

Costs come from token usage times the API's published prices (see `pb status`). A rough expectation is $3–6 per milestone, more when a milestone escalates, so roughly $80–150 for a full plan of 20–30 milestones. Prompt caching keeps the repeated context cheap. Treat this as an estimate. Use `--budget-usd` to cap a single run.
