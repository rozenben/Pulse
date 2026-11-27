"""The build loop: for each milestone, implement → verify → review → commit, until `make acceptance` passes."""
import json, time
from . import config, gitops, llm, planner, tools
from .agent import run_agent
from .state import State, load_plan, save_plan

REVIEW_TOOL = {
    "name": "submit_review",
    "description": "Submit the review decision.",
    "input_schema": {"type": "object", "required": ["verdict", "blocking_issues"], "properties": {
        "verdict": {"type": "string", "enum": ["approve", "changes_required"]},
        "blocking_issues": {"type": "array", "items": {"type": "string"}},
        "notes": {"type": "string"}}},
}


def _milestone_text(m):
    j = lambda xs: "\n".join(f"- {x}" for x in xs)
    return (f"## Milestone {m['id']}: {m['title']} (phase {m.get('phase', '?')})\n\n{m['goal']}\n\n"
            f"### Design sections to read\n{', '.join(m['design_sections'])}\n\n### Deliverables\n{j(m['deliverables'])}\n\n"
            f"### Acceptance criteria\n{j(m['acceptance_criteria'])}\n\n### Verify commands (must exit 0)\n{j(m['verify_commands'])}\n")


def _system_text(role_prompt):
    digest = (config.STATE_DIR / "digest.md").read_text()
    return (planner.prompt(role_prompt) + "\n\n" + planner.prompt("constraints.md")
            + f"\n\n<implementation_digest>\n{digest}\n</implementation_digest>")


def _plan_overview(plan, current):
    return "\n".join(f"{'→' if m['id'] == current else ' '} {m['id']}: {m['title']}" for m in plan["milestones"])


def verify(m):
    report, ok = [], True
    dev_up = config.REPO / "scripts" / "dev-up.sh"
    if dev_up.exists():
        code, out = tools.run_shell("bash scripts/dev-up.sh", timeout_s=300)
        if code != 0:
            return False, f"$ bash scripts/dev-up.sh\nexit {code}\n{tools.truncate(out, 6000)}"
    for cmd in m["verify_commands"]:
        t0 = time.time()
        code, out = tools.run_shell(cmd)
        report.append(f"$ {cmd}\nexit {code} ({time.time() - t0:.0f}s)\n{tools.truncate(out, 8000)}")
        if code != 0:
            ok = False
            break
    return ok, "\n\n".join(report)


READONLY = {"list_files", "read_file", "search", "read_design"}


def review(state, m, base, verify_report):
    """Reviewer agent: reads the diff, may inspect any file with read-only tools, then calls submit_review."""
    from .agent import _blocks, _with_cache_marker, _append_user_text
    stat, diff = gitops.diff_since(base)
    schemas = [t for t in tools.SCHEMAS if t["name"] in READONLY] + [REVIEW_TOOL]
    msgs = [{"role": "user", "content": f"{_milestone_text(m)}\n\n## Verify results (passed)\n{tools.truncate(verify_report, 12000)}\n\n"
                                        f"## Diff stat\n{stat}\n\n## Diff since the milestone started\n```diff\n{diff}\n```\n\n"
                                        "Code that existed before this milestone is not in the diff; inspect it with the read-only tools when needed."}]
    system = [{"type": "text", "text": _system_text("reviewer.md"), "cache_control": {"type": "ephemeral"}}]
    for turn in range(25):
        force = turn >= 22
        kw = dict(tools=schemas, max_tokens=12_000)
        if force:
            kw.update(tool_choice={"type": "tool", "name": "submit_review"}, thinking=0)
        r = llm.call(state, "reviewer", model=config.MODELS["reviewer"], system=system, messages=_with_cache_marker(msgs), **kw)
        content = _blocks(r.content)
        uses = [b for b in content if b["type"] == "tool_use"]
        for b in uses:
            if b["name"] == "submit_review":
                return b["input"]
        if r.stop_reason == "max_tokens" or not uses:
            if content and r.stop_reason != "max_tokens":
                msgs.append({"role": "assistant", "content": content})
            _append_user_text(msgs, "[pipeline] Call submit_review with your decision.")
            continue
        msgs.append({"role": "assistant", "content": content})
        msgs.append({"role": "user", "content": [
            {"type": "tool_result", "tool_use_id": b["id"], "content": (lambda t: t[0])(tools.dispatch(b["name"], b["input"]))
             if b["name"] in READONLY else "error: tool not available to the reviewer", "is_error": b["name"] not in READONLY}
            for b in uses]})
    return {"verdict": "approve", "blocking_issues": [], "notes": "reviewer gave no structured verdict; accepted on passing verification"}


def _commit(state, message):
    state.save()
    sha = gitops.commit_all(message)
    res = gitops.push() if sha else "nothing to push"
    if res not in ("ok", "nothing to push"):
        state.event(f"push failed (commit kept locally): {res[:300]}")
    return sha


def run_milestone(state, plan, m):
    state.current = m["id"]
    ms = state.ms(m["id"])
    ms["status"] = "in_progress"
    ms.setdefault("base_commit", gitops.head())
    resume_stage = ms.get("stage")
    state.save()
    while True:
        incomplete_note = ""
        if resume_stage in ("verify", "review"):
            stage_start, resume_stage = resume_stage, None
        else:
            if resume_stage != "implement":  # an attempt cut short by a pause is retried without counting
                if ms["attempts"] >= config.MAX_ATTEMPTS:
                    break
                ms["attempts"] += 1
            ms["stage"] = "implement"
            model = config.MODELS["escalation"] if ms["attempts"] > config.ESCALATE_AFTER else config.MODELS["implementer"]
            ms.setdefault("models", {})[str(ms["attempts"])] = model
            state.event(f"{m['id']}: implement, attempt {ms['attempts']}/{config.MAX_ATTEMPTS} with {model}")
            task = (f"# Pulse build plan\n{_plan_overview(plan, m['id'])}\n\n{_milestone_text(m)}")
            if ms.get("feedback"):
                task += f"\n\n## Feedback from the previous attempt (fix these first)\n{ms['feedback']}"
            if resume_stage == "implement":
                task += "\n\nNote: a previous attempt was interrupted part-way. Inspect `git status` and the existing files before continuing."
                resume_stage = None
            log = config.STATE_DIR / "logs" / m["id"] / f"attempt{ms['attempts']}-implement.jsonl"
            res = run_agent(state, role="implementer", model=model,
                            system_text=_system_text("implementer.md"), task=task, log_path=log)
            ms["last_summary"] = res.summary[:4000]
            if res.status == "incomplete":
                incomplete_note = (f"Your previous attempt stopped before calling `finish` ({res.summary[:300]}). "
                                   "Its files are still in the working tree: continue from them rather than starting over, "
                                   "and make sure the verify commands exist and pass.\n\n")
                state.event(f"{m['id']}: attempt {ms['attempts']} stopped before finishing ({res.summary[:80]})")
            if res.status == "blocked":
                ms.update(status="blocked", blocker=res.blocker or res.summary, stage=None)
                state.event(f"{m['id']}: BLOCKED: {ms['blocker'][:300]}")
                _commit(state, f"wip({m['id']}): blocked: {m['title']}")
                return
            stage_start = "verify"
        if stage_start == "verify":
            ms["stage"] = "verify"
            state.save()
            ok, report = verify(m)
            ms["last_verify"] = report[-6000:]
            if not ok:
                ms["feedback"] = incomplete_note + "Verification failed:\n" + tools.truncate(report, 10000)
                state.event(f"{m['id']}: verification failed")
                continue
            stage_start = "review"
        ms["stage"] = "review"
        state.save()
        verdict = review(state, m, ms["base_commit"], ms.get("last_verify", ""))
        ms["last_review"] = verdict
        if verdict["verdict"] == "approve":
            ms.update(status="done", stage=None, feedback=None, finished_at=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()))
            state.event(f"{m['id']}: done (spend so far ${state.data['spend_usd']:.2f})")
            if m.get("checkpoint"):
                state.data["checkpoint"] = {"milestone": m["id"], "at": ms["finished_at"]}
                state.event(f"{m['id']}: review checkpoint reached; the build waits for `pb continue`")
            ms["commit"] = _commit(state, f"build({m['id']}): {m['title']}")
            state.save()
            return
        ms["feedback"] = "Reviewer requested changes:\n" + "\n".join(f"- {i}" for i in verdict["blocking_issues"])
        state.event(f"{m['id']}: reviewer requested {len(verdict['blocking_issues'])} change(s)")
    ms.update(status="blocked", stage=None, blocker="attempts exhausted. Last feedback:\n" + (ms.get("feedback") or "")[:3000])
    state.event(f"{m['id']}: BLOCKED after {config.MAX_ATTEMPTS} attempts")
    _commit(state, f"wip({m['id']}): blocked after {config.MAX_ATTEMPTS} attempts: {m['title']}")


def next_milestone(state, plan):
    done = {mid for mid, s in state.data["milestones"].items() if s["status"] == "done"}
    for m in plan["milestones"]:
        s = state.ms(m["id"])["status"]
        if s in ("pending", "in_progress") and all(d in done for d in m["depends_on"]):
            return m
    return None


def final_acceptance(state, plan):
    state.current = None
    state.event("final: running `make acceptance`")
    if (config.REPO / "scripts" / "dev-up.sh").exists():
        tools.run_shell("bash scripts/dev-up.sh", timeout_s=300)
    code, out = tools.run_shell("make acceptance", timeout_s=config.COMMAND_TIMEOUT_S)
    if code == 0:
        state.data["phase"] = "complete"
        state.event("final: `make acceptance` passed. The system is complete.")
        _commit(state, "build: system acceptance passed")
        return config.EXIT_DONE
    if state.data["fixups"] >= config.MAX_FIXUPS:
        state.event("final: acceptance still failing and the fix-up limit is reached")
        return config.EXIT_BLOCKED
    state.data["fixups"] += 1
    fid = f"FIX{state.data['fixups']:02d}"
    plan["milestones"].append({
        "id": fid, "title": "Fix system acceptance failures", "phase": "acceptance",
        "goal": "`make acceptance` fails. Find the root causes and fix them in the implementation (not by weakening tests or invariants).\n\n"
                f"Output of `make acceptance`:\n```\n{tools.truncate(out, 12000)}\n```",
        "design_sections": [], "deliverables": ["fixes"], "acceptance_criteria": ["`make acceptance` exits 0", "`make test` exits 0"],
        "verify_commands": ["make test", "make acceptance"], "depends_on": []})
    save_plan(plan)
    state.event(f"final: acceptance failed, added {fid}")
    return None


def run(max_milestones=0, budget_usd=0.0):
    state = State()
    state.data["paused"] = None
    try:
        bal = llm.balance()
        if bal is not None and bal < config.MIN_BALANCE_USD:
            raise llm.OutOfFunds(f"wallet balance ${bal:.2f} is below the ${config.MIN_BALANCE_USD:.2f} floor")
        plan = planner.ensure_plan(state)
        if not state.data.get("plan_committed"):
            state.data["plan_committed"] = True
            _commit(state, "build: plan and implementation digest")
        count = 0
        while True:
            if state.data["phase"] == "complete":
                return config.EXIT_DONE
            if state.data.get("checkpoint"):
                print(f"[pulse-builder] holding at the review checkpoint after {state.data['checkpoint']['milestone']}; "
                      "run `builder/pb continue` to build the rest", flush=True)
                return config.EXIT_CHECKPOINT
            if budget_usd and state.run_spend >= budget_usd:
                state.event(f"run budget of ${budget_usd:.2f} reached")
                return config.EXIT_PROGRESS
            if max_milestones and count >= max_milestones:
                return config.EXIT_PROGRESS
            bal = llm.balance()
            if bal is not None and bal < config.MIN_BALANCE_USD:
                raise llm.OutOfFunds(f"wallet balance ${bal:.2f} is below the ${config.MIN_BALANCE_USD:.2f} floor")
            plan = load_plan() or plan  # pick up plan edits (reordering, new milestones) between milestones
            m = next_milestone(state, plan)
            if m is None:
                blocked = [mid for mid, s in state.data["milestones"].items() if s["status"] == "blocked"]
                if blocked:
                    state.event("no runnable milestones; blocked: " + ", ".join(blocked))
                    return config.EXIT_BLOCKED
                code = final_acceptance(state, plan)
                if code is not None:
                    return code
                continue
            run_milestone(state, plan, m)
            count += 1
    except llm.OutOfFunds as e:
        state.data["paused"] = {"reason": "out_of_funds", "detail": str(e)[:500], "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
        state.event("PAUSED: the API account is out of funds. Add funds, then resume.")
        _commit(state, "wip: paused, API account out of funds")
        return config.EXIT_FUNDS
    except llm.AuthFailed as e:
        state.event(f"STOPPED: the API key was rejected: {str(e)[:300]}")
        return config.EXIT_AUTH
    finally:
        state.save()
