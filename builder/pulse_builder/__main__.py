import argparse, json, shutil, subprocess, sys, tempfile
from pathlib import Path
from . import config, llm


def cmd_doctor(_):
    ok = True
    def check(name, good, detail=""):
        nonlocal ok
        ok &= bool(good)
        print(f"  [{'ok' if good else 'FAIL'}] {name}{(': ' + detail) if detail else ''}")
    print("pulse-builder doctor")
    key_src = "CHEAPERINFERENCE_API_KEY env" if config.API_KEY != "proxy-injected" else "network secret (proxy-injected)"
    print(f"  key source: {key_src}; base URL: {config.BASE_URL}")
    p = llm.probe()
    check("API accepts requests", p == "ok", p)
    pr = llm.pricing()
    for role, model in config.MODELS.items():
        check(f"model for {role}: {model}", model in pr, "" if model in pr else "not in the API's model list")
    bal = llm.balance()
    print(f"  [info] wallet balance: {'$%.2f' % bal if bal is not None else 'not readable (key lacks the account:read scope; optional)'}"
          f" (builder pauses below ${config.MIN_BALANCE_USD:.2f})")
    from . import gitops
    b = gitops.branch()
    check("on a non-default git branch", b not in ("main", "master"), b)
    r = subprocess.run(["git", "push", "--dry-run", "origin", b], cwd=config.REPO, capture_output=True, text=True)
    check("git push access", r.returncode == 0, r.stderr.strip().splitlines()[-1] if r.returncode else "")
    for tool in ("go", "cargo", "node", "npm", "psql", "redis-server", "make"):
        check(f"tool {tool}", shutil.which(tool))
    check("design document", config.DESIGN.exists(), str(config.DESIGN))
    return 0 if ok else 1


def cmd_probe(_):
    p = llm.probe()
    print(p)
    return {"ok": 0, "funds": config.EXIT_FUNDS, "auth": config.EXIT_AUTH}.get(p, 1)


def cmd_plan(_):
    from .state import State
    from . import planner
    planner.ensure_plan(State())
    return cmd_status(_)


def cmd_run(a):
    from . import pipeline
    code = pipeline.run(max_milestones=a.max_milestones, budget_usd=a.budget_usd)
    names = {0: "COMPLETE", 10: "PROGRESS", 20: "BLOCKED", 30: "REVIEW_CHECKPOINT", 75: "PAUSED_OUT_OF_FUNDS", 77: "AUTH_FAILED", 1: "ERROR"}
    print(f"PULSE_BUILDER_RESULT={names.get(code, code)}")
    return code


def cmd_status(_):
    from .state import State, load_plan
    st, plan = State(), load_plan()
    d = st.data
    bal = llm.balance()
    print(f"phase: {d['phase']}   spend: ${d['spend_usd']:.2f} {json.dumps(d['spend_by_role'])}   wallet: {'$%.2f' % bal if bal is not None else 'n/a'}")
    if d.get("paused"):
        print(f"PAUSED: {d['paused']}")
    if d.get("checkpoint"):
        print(f"WAITING FOR REVIEW after {d['checkpoint']['milestone']} (run `builder/pb continue` to go on)")
    if not plan:
        print("no plan yet (run `pb plan` or `pb run`)")
        return 0
    for m in plan["milestones"]:
        s = d["milestones"].get(m["id"], {"status": "pending", "attempts": 0})
        extra = f" stage={s['stage']}" if s.get("stage") else ""
        print(f"  {m['id']:<6} {s['status']:<12} attempts={s['attempts']}{extra}  {m['title']}")
        if s["status"] == "blocked":
            print("         blocker: " + s.get("blocker", "")[:400].replace("\n", " "))
    for e in d["events"][-5:]:
        print(f"  {e['t']} {e['e']}")
    return 0


def cmd_retry(a):
    from .state import State
    st = State()
    ms = st.ms(a.milestone)
    ms.update(status="pending", attempts=0, stage=None, blocker=None,
              feedback=(f"Human note: {a.note}\n\n" if a.note else "") + (ms.get("feedback") or ""))
    st.event(f"{a.milestone}: reset to pending by operator")
    return 0


def cmd_export(a):
    from . import export
    out = Path(a.out) if a.out else config.STATE_DIR / "export" / "pulse-build.json"
    d = export.write(out)
    s = d["summary"][0]
    print(f"wrote {out}: {s['done']}/{s['milestones_total']} done, spend ${s['spend_usd']:.2f}, wallet {s['wallet_usd']}")
    return 0


def cmd_continue(_):
    from .state import State
    st = State()
    cp = st.data.get("checkpoint")
    if not cp:
        print("no review checkpoint is pending")
        return 0
    st.data.setdefault("checkpoints_passed", []).append(cp)
    st.data["checkpoint"] = None
    st.event(f"review checkpoint after {cp['milestone']} released; building the rest")
    return 0


def cmd_smoke(_):
    """End-to-end check of the agent loop on a throwaway repo with the cheap probe model."""
    from .agent import run_agent
    from .state import State
    tmp = Path(tempfile.mkdtemp(prefix="pb-smoke-"))
    subprocess.run(["git", "init", "-q", str(tmp)], check=True)
    real = (config.REPO, config.STATE_DIR, config.DESIGN)
    config.REPO, config.STATE_DIR, config.DESIGN = tmp, tmp / "buildstate", real[2]
    try:
        st = State()
        res = run_agent(st, role="smoke", model=config.MODELS["probe"], max_turns=15,
                        system_text="You are a careful engineer working through tools.",
                        task="Create calc.py with add(a, b) and test_calc.py using unittest, run `python3 -m unittest -q`, "
                             "then call finish with status done.", log_path=tmp / "buildstate" / "smoke.jsonl")
        code = subprocess.run(["python3", "-m", "unittest", "-q"], cwd=tmp, capture_output=True, text=True)
        good = res.status == "done" and code.returncode == 0
        print(f"agent: {res.status} in {res.turns} turns; tests exit {code.returncode}; cost ${st.run_spend:.4f}")
        print("SMOKE " + ("PASSED" if good else "FAILED"))
        return 0 if good else 1
    finally:
        config.REPO, config.STATE_DIR, config.DESIGN = real


def main():
    ap = argparse.ArgumentParser(prog="pb", description="Builds Pulse from docs/DESIGN.md using the cheaperinference API.")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("doctor", help="check API access, models, git push access and tools")
    sub.add_parser("probe", help="exit 0 if the API accepts requests, 75 if out of funds")
    sub.add_parser("plan", help="create the digest and milestone plan only")
    r = sub.add_parser("run", help="build milestones")
    r.add_argument("--max-milestones", type=int, default=0, help="stop after N milestones (0 = no limit)")
    r.add_argument("--budget-usd", type=float, default=0.0, help="stop after spending this much in this run (0 = no limit)")
    sub.add_parser("status", help="show plan progress and spend")
    t = sub.add_parser("retry", help="reset a blocked milestone to pending")
    t.add_argument("milestone"); t.add_argument("--note", default="")
    sub.add_parser("continue", help="release a review checkpoint so the build goes on")
    sub.add_parser("smoke", help="test the agent loop on a scratch repo (cheap)")
    e = sub.add_parser("export", help="write the dashboard snapshot (JSON)")
    e.add_argument("--out", default="")
    a = ap.parse_args()
    sys.exit({"doctor": cmd_doctor, "probe": cmd_probe, "plan": cmd_plan, "run": cmd_run, "status": cmd_status,
              "retry": cmd_retry, "smoke": cmd_smoke, "export": cmd_export, "continue": cmd_continue}[a.cmd](a))


if __name__ == "__main__":
    main()
