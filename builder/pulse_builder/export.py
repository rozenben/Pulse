"""Snapshot of build progress and cost for the monitoring dashboard: one JSON file of row lists."""
import calendar, json, re, time
from . import config, llm
from .state import State, load_plan


def _ts(iso):
    return calendar.timegm(time.strptime(iso, "%Y-%m-%dT%H:%M:%SZ"))


def _iso(t):
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(t))


def _attribute(calls, events):
    """Older usage records carry no milestone; assign each to the latest milestone or planning event before it."""
    marks = []
    for e in events:
        m = re.match(r"(M\d+|FINAL|FIX\d+): implement", e["e"])
        if m:
            marks.append((_ts(e["t"]), m.group(1)))
        elif e["e"].startswith("planning:"):
            marks.append((_ts(e["t"]), "PLAN"))
    marks.sort()
    for c in calls:
        if c.get("milestone"):
            continue
        owner = "PLAN"
        for t, mid in marks:
            if t <= c["t"] + 1:
                owner = mid
        c["milestone"] = owner


def build():
    st, plan = State(), load_plan() or {"milestones": []}
    d = st.data
    calls = []
    up = config.STATE_DIR / "usage.jsonl"
    if up.exists():
        calls = [json.loads(l) for l in up.read_text().splitlines() if l.strip()]
    calls = [c for c in calls if c.get("role") != "probe"]
    _attribute(calls, d.get("events", []))

    by_ms = {}
    for c in calls:
        by_ms[c["milestone"]] = by_ms.get(c["milestone"], 0.0) + c["usd"]

    milestones = []
    for i, m in enumerate(plan["milestones"], 1):
        s = d["milestones"].get(m["id"], {})
        models = sorted(set((s.get("models") or {}).values()))
        milestones.append({
            "order": i, "id": m["id"], "title": m["title"], "phase": str(m.get("phase", "")),
            "status": s.get("status", "pending"), "stage": s.get("stage") or "",
            "attempts": s.get("attempts", 0), "coders": ", ".join(x.replace("claude-", "") for x in models),
            "cost_usd": round(by_ms.get(m["id"], 0.0), 4), "finished_at": s.get("finished_at") or "",
            "blocker": (s.get("blocker") or "")[:300],
        })

    cum, call_rows = 0.0, []
    for c in calls:
        cum += c["usd"]
        u = c.get("usage", {})
        call_rows.append({
            "time": _iso(c["t"]), "milestone": c["milestone"], "role": c["role"], "model": c["model"].replace("claude-", ""),
            "cost_usd": round(c["usd"], 5), "cumulative_usd": round(cum, 4),
            "input_tokens": (u.get("input_tokens") or 0) + (u.get("cache_creation_input_tokens") or 0) + (u.get("cache_read_input_tokens") or 0),
            "output_tokens": u.get("output_tokens") or 0,
        })

    counts = {k: sum(1 for m in milestones if m["status"] == k) for k in ("done", "in_progress", "blocked", "pending")}
    current = next((m for m in milestones if m["status"] == "in_progress"), None)
    wallet = llm.balance()
    paused = d.get("paused") or {}
    summary = [{
        "updated_at": _iso(time.time()), "phase": d["phase"],
        "state": "waiting for review" if d.get("checkpoint") else
                 "paused (out of funds)" if paused.get("reason") == "out_of_funds" else
                 ("complete" if d["phase"] == "complete" else ("blocked" if counts["blocked"] and not current else "running")),
        "milestones_total": len(milestones), "done": counts["done"], "in_progress": counts["in_progress"],
        "blocked": counts["blocked"], "pending": counts["pending"],
        "current_milestone": f"{current['id']}: {current['title']}" if current else "",
        "current_stage": current["stage"] if current else "",
        "spend_usd": round(cum, 4), "wallet_usd": round(wallet, 2) if wallet is not None else None,
        "planning_usd": round(by_ms.get("PLAN", 0.0), 4),
    }]
    events = [{"time": e["t"], "event": e["e"]} for e in reversed(d.get("events", [])[-40:])]
    return {"summary": summary, "milestones": milestones, "calls": call_rows, "events": events}


def write(path):
    data = build()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, separators=(",", ":")))
    return data
