import json, os, time
from . import config


def _atomic_write(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(text)
    os.replace(tmp, path)


class State:
    """Durable build progress in buildstate/state.json (committed with each milestone, so a fresh session resumes)."""

    def __init__(self):
        self.path = config.STATE_DIR / "state.json"
        if self.path.exists():
            self.data = json.loads(self.path.read_text())
        else:
            self.data = {"version": 1, "phase": "init", "milestones": {}, "spend_usd": 0.0,
                         "spend_by_role": {}, "fixups": 0, "paused": None, "events": []}
        self.run_spend = 0.0
        self.current = None  # milestone (or "PLAN") that API spend is attributed to

    def save(self):
        _atomic_write(self.path, json.dumps(self.data, indent=2, sort_keys=True))

    def ms(self, mid):
        return self.data["milestones"].setdefault(mid, {"status": "pending", "attempts": 0})

    def event(self, text):
        self.data["events"] = (self.data["events"] + [{"t": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "e": text}])[-200:]
        print(f"[pulse-builder] {text}", flush=True)
        self.save()

    def add_spend(self, role, cost):
        self.data["spend_usd"] = round(self.data["spend_usd"] + cost, 6)
        self.data["spend_by_role"][role] = round(self.data["spend_by_role"].get(role, 0.0) + cost, 6)
        self.run_spend += cost
        if self.current:
            m = self.ms(self.current) if self.current != "PLAN" else self.data.setdefault("plan_spend", {"spend_usd": 0.0})
            m["spend_usd"] = round(m.get("spend_usd", 0.0) + cost, 6)


def load_plan():
    p = config.STATE_DIR / "plan.json"
    return json.loads(p.read_text()) if p.exists() else None


def save_plan(plan):
    _atomic_write(config.STATE_DIR / "plan.json", json.dumps(plan, indent=2))
