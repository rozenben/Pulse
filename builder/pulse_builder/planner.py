"""Stage 0: digest the design and produce the milestone plan (both by the planner model)."""
import json
from . import config, llm
from .state import load_plan, save_plan

PLAN_TOOL = {
    "name": "submit_plan",
    "description": "Submit the complete build plan.",
    "input_schema": {
        "type": "object",
        "required": ["milestones", "deviations"],
        "properties": {
            "milestones": {"type": "array", "items": {
                "type": "object",
                "required": ["id", "title", "phase", "goal", "design_sections", "deliverables", "acceptance_criteria", "verify_commands", "depends_on"],
                "properties": {
                    "id": {"type": "string", "description": "M01, M02, … and FINAL for the last"},
                    "title": {"type": "string"}, "phase": {"type": "string"}, "goal": {"type": "string"},
                    "design_sections": {"type": "array", "items": {"type": "string"}},
                    "deliverables": {"type": "array", "items": {"type": "string"}},
                    "acceptance_criteria": {"type": "array", "items": {"type": "string"}},
                    "verify_commands": {"type": "array", "items": {"type": "string"}},
                    "depends_on": {"type": "array", "items": {"type": "string"}},
                }}},
            "deviations": {"type": "array", "items": {"type": "string"}},
            "notes": {"type": "string"},
        }},
}


def prompt(name):
    return (config.PROMPTS / name).read_text()


def _design_block():
    return f"<design_document>\n{config.DESIGN.read_text()}\n</design_document>"


def ensure_digest(state):
    p = config.STATE_DIR / "digest.md"
    if p.exists():
        return p.read_text()
    state.event("planning: writing the implementation digest")
    m = llm.call(state, "planner", model=config.MODELS["planner"],
                 system=[{"type": "text", "text": prompt("constraints.md"), "cache_control": {"type": "ephemeral"}}],
                 messages=[{"role": "user", "content": [
                     {"type": "text", "text": _design_block(), "cache_control": {"type": "ephemeral"}},
                     {"type": "text", "text": prompt("digest_task.md")}]}],
                 max_tokens=24_000)
    text = "".join(b.text for b in m.content if b.type == "text").strip()
    if len(text) < 2000:
        raise RuntimeError(f"digest too short ({len(text)} chars, stop={m.stop_reason})")
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text + "\n")
    return text


def validate(plan):
    ms = plan["milestones"]
    ids = [m["id"] for m in ms]
    errors = []
    if len(set(ids)) != len(ids):
        errors.append("duplicate milestone ids")
    if not ids or ids[-1] != "FINAL":
        errors.append("last milestone must be FINAL")
    seen = set()
    for m in ms:
        for d in m["depends_on"]:
            if d not in seen:
                errors.append(f"{m['id']} depends on {d}, which is not an earlier milestone")
        if not m["verify_commands"]:
            errors.append(f"{m['id']} has no verify_commands")
        seen.add(m["id"])
    return errors


def ensure_plan(state):
    plan = load_plan()
    if plan:
        return plan
    digest = ensure_digest(state)
    state.event("planning: writing the milestone plan")
    system = [{"type": "text", "text": prompt("constraints.md"), "cache_control": {"type": "ephemeral"}}]
    content = [{"type": "text", "text": _design_block(), "cache_control": {"type": "ephemeral"}},
               {"type": "text", "text": f"<implementation_digest>\n{digest}\n</implementation_digest>\n\n" + prompt("plan_task.md")}]
    feedback = None
    for attempt in range(3):
        msgs = [{"role": "user", "content": content + ([{"type": "text", "text": feedback}] if feedback else [])}]
        # Forced tool choice is incompatible with extended thinking, so the first try uses thinking + auto.
        if attempt == 0:
            m = llm.call(state, "planner", model=config.MODELS["planner"], system=system, messages=msgs,
                         tools=[PLAN_TOOL], max_tokens=24_000)
        else:
            m = llm.call(state, "planner", model=config.MODELS["planner"], system=system, messages=msgs,
                         tools=[PLAN_TOOL], tool_choice={"type": "tool", "name": "submit_plan"}, thinking=0, max_tokens=24_000)
        use = next((b for b in m.content if b.type == "tool_use" and b.name == "submit_plan"), None)
        if not use:
            feedback = "You did not call submit_plan. Call it now with the complete plan."
            continue
        plan = use.input
        errors = validate(plan)
        if not errors:
            save_plan(plan)
            state.data["phase"] = "building"
            state.event(f"planning: plan saved with {len(plan['milestones'])} milestones")
            return plan
        feedback = "The plan was rejected: " + "; ".join(errors) + ". Submit a corrected complete plan."
        state.event("planning: plan invalid, retrying: " + "; ".join(errors)[:300])
    raise RuntimeError("could not obtain a valid plan: " + str(feedback))
