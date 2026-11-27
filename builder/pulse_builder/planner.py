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


DONE_MARK = "<!-- digest complete -->"


def ensure_digest(state):
    """Write the digest; if a previous call was cut off by the output limit, continue it instead of restarting."""
    p = config.STATE_DIR / "digest.md"
    text = p.read_text() if p.exists() else ""
    if DONE_MARK in text:
        return text.replace(DONE_MARK, "").strip()
    system = [{"type": "text", "text": prompt("constraints.md"), "cache_control": {"type": "ephemeral"}}]
    for _ in range(4):
        state.event("planning: " + ("continuing" if text else "writing") + " the implementation digest")
        content = [{"type": "text", "text": _design_block(), "cache_control": {"type": "ephemeral"}},
                   {"type": "text", "text": prompt("digest_task.md")}]
        if text:
            content.append({"type": "text", "text": "Your previous output was cut off by the length limit. Here it is:\n<draft>\n" + text
                            + "\n</draft>\nContinue EXACTLY from the last character of the draft, without repeating anything. Output only the continuation."})
        # Thinking off: this is a writing task, and the model overruns thinking budgets on long writing.
        m = llm.call(state, "planner", model=config.MODELS["planner"], system=system,
                     messages=[{"role": "user", "content": content}], max_tokens=32_000, thinking=0)
        text += "".join(b.text for b in m.content if b.type == "text")
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)
        if m.stop_reason != "max_tokens":
            p.write_text(text.rstrip() + "\n\n" + DONE_MARK + "\n")
            return text.strip()
    raise RuntimeError("digest still incomplete after 4 continuations")


def validate(plan):
    ms = plan.get("milestones")
    if isinstance(ms, str):  # some models serialize nested arrays as a JSON string
        try:
            ms = plan["milestones"] = json.loads(ms)
        except ValueError:
            return ["milestones is not valid JSON"]
    if not isinstance(ms, list) or not ms:
        return ["milestones is missing or empty"]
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


def _extract_json(text):
    """The plan arrives as a ```json block in streamed text (tool inputs are not streamed by this API,
    so a large tool call sits silent until the connection drops)."""
    start = text.find("{")
    end = text.rfind("}")
    if start < 0 or end < start:
        raise ValueError("no JSON object found")
    return json.loads(text[start:end + 1])


def ensure_plan(state):
    plan = load_plan()
    if plan:
        return plan
    state.current = "PLAN"
    digest = ensure_digest(state)
    system = [{"type": "text", "text": prompt("constraints.md"), "cache_control": {"type": "ephemeral"}}]
    schema = json.dumps(PLAN_TOOL["input_schema"], indent=1)
    base = [{"type": "text", "text": _design_block(), "cache_control": {"type": "ephemeral"}},
            {"type": "text", "text": f"<implementation_digest>\n{digest}\n</implementation_digest>\n\n" + prompt("plan_task.md")
             + "\n\nOutput format: instead of calling a tool, output ONLY one JSON object matching this JSON Schema, inside a ```json code block, "
               "with no other text. Keep each field brief: one line per criterion, at most 6 acceptance criteria and 3 verify commands per milestone.\n"
             + schema}]
    feedback, text = None, ""
    for attempt in range(6):
        content = list(base)
        if text:
            content.append({"type": "text", "text": "Your previous output was cut off by the length limit. Here it is:\n<draft>\n" + text
                            + "\n</draft>\nContinue EXACTLY from the last character of the draft, without repeating anything. Output only the continuation."})
        elif feedback:
            content.append({"type": "text", "text": feedback})
        state.event("planning: " + ("continuing" if text else "writing") + " the milestone plan")
        m = llm.call(state, "planner", model=config.MODELS["planner"], system=system,
                     messages=[{"role": "user", "content": content}], max_tokens=32_000, thinking=0)
        text += "".join(b.text for b in m.content if b.type == "text")
        if m.stop_reason == "max_tokens":
            continue
        try:
            plan = _extract_json(text)
        except ValueError as e:
            feedback, text = f"Your previous plan was not valid JSON ({e}). Output the complete plan again as one valid JSON object.", ""
            state.event(f"planning: plan was not valid JSON ({e}), retrying")
            continue
        errors = validate(plan)
        if not errors:
            save_plan(plan)
            state.data["phase"] = "building"
            state.event(f"planning: plan saved with {len(plan['milestones'])} milestones")
            return plan
        feedback, text = "The plan was rejected: " + "; ".join(errors) + ". Output a corrected complete plan.", ""
        state.event("planning: plan invalid, retrying: " + "; ".join(errors)[:300])
    raise RuntimeError("could not obtain a valid plan: " + str(feedback))
