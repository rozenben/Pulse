"""Tool-using coding agent loop with prompt caching and context compaction."""
import copy, json, time
from dataclasses import dataclass
from . import config, llm, tools


@dataclass
class AgentResult:
    status: str          # done | blocked | incomplete
    summary: str
    blocker: str = ""
    turns: int = 0


def _blocks(content):
    out = []
    for b in content:
        if b.type == "text":
            out.append({"type": "text", "text": b.text})
        elif b.type == "thinking":
            out.append({"type": "thinking", "thinking": b.thinking, "signature": b.signature})
        elif b.type == "redacted_thinking":
            out.append({"type": "redacted_thinking", "data": b.data})
        elif b.type == "tool_use":
            out.append({"type": "tool_use", "id": b.id, "name": b.name, "input": b.input})
    return out


def _append_user_text(messages, text):
    """Add text to the trailing user message (keeps user/assistant alternation)."""
    last = messages[-1]
    if last["role"] != "user":
        messages.append({"role": "user", "content": text})
        return
    if isinstance(last["content"], str):
        last["content"] = [{"type": "text", "text": last["content"]}]
    last["content"].append({"type": "text", "text": text})


def _with_cache_marker(messages):
    msgs = copy.deepcopy(messages)
    last = msgs[-1]
    if isinstance(last["content"], str):
        last["content"] = [{"type": "text", "text": last["content"]}]
    last["content"][-1]["cache_control"] = {"type": "ephemeral"}
    return msgs


def _log(path, record):
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "a") as f:
        f.write(json.dumps(record, default=str)[:200_000] + "\n")


def run_agent(state, *, role, model, system_text, task, log_path, max_turns=None):
    system = [{"type": "text", "text": system_text, "cache_control": {"type": "ephemeral"}}]
    max_turns = max_turns or config.MAX_AGENT_TURNS
    messages = [{"role": "user", "content": task + f"\n\n(You have up to {max_turns} tool turns for this attempt.)"}]
    nudges = 0
    for turn in range(1, max_turns + 1):
        m = llm.call(state, role, model=model, system=system, messages=_with_cache_marker(messages), tools=tools.SCHEMAS)
        content = _blocks(m.content)
        u = m.usage
        prompt_tokens = (u.input_tokens or 0) + (u.cache_creation_input_tokens or 0) + (u.cache_read_input_tokens or 0)
        _log(log_path, {"turn": turn, "t": time.time(), "stop": m.stop_reason, "prompt_tokens": prompt_tokens,
                        "out_tokens": u.output_tokens, "spend_total": state.data["spend_usd"] if state else None,
                        "content": [b if b["type"] != "thinking" else {"type": "thinking", "chars": len(b["thinking"])} for b in content]})

        if m.stop_reason == "max_tokens":
            _append_user_text(messages, "[pipeline] Your previous reply hit the output limit and was discarded. "
                                        "Write large files in several smaller parts (write_file then edit_file appends), and keep replies short.")
            continue

        messages.append({"role": "assistant", "content": content})
        uses = [b for b in content if b["type"] == "tool_use"]
        if not uses:
            nudges += 1
            if nudges > 3:
                text = " ".join(b["text"] for b in content if b["type"] == "text")
                return AgentResult("incomplete", text[:4000], turns=turn)
            messages.append({"role": "user", "content": "[pipeline] Continue using the tools. Call `finish` when the milestone is complete or you are blocked."})
            continue

        results, finished = [], None
        for b in uses:
            if b["name"] == "finish":
                finished = b["input"]
                results.append({"type": "tool_result", "tool_use_id": b["id"], "content": "acknowledged"})
                continue
            text, is_err = tools.dispatch(b["name"], b["input"])
            results.append({"type": "tool_result", "tool_use_id": b["id"], "content": text, "is_error": is_err})
        messages.append({"role": "user", "content": results})
        _log(log_path, {"turn": turn, "results": [{"id": r["tool_use_id"], "err": r.get("is_error"), "content": r["content"][:3000]} for r in results]})

        if finished:
            return AgentResult(finished.get("status", "done"), finished.get("summary", ""), finished.get("blocker", ""), turn)

        if prompt_tokens > config.COMPACT_AT_TOKENS:
            messages = _compact(state, role, model, system, messages, task, log_path)
    return AgentResult("incomplete", f"turn limit ({max_turns}) reached", turns=max_turns)


def _compact(state, role, model, system, messages, task, log_path):
    """Replace the conversation with the original task plus a handoff note written by the model."""
    msgs = copy.deepcopy(messages)
    _append_user_text(msgs, "[pipeline] The context window is nearly full and will be reset. Do not call tools. "
                            "Write a handoff note for yourself: what is done (files, passing tests), what remains for this milestone, "
                            "known failures with exact error lines, and the next 3 concrete steps.")
    m = llm.call(state, role, model=model, system=system, messages=msgs, tools=tools.SCHEMAS, tool_choice={"type": "none"})
    note = " ".join(b.text for b in m.content if b.type == "text")
    _log(log_path, {"compaction": note[:20000]})
    return [{"role": "user", "content": task + "\n\n<handoff_note_from_your_previous_context>\n" + note + "\n</handoff_note_from_your_previous_context>\n"
             "Continue from the handoff note. Check `git status` and re-run tests before relying on it."}]
