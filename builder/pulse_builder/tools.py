"""Tools the coding agent uses. All paths are confined to the repository; the builder's own files,
.git and buildstate/ are read-only to the agent, and shell commands run without the API key."""
import os, re, shutil, signal, subprocess
from pathlib import Path
from . import config


class ToolError(Exception):
    pass


PROTECTED = (".git", "buildstate", "builder")
DENY_CMD = [
    (re.compile(r"\bgit\s+(push|remote|config|reset\s+--hard|clean\s+-[a-z]*f|rebase|filter-branch|checkout\s+(-f|--force))\b"),
     "git history/remote operations are done by the pipeline, not the agent"),
    (re.compile(r"cheaperinference|CHEAPERINFERENCE|/root/\.ccr", re.I), "the build agent may not touch the API or proxy config"),
    (re.compile(r"\brm\s+-[a-z]*r[a-z]*f?\s+(/|~|\$HOME)(\s|$)"), "refusing to delete outside the repository"),
    (re.compile(r"\b(shutdown|reboot|mkfs)\b"), "not allowed"),
]

SCHEMAS = [
    {"name": "list_files", "description": "List files in the repository (git-tracked and untracked, ignoring .gitignore'd paths).",
     "input_schema": {"type": "object", "properties": {"path": {"type": "string", "description": "Directory relative to repo root", "default": "."}}}},
    {"name": "read_file", "description": "Read a text file with line numbers. Use start/end for large files.",
     "input_schema": {"type": "object", "properties": {"path": {"type": "string"}, "start": {"type": "integer"}, "end": {"type": "integer"}}, "required": ["path"]}},
    {"name": "write_file", "description": "Create or overwrite a file with the full content. Parent directories are created.",
     "input_schema": {"type": "object", "properties": {"path": {"type": "string"}, "content": {"type": "string"}}, "required": ["path", "content"]}},
    {"name": "edit_file", "description": "Replace one exact, unique occurrence of old_text with new_text in a file.",
     "input_schema": {"type": "object", "properties": {"path": {"type": "string"}, "old_text": {"type": "string"}, "new_text": {"type": "string"}}, "required": ["path", "old_text", "new_text"]}},
    {"name": "run_command", "description": "Run a bash command from the repo root (or `cwd`). Returns exit code and output (truncated). Long-running servers must be started in the background with logs redirected.",
     "input_schema": {"type": "object", "properties": {"command": {"type": "string"}, "cwd": {"type": "string"}, "timeout_s": {"type": "integer", "description": f"Default and max {config.COMMAND_TIMEOUT_S}"}}, "required": ["command"]}},
    {"name": "search", "description": "Search file contents with a regular expression (ripgrep syntax).",
     "input_schema": {"type": "object", "properties": {"pattern": {"type": "string"}, "path": {"type": "string"}, "glob": {"type": "string"}}, "required": ["pattern"]}},
    {"name": "read_design", "description": "Read a section of docs/DESIGN.md by number, e.g. '4.6', '5.6.3', '17' or 'Revision 2'.",
     "input_schema": {"type": "object", "properties": {"section": {"type": "string"}}, "required": ["section"]}},
    {"name": "finish", "description": "End this attempt. status=done when the milestone's deliverables exist and its verify commands pass locally. status=blocked only when something outside the container is required (credentials, a host, hardware); describe exactly what in `blocker`.",
     "input_schema": {"type": "object", "properties": {"status": {"type": "string", "enum": ["done", "blocked"]}, "summary": {"type": "string"}, "blocker": {"type": "string"}}, "required": ["status", "summary"]}},
]


def truncate(s, limit=None):
    limit = limit or config.TOOL_OUTPUT_CHARS
    if len(s) <= limit:
        return s
    half = limit // 2
    return s[:half] + f"\n... [{len(s) - limit} chars truncated] ...\n" + s[-half:]


def _resolve(p, write=False):
    repo = config.REPO.resolve()
    full = (repo / (p or ".")).resolve()
    if full != repo and repo not in full.parents:
        raise ToolError(f"path outside the repository: {p}")
    parts = full.relative_to(repo).parts
    if parts and parts[0] in PROTECTED and (write or parts[0] == ".git"):
        raise ToolError(f"{parts[0]}/ is managed by the pipeline and is read-only")
    return full


def _env():
    env = {k: v for k, v in os.environ.items() if not re.search(r"CHEAPERINFERENCE|ANTHROPIC|PULSE_BUILDER|API_KEY", k)}
    env.setdefault("CI", "1")
    return env


def run_shell(command, cwd=None, timeout_s=None):
    timeout_s = min(int(timeout_s or config.COMMAND_TIMEOUT_S), config.COMMAND_TIMEOUT_S)
    p = subprocess.Popen(["bash", "-lc", command], cwd=cwd or config.REPO, env=_env(), stdout=subprocess.PIPE,
                         stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL, text=True, errors="replace", start_new_session=True)
    try:
        out, _ = p.communicate(timeout=timeout_s)
        return p.returncode, out
    except subprocess.TimeoutExpired:
        os.killpg(p.pid, signal.SIGKILL)
        out, _ = p.communicate()
        return 124, (out or "") + f"\n[killed after {timeout_s}s timeout]"


def read_design(section):
    text = config.DESIGN.read_text()
    lines = text.splitlines()
    sec = section.strip().lstrip("§")
    pat = re.compile(r"^(#{1,4})\s+" + re.escape(sec) + r"(\.|\s|$)")
    for i, line in enumerate(lines):
        m = pat.match(line)
        if m:
            level = len(m.group(1))
            j = i + 1
            while j < len(lines) and not re.match(r"^#{1,%d}\s" % level, lines[j]):
                j += 1
            return truncate("\n".join(lines[i:j]), 40_000)
    heads = [l for l in lines if re.match(r"^#{2,3}\s", l)]
    return f"Section {section!r} not found. Headings:\n" + "\n".join(heads)


def dispatch(name, args):
    """Run one tool. Returns (text, is_error)."""
    try:
        if name == "list_files":
            base = _resolve(args.get("path", "."))
            code, out = run_shell("git ls-files --cached --others --exclude-standard -- " + _q(str(base)), timeout_s=60)
            files = [l for l in out.splitlines() if l]
            return truncate(f"{len(files)} files\n" + "\n".join(files)), False
        if name == "read_file":
            f = _resolve(args["path"])
            if not f.is_file():
                raise ToolError(f"no such file: {args['path']}")
            lines = f.read_text(errors="replace").splitlines()
            s, e = max(1, int(args.get("start") or 1)), int(args.get("end") or len(lines))
            body = "\n".join(f"{n:>5}\t{l}" for n, l in enumerate(lines[s - 1:e], start=s))
            return truncate(f"{args['path']} ({len(lines)} lines)\n{body}"), False
        if name == "write_file":
            f = _resolve(args["path"], write=True)
            f.parent.mkdir(parents=True, exist_ok=True)
            f.write_text(args["content"])
            return f"wrote {args['path']} ({len(args['content'])} chars)", False
        if name == "edit_file":
            f = _resolve(args["path"], write=True)
            if not f.is_file():
                raise ToolError(f"no such file: {args['path']}")
            text = f.read_text()
            n = text.count(args["old_text"])
            if n != 1:
                raise ToolError(f"old_text occurs {n} times in {args['path']}; it must occur exactly once")
            f.write_text(text.replace(args["old_text"], args["new_text"], 1))
            return f"edited {args['path']}", False
        if name == "run_command":
            cmd = args["command"]
            for rx, why in DENY_CMD:
                if rx.search(cmd):
                    raise ToolError(f"command refused: {why}")
            cwd = _resolve(args["cwd"]) if args.get("cwd") else None
            code, out = run_shell(cmd, cwd, args.get("timeout_s"))
            return truncate(f"exit code {code}\n{out}"), code != 0
        if name == "search":
            base = _resolve(args.get("path", "."))
            tool = "rg -n --no-heading" if shutil.which("rg") else "grep -rnE --exclude-dir=.git --exclude-dir=node_modules --exclude-dir=target"
            glob = (f" -g {_q(args['glob'])}" if shutil.which("rg") else f" --include={_q(args['glob'])}") if args.get("glob") else ""
            code, out = run_shell(f"{tool}{glob} -e {_q(args['pattern'])} {_q(str(base))} | head -400", timeout_s=120)
            return truncate(out or "no matches"), False
        if name == "read_design":
            return read_design(args["section"]), False
        raise ToolError(f"unknown tool {name}")
    except ToolError as e:
        return f"error: {e}", True
    except Exception as e:
        return f"error: {type(e).__name__}: {e}", True


def _q(s):
    return "'" + str(s).replace("'", "'\\''") + "'"
