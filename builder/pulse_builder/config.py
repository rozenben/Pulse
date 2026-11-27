import os
from pathlib import Path

# Paths. Tools and the pipeline read these attributes at call time, so `smoke` can point them at a scratch repo.
REPO = Path(os.environ.get("PULSE_REPO", Path(__file__).resolve().parents[2]))
STATE_DIR = REPO / "buildstate"
DESIGN = REPO / "docs" / "DESIGN.md"
PROMPTS = Path(__file__).resolve().parents[1] / "prompts"

# API. A key in the environment wins. Otherwise a placeholder is sent and the session's network-secret
# proxy replaces it with the saved key, so the key never sits on disk or in the repository.
BASE_URL = os.environ.get("PULSE_BUILDER_BASE_URL", "https://platform.cheaperinference.com/api")
API_KEY = os.environ.get("CHEAPERINFERENCE_API_KEY") or "proxy-injected"

MODELS = {
    "planner": os.environ.get("PULSE_MODEL_PLANNER", "claude-fable-5.2"),
    "implementer": os.environ.get("PULSE_MODEL_IMPLEMENTER", "claude-opus-5.5"),
    "escalation": os.environ.get("PULSE_MODEL_ESCALATION", "claude-fable-5.2"),  # implementer after repeated failures
    "reviewer": os.environ.get("PULSE_MODEL_REVIEWER", "claude-fable-5.2"),     # differs from the implementer on purpose
    "probe": os.environ.get("PULSE_MODEL_PROBE", "claude-haiku-5.5"),
}

MAX_AGENT_TURNS = int(os.environ.get("PULSE_MAX_AGENT_TURNS", 140))   # tool turns per implementation attempt
MAX_ATTEMPTS = int(os.environ.get("PULSE_MAX_ATTEMPTS", 4))          # implement→verify→review cycles per milestone
ESCALATE_AFTER = int(os.environ.get("PULSE_ESCALATE_AFTER", 2))      # failed attempts before switching to the escalation model
MAX_FIXUPS = int(os.environ.get("PULSE_MAX_FIXUPS", 6))              # extra milestones created to fix final acceptance
COMPACT_AT_TOKENS = 140_000     # agent context size that triggers a handoff-note compaction
TOOL_OUTPUT_CHARS = 16_000      # cap on any single tool result
COMMAND_TIMEOUT_S = 900         # cap on any single shell command
THINKING_BUDGET = 4_000         # larger budgets risk long silent streams that the proxy drops
MAX_TOKENS = 20_000
DIFF_CHARS = 150_000            # diff size sent to the reviewer
MAX_COMMIT_FILE_BYTES = 5_000_000
MIN_BALANCE_USD = float(os.environ.get("PULSE_MIN_BALANCE_USD", 3.0))  # pause before a milestone below this wallet balance

EXIT_DONE, EXIT_ERROR, EXIT_PROGRESS, EXIT_BLOCKED, EXIT_FUNDS, EXIT_AUTH = 0, 1, 10, 20, 75, 77
EXIT_CHECKPOINT = 30  # a milestone marked "checkpoint" finished; waits for `pb continue`
