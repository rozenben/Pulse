import subprocess, time
from . import config

TRAILER = ("\n\nBuilt-By: pulse-builder (models via cheaperinference API)\n"
           "Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>\n"
           "Claude-Session: https://claude.ai/code/session_011LUC5iU8ZzN77Jigusc252")


def git(*args, check=True):
    r = subprocess.run(["git", *args], cwd=config.REPO, capture_output=True, text=True)
    if check and r.returncode != 0:
        raise RuntimeError(f"git {' '.join(args)} failed: {r.stderr.strip()}")
    return r.stdout.strip()


def head():
    return git("rev-parse", "HEAD")


def branch():
    return git("rev-parse", "--abbrev-ref", "HEAD")


def _unstage_large_files():
    skipped = []
    for path in git("diff", "--cached", "--name-only", "--diff-filter=AM", "-z").split("\0"):
        f = config.REPO / path
        if path and f.is_file() and f.stat().st_size > config.MAX_COMMIT_FILE_BYTES:
            git("rm", "--cached", "-q", "--", path)
            with open(config.REPO / ".git" / "info" / "exclude", "a") as ex:
                ex.write(f"/{path}\n")
            skipped.append(path)
    return skipped


def commit_all(message):
    """Stage everything (minus oversized files) and commit. Returns the commit sha, or None if nothing changed."""
    git("add", "-A")
    skipped = _unstage_large_files()
    if subprocess.run(["git", "diff", "--cached", "--quiet"], cwd=config.REPO).returncode == 0:
        return None
    if skipped:
        message += "\n\nNot committed (over size limit): " + ", ".join(skipped)
    git("commit", "-q", "-m", message + TRAILER)
    return head()


def push():
    b = branch()
    if b in ("main", "master"):
        return "refusing to push to the default branch"
    err = ""
    for wait in (0, 2, 4, 8, 16):
        time.sleep(wait)
        r = subprocess.run(["git", "push", "-u", "origin", b], cwd=config.REPO, capture_output=True, text=True)
        if r.returncode == 0:
            return "ok"
        err = r.stderr.strip()
        if "403" in err or "rejected" in err:
            break
    return err


def diff_since(base):
    git("add", "-A")
    stat = git("diff", "--cached", "--stat", base, "--", ".", ":(exclude)buildstate")
    full = git("diff", "--cached", base, "--", ".", ":(exclude)buildstate", ":(exclude)*.lock",
               ":(exclude)package-lock.json", ":(exclude)go.sum")
    if len(full) > config.DIFF_CHARS:
        full = full[:config.DIFF_CHARS] + f"\n... [diff truncated, {len(full) - config.DIFF_CHARS} more chars; use the stat above]"
    return stat, full
