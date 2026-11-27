"""Model calls through the cheaperinference API: streaming, retries, cost accounting, and out-of-funds detection."""
import json, random, re, time, urllib.request
import anthropic
from . import config


class OutOfFunds(Exception):
    """The API account cannot pay for more requests. The pipeline saves state and exits with EXIT_FUNDS."""


class AuthFailed(Exception):
    """The API key was rejected (missing, revoked or expired)."""


FUNDS_RE = re.compile(r"insufficient|balance|credits?\b|funds|payment required|top[ -]?up|billing|spend limit|budget", re.I)
_client = None
_pricing = None


def client():
    global _client
    if _client is None:
        _client = anthropic.Anthropic(base_url=config.BASE_URL, api_key=config.API_KEY, max_retries=0, timeout=900)
    return _client


def _get_json(path):
    req = urllib.request.Request(config.BASE_URL + path, headers={"Authorization": "Bearer " + config.API_KEY,
                                                                    "x-api-key": config.API_KEY})
    return json.load(urllib.request.urlopen(req, timeout=60))


def pricing():
    """USD per million tokens per model, from the API's model list (cached for a day)."""
    global _pricing
    if _pricing is not None:
        return _pricing
    p = config.STATE_DIR / "pricing.json"
    if p.exists() and time.time() - p.stat().st_mtime < 86400:
        _pricing = json.loads(p.read_text())
        return _pricing
    try:
        out = {}
        for m in _get_json("/v1/models")["data"]:
            pr = m.get("pricing") or {}
            try:
                out[m["id"]] = {k: float(pr.get(k) or 0) for k in (
                    "input_per_million", "output_per_million", "cache_read_input_per_million", "cache_write_input_per_million")}
            except (TypeError, ValueError):
                pass
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(json.dumps(out))
        _pricing = out
    except Exception as e:  # cost tracking must never stop the build
        print(f"[pulse-builder] warning: could not load pricing ({e}); spend will read as 0")
        _pricing = {}
    return _pricing


def cost(model, u):
    pr = pricing().get(model)
    if not pr:
        return 0.0
    return ((u.input_tokens or 0) * pr["input_per_million"]
            + (getattr(u, "cache_creation_input_tokens", 0) or 0) * pr["cache_write_input_per_million"]
            + (getattr(u, "cache_read_input_tokens", 0) or 0) * pr["cache_read_input_per_million"]
            + (u.output_tokens or 0) * pr["output_per_million"]) / 1e6


def _classify(e):
    status = getattr(e, "status_code", None)
    body = json.dumps(getattr(e, "body", None) or {}, default=str)
    msg = f"{getattr(e, 'message', '')} {body}"
    if status is None or status < 400:  # error event inside an already-open (HTTP 200) stream
        return "funds" if re.search(r"insufficient|balance|top[ -]?up|payment", msg, re.I) else "retry"
    if re.search(r"api_error|overloaded_error|stream ended", msg):
        return "retry"
    if status == 402:
        return "funds"
    if status == 401:
        return "auth"
    if status in (400, 403) and FUNDS_RE.search(msg):
        return "funds"
    if status == 429 and re.search(r"insufficient|balance|credit|funds|top[ -]?up", msg, re.I):
        return "funds"
    if status is None or status in (408, 409, 425, 429) or status >= 500:
        if re.search(r"overloaded|timeout|temporar|rate|connection|unavailable|internal", msg, re.I) or status:
            return "retry"
    return "fatal"


def call(state, role, *, model, system, messages, tools=None, tool_choice=None,
         max_tokens=config.MAX_TOKENS, thinking=config.THINKING_BUDGET):
    """One streamed Messages call. Returns the final message; records its cost on `state`."""
    kw = dict(model=model, max_tokens=max_tokens, system=system, messages=messages)
    if tools:
        kw["tools"] = tools
    if tool_choice:
        kw["tool_choice"] = tool_choice
    # Some models think by default when the field is omitted, so "off" must be explicit.
    kw["thinking"] = {"type": "enabled", "budget_tokens": thinking} if thinking else {"type": "disabled"}
    delay, last = 5, None
    for _ in range(8):
        try:
            with client().messages.stream(**kw) as s:
                m = s.get_final_message()
            c = cost(model, m.usage)
            if state is not None:
                state.add_spend(role, c)
                config.STATE_DIR.mkdir(parents=True, exist_ok=True)
                with open(config.STATE_DIR / "usage.jsonl", "a") as f:
                    f.write(json.dumps({"t": time.time(), "milestone": state.current, "role": role, "model": model, "usd": round(c, 6),
                                        "usage": m.usage.model_dump(exclude_none=True)}) + "\n")
            return m
        except (anthropic.APIConnectionError, anthropic.APITimeoutError) as e:
            last = e
        except anthropic.APIStatusError as e:
            kind = _classify(e)
            if kind == "funds":
                raise OutOfFunds(str(e)) from e
            if kind == "auth":
                raise AuthFailed(str(e)) from e
            if kind != "retry":
                raise
            last = e
        except anthropic.APIError as e:  # errors raised mid-stream
            if FUNDS_RE.search(str(e)) and not re.search(r"rate", str(e), re.I):
                raise OutOfFunds(str(e)) from e
            last = e
        except Exception as e:  # raw transport errors (connection reset mid-stream) escape the SDK's wrappers
            if not (isinstance(e, (ConnectionError, TimeoutError, OSError))
                    or type(e).__module__.split(".")[0] in ("httpx", "httpx2", "httpcore", "httpcore2", "h11", "ssl")):
                raise
            last = e
        print(f"[pulse-builder] transient API error, retrying in {delay}s: {str(last)[:200]}", flush=True)
        time.sleep(delay + random.random() * delay)
        delay = min(delay * 2, 120)
    raise last


def probe():
    """Cheap request to see whether the API accepts requests. Returns 'ok', 'funds', 'auth' or 'error: …'."""
    b = balance()
    if b is not None and b < config.MIN_BALANCE_USD:
        return "funds"
    try:
        call(None, "probe", model=config.MODELS["probe"], system="Reply with OK.",
             messages=[{"role": "user", "content": "ping"}], max_tokens=5, thinking=0)
        return "ok"
    except OutOfFunds:
        return "funds"
    except AuthFailed:
        return "auth"
    except Exception as e:
        return f"error: {e}"


def balance():
    """Available wallet balance in USD (needs the account:read scope), or None if it can't be read."""
    try:
        return float(_get_json("/v1/account/balance")["available_usd"])
    except Exception:
        return None


def account():
    """Account details including balance, when the key has the account:read scope; otherwise None."""
    try:
        return _get_json("/v1/account")
    except Exception:
        return None
