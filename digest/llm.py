"""LLM adapters. Default: local llama.cpp llama-server (OpenAI-compatible) with JSON-schema constrained decoding.

Provider is chosen by config `llm.provider` (or env DIGEST_LLM_PROVIDER):
  local      -> llama-server / LM Studio / Ollama OpenAI endpoint (no data leaves the Mac, $0)
  anthropic  -> Claude API (optional paid fallback)
"""
from __future__ import annotations

import logging
import os
import re

import time

import requests

log = logging.getLogger("digest.llm")

ENUM = lambda *v: {"type": "string", "enum": list(v)}  # noqa: E731
DIGEST_SCHEMA = {
    "type": "object",
    "required": ["run_date", "quiet_day", "executive_pulse", "items", "notes"],
    "additionalProperties": False,
    "properties": {
        "run_date": {"type": "string"},
        "quiet_day": {"type": "boolean"},
        "executive_pulse": {"type": "string", "maxLength": 320},
        "notes": {"type": "string", "maxLength": 240},
        "items": {
            "type": "array", "maxItems": 8,
            "items": {
                "type": "object", "additionalProperties": False,
                "required": ["rank", "headline", "category", "severity", "exploitation", "is_update",
                             "stack_match", "target", "identifiers", "kev_due_date", "summary", "action",
                             "hunt", "fixed_versions", "confidence", "primary_source", "corroborating_sources"],
                "properties": {
                    "rank": {"type": "integer"},
                    "headline": {"type": "string", "maxLength": 110},
                    "category": ENUM("ACTIVE_ATTACK", "VULNERABILITY", "SUPPLY_CHAIN", "AI_THREAT", "GITHUB_REPO"),
                    "severity": ENUM("CRITICAL", "HIGH", "MEDIUM", "INFO"),
                    "exploitation": ENUM("EXPLOITED_CONFIRMED", "EXPLOITED_REPORTED", "POC_PUBLIC",
                                         "NO_KNOWN_EXPLOIT", "N/A"),
                    "is_update": {"type": "boolean"},
                    "stack_match": {"type": "array", "items": {"type": "string"}},
                    "target": {"type": "string", "maxLength": 160},
                    "identifiers": {"type": "array", "items": {"type": "string"}, "maxItems": 6},
                    "kev_due_date": {"type": ["string", "null"]},
                    "summary": {"type": "string", "maxLength": 360},
                    "action": {"type": "string", "maxLength": 240},
                    "hunt": {"type": ["string", "null"], "maxLength": 200},
                    "fixed_versions": {"type": ["string", "null"], "maxLength": 160},
                    "confidence": ENUM("HIGH", "MEDIUM", "LOW"),
                    "primary_source": {"type": "string"},
                    "corroborating_sources": {"type": "array", "items": {"type": "string"}, "maxItems": 2},
                },
            },
        },
    },
}

THINK_RE = re.compile(r"<think>.*?</think>", re.S)


def any_json(cfg: dict) -> dict:
    """The llm config for jobs that are not the brief: providers that force the brief's schema (local) answer
    any JSON object instead. Under the brief's schema the local model can only write a brief, so notes and
    topics came back empty (28 Nov - 1 Dec)."""
    return {**cfg, "providers": {k: ({**v, "json": "object"} if v.get("json") == "schema" else v)
                                 for k, v in cfg["providers"].items()}}


def _openai_compat(name: str, pc: dict, system: str, user: str) -> tuple[str, dict]:
    """One code path for every provider: llama-server, Gemini, Groq, OpenRouter..."""
    base = os.environ.get(f"WF_{name.upper()}_BASE_URL", pc["base_url"]).rstrip("/")
    for var in re.findall(r"\{([A-Z0-9_]+)\}", base):    # e.g. Cloudflare's {CLOUDFLARE_ACCOUNT_ID}
        if not os.environ.get(var):
            raise RuntimeError(f"{name}: no API key in [{var}]")
        base = base.replace("{" + var + "}", os.environ[var])
    headers = {"Content-Type": "application/json"}
    key = next((os.environ[k] for k in pc.get("api_key_env", []) if os.environ.get(k)), None)
    if pc.get("api_key_env") and not key:
        raise RuntimeError(f"{name}: no API key in {pc['api_key_env']}")
    if key:
        headers["Authorization"] = f"Bearer {key}"
    headers.update(pc.get("headers", {}))
    body = {
        "model": os.environ.get(f"WF_{name.upper()}_MODEL", pc["model"]),
        "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}],
        # reasoning models (OpenAI GPT-5.x) take max_completion_tokens and only their default temperature
        pc.get("max_tokens_param", "max_tokens"): pc.get("max_output_tokens", 4000),
    }
    if not pc.get("no_temperature"):
        body["temperature"] = pc.get("temperature", 0.2)
    if pc.get("json") == "schema":
        # llama-server compiles the schema to a grammar: output cannot be malformed JSON
        body["response_format"] = {"type": "json_schema",
                                   "json_schema": {"name": "digest", "strict": True, "schema": DIGEST_SCHEMA}}
    elif pc.get("json") == "object":
        body["response_format"] = {"type": "json_object"}
    if pc.get("reasoning_effort"):
        body["reasoning_effort"] = pc["reasoning_effort"]
    if pc.get("no_think"):
        body["chat_template_kwargs"] = {"enable_thinking": False}   # Qwen3 family
    body.update(pc.get("extra_body", {}))      # provider-specific options, e.g. OpenRouter's reasoning
    url = f"{base}/chat/completions"
    r = requests.post(url, json=body, headers=headers, timeout=pc.get("timeout_seconds", 180),
                      allow_redirects=False)   # a redirect turns POST into GET; surface it instead
    if 300 <= r.status_code < 400:
        raise RuntimeError(f"{name}: redirected HTTP {r.status_code} from {url} to {r.headers.get('location')}")
    if r.status_code >= 400:
        raise RuntimeError(f"{name}: HTTP {r.status_code} {_error_detail(r)}")
    try:
        data = r.json()
    except ValueError:
        safe = {k: v for k, v in r.headers.items() if k.lower() in ("server", "x-github-request-id", "x-ms-error-code",
                                                                     "x-ratelimit-remaining-requests", "via", "www-authenticate")}
        raise RuntimeError(f"{name}: non-JSON response HTTP {r.status_code} "
                           f"content-type={r.headers.get('content-type')} url={r.url} body={r.text[:300]!r} "
                           f"headers={safe} history={[h.status_code for h in r.history]}") from None
    if not data.get("choices"):
        raise RuntimeError(f"{name}: no choices in response: {str(data)[:300]}")
    choice = data["choices"][0]
    text = THINK_RE.sub("", choice["message"].get("content") or "")
    if choice.get("finish_reason") == "length":
        raise RuntimeError(f"{name}: output truncated at max_tokens ({len(text)} chars); raise max_output_tokens")
    return text, data.get("usage", {})


def _error_detail(r) -> str:
    """Short, useful error text. For Google quota errors, name the exact limit that was hit."""
    try:
        body = r.json()
        body = body[0] if isinstance(body, list) else body
        err = body.get("error", body)
        parts = [str(err.get("message", ""))[:160]]
        for d in err.get("details", []) or []:
            for v in d.get("violations", []) or []:
                if v.get("quotaId"):
                    parts.append(f"quota={v['quotaId']} limit={v.get('quotaValue', '?')}")
            if d.get("retryDelay"):
                parts.append(f"retry_after={d['retryDelay']}")
        return " | ".join(p for p in parts if p)
    except (ValueError, AttributeError, TypeError):
        return r.text[:300]


_EXHAUSTED: set[str] = set()   # "provider/model" that hit a per-day quota in this run


# ---------- quota memory and usage log ----------
# A model that answered "daily quota used up" is skipped until its quota resets (Gemini: midnight Pacific), across
# runs on the same machine, instead of being asked again every ten minutes. Every call is logged so
# `python -m digest.llm usage` shows where the day's requests went. Neither file holds prompts, answers or keys.

def _state_dir():
    from pathlib import Path  # noqa: PLC0415
    return Path(os.environ.get("WF_STATE_DIR") or os.path.expanduser("~/.watchfloor"))


def _next_reset(pc: dict):
    from datetime import datetime, time, timedelta  # noqa: PLC0415
    from zoneinfo import ZoneInfo  # noqa: PLC0415
    tz = ZoneInfo(pc.get("quota_reset_tz", "UTC"))
    now = datetime.now(tz)
    today = datetime.combine(now.date(), time(0, 5), tz)
    return today if now < today else today + timedelta(days=1)   # 00:00-00:05: the reset is still ahead today


def _quota() -> dict:
    import json  # noqa: PLC0415
    from datetime import datetime, timezone  # noqa: PLC0415
    now = datetime.now(timezone.utc)
    try:   # the file can come from the Actions cache: a malformed one is ignored, never fatal
        data = json.loads((_state_dir() / "llm_quota.json").read_text())
        return {k: v for k, v in data.items() if isinstance(v, str) and datetime.fromisoformat(v) > now}
    except (OSError, ValueError, TypeError, AttributeError):
        return {}


def is_exhausted(name: str, model: str) -> bool:
    return f"{name}/{model}" in _EXHAUSTED or f"{name}/{model}" in _quota()


def mark_exhausted(name: str, model: str, pc: dict) -> None:
    import json  # noqa: PLC0415
    _EXHAUSTED.add(f"{name}/{model}")
    try:
        data = _quota()
        data[f"{name}/{model}"] = _next_reset(pc).isoformat()
        d = _state_dir()
        d.mkdir(parents=True, exist_ok=True)
        (d / "llm_quota.json").write_text(json.dumps(data, indent=1))
        log.info("%s/%s: daily quota used up; skipped until %s", name, model, data[f"{name}/{model}"])
    except OSError as e:
        log.warning("could not save the quota note (%s)", type(e).__name__)


LEDGER = "spend_ledger.jsonl"   # paid calls only; never trimmed (the usage log drops its older half past 2 MB)


def _price(pc: dict, usage: dict | None) -> float:
    price, u = pc.get("price_per_mtok") or {}, usage or {}
    tin = u.get("prompt_tokens") or u.get("input_tokens") or 0
    cached = (u.get("prompt_tokens_details") or {}).get("cached_tokens") or u.get("cache_read_input_tokens") or 0
    out = u.get("completion_tokens") or u.get("output_tokens") or 0
    return ((tin - cached) * price.get("in", 0) + cached * price.get("cached", price.get("in", 0))
            + out * price.get("out", 0)) / 1_000_000


def _ledger(name: str, model: str, pc: dict, usage: dict | None) -> None:
    import json  # noqa: PLC0415
    from datetime import datetime, timezone  # noqa: PLC0415
    row = {"t": datetime.now(timezone.utc).isoformat(timespec="seconds"), "provider": name, "model": model,
           "workflow": os.environ.get("WF_WORKFLOW", "")[:80], "job": os.environ.get("WF_JOB", "")[:40],
           "usd": round(_price(pc, usage), 6)}
    try:
        d = _state_dir()
        d.mkdir(parents=True, exist_ok=True)
        with (d / LEDGER).open("a") as fh:
            fh.write(json.dumps(row) + "\n")
    except OSError:
        log.warning("spend ledger not written")


def _ledger_rows(month: str | None = None) -> list[dict]:
    import json  # noqa: PLC0415
    try:
        lines = (_state_dir() / LEDGER).read_text().splitlines()
    except OSError:
        return []
    out = []
    for ln in lines:
        try:
            r = json.loads(ln)
        except ValueError:
            continue
        if month is None or str(r.get("t", "")).startswith(month):
            out.append(r)
    return out


def _month() -> str:
    from datetime import datetime, timezone  # noqa: PLC0415
    return datetime.now(timezone.utc).strftime("%Y-%m")


def spent_total(cfg: dict) -> float:
    """Paid spending this calendar month (UTC) across every paid provider and every job and workflow."""
    paid = [n for n, pc in cfg["providers"].items() if pc.get("paid") or pc.get("monthly_budget_usd") is not None]
    return round(sum(spent_this_month(n, cfg["providers"][n]) for n in paid), 6)


def spent_workflow(workflow: str) -> float:
    return round(sum(r.get("usd", 0) for r in _ledger_rows(_month()) if r.get("workflow") == workflow), 6)


def over_aggregate(name: str, cfg: dict) -> str | None:
    """llm.spend: one monthly cap over all paid providers and jobs together, and a cap per workflow (one Press
    issue, one evaluation run; WF_WORKFLOW). Checked before every paid call."""
    pc, sp = cfg["providers"][name], cfg.get("spend") or {}
    if not (pc.get("paid") or pc.get("monthly_budget_usd") is not None):
        return None
    if sp.get("monthly_usd") is not None and (t := spent_total(cfg)) >= sp["monthly_usd"]:
        return f"all paid models together: ${t:.2f} of ${sp['monthly_usd']:.2f} this month"
    wf = os.environ.get("WF_WORKFLOW", "")
    if wf and (cap := workflow_cap(wf, sp)) is not None and (w := spent_workflow(wf)) >= cap:
        return f"workflow {wf}: ${w:.2f} of ${cap:.2f}"
    return None


def workflow_cap(workflow: str, sp: dict) -> float | None:
    """llm.spend.per_workflow_usd: one number, or one per category (the part before ':' - "press", "eval")."""
    cap = sp.get("per_workflow_usd")
    if isinstance(cap, dict):
        cap = cap.get(workflow.split(":", 1)[0], cap.get("default"))
    return None if cap is None else float(cap)


def spend_by_category(month: str | None = None) -> dict[str, float]:
    """Paid spending this month by category: production (press, ...), evaluation (eval), untagged."""
    out: dict[str, float] = {}
    for r in _ledger_rows(month or _month()):
        cat = (r.get("workflow") or "untagged").split(":", 1)[0]
        out[cat] = round(out.get(cat, 0.0) + r.get("usd", 0.0), 6)
    return out


def record(name: str, model: str, status: str, usage: dict | None, seconds: float) -> None:
    import json  # noqa: PLC0415
    from datetime import datetime, timezone  # noqa: PLC0415
    row = {"t": datetime.now(timezone.utc).isoformat(timespec="seconds"), "job": os.environ.get("WF_JOB", "")[:40],
           "provider": name, "model": model, "status": status[:40], "s": round(seconds, 1),
           "in": (usage or {}).get("prompt_tokens") or (usage or {}).get("input_tokens") or 0,
           "out": (usage or {}).get("completion_tokens") or (usage or {}).get("output_tokens") or 0}
    u = usage or {}
    for k, v in (("cached", (u.get("prompt_tokens_details") or {}).get("cached_tokens") or u.get("cache_read_input_tokens")),
                 ("reasoning", (u.get("completion_tokens_details") or {}).get("reasoning_tokens"))):
        if v:
            row[k] = v                              # only when present: keeps the log small
    try:
        d = _state_dir()
        d.mkdir(parents=True, exist_ok=True)
        f = d / "llm_usage.jsonl"
        if f.exists() and f.stat().st_size > 2_000_000:            # keep the log small: drop the older half
            lines = f.read_text().splitlines()
            f.write_text("\n".join(lines[len(lines) // 2:]) + "\n")
        with f.open("a") as fh:
            fh.write(json.dumps(row) + "\n")
    except OSError:
        pass


def used_today(name: str, pc: dict) -> tuple[int, int]:
    """Attempts and tokens for a provider since its quota last reset, from this machine's usage log. Every attempt
    counts against daily_cap, failed and fallback ones included (7 Dec: a timed-out Gemini model and the next model
    tried were two requests to the provider, but only successes were counted); tokens come from successful calls."""
    import json  # noqa: PLC0415
    from datetime import datetime, timedelta  # noqa: PLC0415
    since = _next_reset(pc) - timedelta(days=1)
    calls = tokens = 0
    try:
        lines = (_state_dir() / "llm_usage.jsonl").read_text().splitlines()
    except OSError:
        return 0, 0
    for ln in lines:
        try:
            r = json.loads(ln)
            if r.get("provider") != name or datetime.fromisoformat(r["t"]) < since:
                continue
        except (ValueError, KeyError, TypeError):
            continue
        calls += 1
        if r.get("status") == "ok":
            tokens += r.get("in", 0) + r.get("out", 0)
    return calls, tokens


def over_cap(name: str, pc: dict) -> str | None:
    """Our own daily budget per provider (config daily_cap / daily_token_cap), kept below the provider's limit.
    shortcut: counts only calls logged on this machine (cloud runs share it through the Actions cache)."""
    if not (pc.get("daily_cap") or pc.get("daily_token_cap")):
        return None
    calls, tokens = used_today(name, pc)
    if pc.get("daily_cap") and calls >= pc["daily_cap"]:
        return f"{calls} of {pc['daily_cap']} attempts"
    if pc.get("daily_token_cap") and tokens >= pc["daily_token_cap"]:
        return f"{tokens:,} of {pc['daily_token_cap']:,} tokens"
    return None


def usage_summary(days: int = 1) -> str:
    import json  # noqa: PLC0415
    from collections import Counter  # noqa: PLC0415
    from datetime import datetime, timedelta, timezone  # noqa: PLC0415
    since = datetime.now(timezone.utc) - timedelta(days=days)
    ok, bad, tok = Counter(), Counter(), Counter()
    try:
        lines = (_state_dir() / "llm_usage.jsonl").read_text().splitlines()
    except OSError:
        return "no model calls logged on this machine yet"
    for ln in lines:
        try:
            r = json.loads(ln)
            if datetime.fromisoformat(r["t"]) < since:
                continue
        except (ValueError, KeyError):
            continue
        k = f"{r['provider']}/{r['model']}"
        (ok if r["status"] == "ok" else bad)[k] += 1
        tok[k] += r.get("in", 0) + r.get("out", 0)
    keys = sorted(set(ok) | set(bad), key=lambda k: -(ok[k] + bad[k]))
    out = [f"Model calls in the last {days} day(s) on this machine:"] + \
          [f"  {k:55} ok {ok[k]:3}  failed {bad[k]:3}  tokens {tok[k]:,}" for k in keys] or ["  none"]
    q = _quota()
    if q:
        out.append("Skipped until their daily quota resets:")
        out += [f"  {k} until {v}" for k, v in sorted(q.items())]
    return "\n".join(out)


def _k(n: int) -> str:
    return f"{n / 1000:.1f}K" if n >= 1000 else str(n)


def weekly_report(days: int = 7) -> str:
    """Model use per job for the owner (plan 6.1): calls, which providers answered (a fallback shows as a second
    provider), tokens with cached and reasoning, median and slowest call, and failures by kind. Facts from the log."""
    import json  # noqa: PLC0415
    from collections import Counter, defaultdict  # noqa: PLC0415
    from datetime import datetime, timedelta, timezone  # noqa: PLC0415
    since = datetime.now(timezone.utc) - timedelta(days=days)
    try:
        lines = (_state_dir() / "llm_usage.jsonl").read_text().splitlines()
    except OSError:
        return "Watchfloor model use: no calls logged on this machine yet."
    jobs: dict = defaultdict(lambda: {"ok": Counter(), "fail": Counter(), "s": [], "in": 0, "out": 0,
                                      "cached": 0, "reasoning": 0})
    for ln in lines:
        try:
            r = json.loads(ln)
            if datetime.fromisoformat(r["t"]) < since:
                continue
        except (ValueError, KeyError):
            continue
        j = jobs[r.get("job") or "other"]
        if r.get("status") == "ok":
            j["ok"][r["provider"]] += 1
            j["s"].append(r.get("s", 0))
            for f in ("in", "out", "cached", "reasoning"):
                j[f] += r.get(f, 0) or 0
        else:
            j["fail"][f"{r['provider']} {r.get('status', '?')}"] += 1
    if not jobs:
        return f"Watchfloor model use, last {days} days: no calls."
    out = [f"Watchfloor model use, last {days} days (this machine). Each job counts all its calls, the brief's "
           "fact check included, so a second provider is a fallback or the checker."]
    for name in sorted(jobs, key=lambda n: -sum(jobs[n]["ok"].values())):
        j = jobs[name]
        s = sorted(j["s"])
        mix = ", ".join(f"{p} {n}" for p, n in j["ok"].most_common()) or "none answered"
        line = f"\n{name}: {sum(j['ok'].values())} ok, {sum(j['fail'].values())} failed. Answered by: {mix}."
        if s:
            line += (f"\n  tokens {_k(j['in'])} in, {_k(j['out'])} out (cached {_k(j['cached'])}, "
                     f"reasoning {_k(j['reasoning'])}); median {s[len(s) // 2]:.0f} s, slowest {s[-1]:.0f} s")
        if j["fail"]:
            line += "\n  failures: " + ", ".join(f"{k} x{n}" for k, n in j["fail"].most_common(4))
        out.append(line)
    if (q := _quota()):
        out.append("\nSkipped until their daily quota resets: " + ", ".join(sorted(q)))
    return "\n".join(out)[:3900]                     # one Telegram message


def prioritise(names: list[str], cfg: dict) -> list[str]:
    """Background jobs (self-tests, the fixer, LinkedIn drafts, the judge: WF_JOB_PRIORITY=background) try the
    providers marked `reserve: true` (Gemini) last, so their small daily quotas are left for the daily brief."""
    if os.environ.get("WF_JOB_PRIORITY") != "background":
        return names
    reserved = [n for n in names if (cfg.get("providers") or {}).get(n, {}).get("reserve")]
    return [n for n in names if n not in reserved] + reserved


def _anthropic(name: str, pc: dict, system: str, user: str) -> tuple[str, dict]:
    import anthropic

    resp = anthropic.Anthropic(max_retries=3).messages.create(
        model=pc.get("model", "claude-sonnet-5-5"), max_tokens=pc.get("max_output_tokens", 4000),
        system=system, messages=[{"role": "user", "content": user}],
    )
    text = "".join(b.text for b in resp.content if getattr(b, "type", "") == "text")
    return text, {"input_tokens": resp.usage.input_tokens, "output_tokens": resp.usage.output_tokens}


def chain(cfg: dict) -> list[str]:
    """WF_LLM_CHAIN wins; else the job's own order (config llm.jobs[WF_JOB]); else llm.chain.
    WF_SKIP_PROVIDERS drops providers that are down, e.g. local while another model holds the Mac's GPU."""
    env = os.environ.get("WF_LLM_CHAIN")
    if env:
        names = [c.strip() for c in env.split(",") if c.strip()]
    else:
        names = (cfg.get("jobs") or {}).get(os.environ.get("WF_JOB", "")) or cfg.get("chain", ["local"])
    skip = {c.strip() for c in os.environ.get("WF_SKIP_PROVIDERS", "").split(",") if c.strip()}
    return prioritise([n for n in names if n not in skip], cfg)


RETRYABLE = ("HTTP 413", "tokens_limit_reached", "HTTP 404", "HTTP 400", "HTTP 410", "deprecated", "not found", "does not exist", "HTTP 429", "HTTP 500", "HTTP 502",
             "HTTP 503", "HTTP 504", "truncated", "no choices")


def _retryable(msg: str) -> bool:
    return any(k in msg for k in RETRYABLE)


_DISCOVERED: dict[str, list[str]] = {}


def discover_free_models(pc: dict, limit: int = 4) -> list[str]:
    """OpenRouter: current free models that answer directly (no hidden reasoning) and do JSON.
    The free router can land on a 'thinking' model that spends the whole budget before answering."""
    key = pc["base_url"]
    if key in _DISCOVERED:
        return _DISCOVERED[key]
    try:
        data = requests.get(pc["base_url"].rstrip("/") + "/models", timeout=20).json().get("data", [])
    except (requests.RequestException, ValueError):
        return []
    picks, seen = [], {"free": 0, "json": 0, "context": 0}
    for m in data:
        sp = set(m.get("supported_parameters") or [])
        price = m.get("pricing") or {}
        free = m.get("id", "").endswith(":free") or (str(price.get("prompt")) == "0" and str(price.get("completion")) == "0")
        arch = m.get("architecture") or {}
        if not free or m.get("id") == "openrouter/free" or arch.get("output_modalities") not in (None, ["text"]):
            continue                                   # skip music, image and other non-text models
        seen["free"] += 1
        if not ({"response_format", "structured_outputs"} & sp):
            continue
        seen["json"] += 1
        if (m.get("context_length") or 0) < 32000:
            continue
        seen["context"] += 1
        # Prefer models without reasoning; a model that can reason is still usable because every request
        # switches reasoning off (config extra_body), and one that insists simply fails over to the next.
        picks.append(("reasoning" not in sp, m.get("context_length") or 0, m["id"]))
    log.info("%s: %d free models, %d with JSON output, %d with 32k+ context", pc.get("label", key),
             seen["free"], seen["json"], seen["context"])
    _DISCOVERED[key] = [p[-1] for p in sorted(picks, reverse=True)[:limit]]
    log.info("%s: discovered free models %s", pc.get("label", key), _DISCOVERED[key])
    return _DISCOVERED[key]


_T0 = time.monotonic()   # when this job started: the local model's time budget counts from here


def local_limit(pc: dict) -> dict:
    """The local model's time budget for this job (providers.local.budget_seconds[WF_JOB]): each call waits at most
    the time left, and once it is spent the job moves on to the cloud models instead of waiting on a slow model."""
    budget = (pc.get("budget_seconds") or {}).get(os.environ.get("WF_JOB", ""))
    if budget is None:
        return {}
    left = budget - (time.monotonic() - _T0)
    if left < 30:
        skip_local()
        raise RuntimeError(f"local: job time limit reached ({budget}s); using the next provider")
    return {"timeout_seconds": min(pc.get("timeout_seconds", 180), left)}


def spent_this_month(name: str, pc: dict) -> float:
    """Estimated US dollars spent on a paid provider this calendar month (UTC), from this machine's usage log and
    the list prices in config (price_per_mtok: in, cached, out). Reasoning tokens are billed as output."""
    import json  # noqa: PLC0415
    from datetime import datetime, timezone  # noqa: PLC0415
    price = pc.get("price_per_mtok") or {}
    month = datetime.now(timezone.utc).strftime("%Y-%m")
    total = 0.0
    try:
        lines = (_state_dir() / "llm_usage.jsonl").read_text().splitlines()
    except OSError:
        return 0.0
    for ln in lines:
        try:
            r = json.loads(ln)
        except ValueError:
            continue
        if r.get("provider") != name or r.get("status") != "ok" or not str(r.get("t", "")).startswith(month):
            continue
        cached = r.get("cached", 0) or 0
        total += ((r.get("in", 0) - cached) * price.get("in", 0) + cached * price.get("cached", price.get("in", 0))
                  + r.get("out", 0) * price.get("out", 0)) / 1_000_000
    ledger = sum(r.get("usd", 0) for r in _ledger_rows(month) if r.get("provider") == name)
    return max(total, ledger)      # the ledger is never trimmed; the usage log may be


def over_budget(name: str, pc: dict) -> str | None:
    """A paid provider's monthly spending cap (config monthly_budget_usd). Checked before every call: once the
    estimate reaches the cap, the call is refused and the caller queues or holds the work."""
    cap = pc.get("monthly_budget_usd")
    if cap is None:
        return None
    spent = spent_this_month(name, pc)
    return f"${spent:.2f} of ${cap:.2f} this month" if spent >= cap else None


def complete(name: str, cfg: dict, system: str, user: str) -> str:
    pc = cfg["providers"][name]
    if (cap := over_cap(name, pc)):
        raise RuntimeError(f"{name}: internal daily cap reached ({cap}); skipped until it resets")
    if (spent := over_budget(name, pc)):
        raise RuntimeError(f"{name}: monthly budget reached ({spent}); not called until next month")
    if (agg := over_aggregate(name, cfg)):
        raise RuntimeError(f"{name}: spending limit reached ({agg}); not called")
    limit = local_limit(pc) if name == "local" else {}
    fn = _anthropic if pc.get("kind") == "anthropic" else _openai_compat
    models = pc.get("models") or [pc.get("model", "local")]
    if pc.get("discover_free"):
        models = discover_free_models(pc) + [m for m in models if m not in _DISCOVERED.get(pc["base_url"], [])]
    last = None
    _t = time
    skipped = 0
    for m in models:
        if is_exhausted(name, m):
            skipped += 1
            continue
        if m != models[0] and (cap := over_cap(name, pc)):      # a fallback model is another attempt: re-check
            raise RuntimeError(f"{name}: internal daily cap reached ({cap}) before trying {m}; skipped until it resets")
        t0 = _t.monotonic()
        # Move to the next model when this one is retired (404/400), overloaded (429/5xx),
        # slow (timeout) or cut off: one busy model must not take out the whole provider.
        try:
            try:
                text, usage = fn(name, {**pc, "model": m, **limit}, system, user)
            except RuntimeError as e:
                # Providers with per-minute anonymous limits (OVHcloud: 2/min per model) ask to wait, not to give up.
                if not (pc.get("wait_on_429") and "HTTP 429" in str(e)):
                    raise
                log.info("%s: %s is rate limited; waiting %ss and trying it once more", name, m, pc["wait_on_429"])
                time.sleep(pc["wait_on_429"])
                text, usage = fn(name, {**pc, "model": m, **limit}, system, user)
            log.info("LLM provider=%s model=%s usage=%s", name, m, usage)
            record(name, m, "ok", usage, _t.monotonic() - t0)
            if pc.get("paid") or pc.get("monthly_budget_usd") is not None:
                _ledger(name, m, pc, usage)
            pc["_used_model"] = m
            pc["_last_usage"] = usage or {}     # for the caller's private trace (registry.trace): counts only
            return text
        except (RuntimeError, requests.RequestException) as e:
            err = e if isinstance(e, RuntimeError) else RuntimeError(f"{name}: {type(e).__name__} on {m}")
            msg = str(e)
            if name == "local" and isinstance(e, requests.Timeout):
                skip_local()             # a model that hung once usually hangs again: later calls go to the cloud
            record(name, m, (re.search(r"HTTP \d+", msg) or [type(e).__name__])[0], None, _t.monotonic() - t0)
            if "PerDay" in msg or "per day" in msg.lower():   # daily quota gone: skip it until it resets
                mark_exhausted(name, m, pc)
            if last is None or "HTTP 404" not in msg:     # a retired model says less than an overload
                last = err
            if "no API key" in msg or not (_retryable(msg) or isinstance(e, requests.RequestException)):
                raise last from None
            log.warning("%s: model %s failed (%s), trying next model", name, m, msg[:260])
    if last is None and skipped:
        raise RuntimeError(f"{name}: every model is out of daily quota (HTTP 429 PerDay); skipped until it resets")
    raise last or RuntimeError(f"{name}: no models configured")


def local_up(cfg: dict) -> bool:
    pc = cfg["providers"].get("local", {})
    base = os.environ.get("WF_LOCAL_BASE_URL", pc.get("base_url", "http://127.0.0.1:8080/v1")).rstrip("/")
    try:
        return requests.get(base.removesuffix("/v1") + "/health", timeout=3).status_code == 200
    except requests.RequestException:
        return False


def skip_local() -> None:
    """This process must not call the local model (busy with another model, or not started)."""
    cur = [c for c in os.environ.get("WF_SKIP_PROVIDERS", "").split(",") if c.strip()]
    if "local" not in cur:
        os.environ["WF_SKIP_PROVIDERS"] = ",".join([*cur, "local"])


def ensure_local(cfg: dict):
    """Make the Mac's local model available for a short job (see digest/localmodel.py). Returns a token for
    stop_local: set only when this call started the model. When the model is busy with another model (e.g. a SEC545
    batch) or cannot start, the job skips the local provider instead of talking to the wrong model."""
    from . import localmodel  # noqa: PLC0415
    was_running = localmodel._healthy(cfg)
    state = localmodel.up(cfg)
    if state != "ready":
        skip_local()
        return None
    return None if was_running else "started"


def stop_local(token) -> None:
    if token:
        from . import localmodel  # noqa: PLC0415
        localmodel.down()


if __name__ == "__main__":
    import sys
    if sys.argv[1:2] == ["weekly"]:
        text = weekly_report()
        print(text)
        if "--send" in sys.argv:
            from .ai_notes import telegram  # noqa: PLC0415
            telegram(text)
        sys.exit(0)
    if sys.argv[1:2] == ["spend"]:
        from .config import load_config  # noqa: PLC0415
        lc = load_config()["llm"]
        rows = _ledger_rows(_month())
        sp = lc.get("spend") or {}
        print(f"Paid spending {_month()}: ${spent_total(lc):.2f} of ${sp.get('monthly_usd', 0):.2f} (all paid models)")
        for cat, usd in sorted(spend_by_category().items()):
            print(f"  [{cat}] ${usd:.4f}")
        for wf in sorted({r.get("workflow") or "(none)" for r in rows}):
            print(f"  {wf:40} ${sum(r['usd'] for r in rows if (r.get('workflow') or '(none)') == wf):.4f}")
        sys.exit(0)
    if sys.argv[1:2] == ["usage"]:
        print(usage_summary(int(sys.argv[2]) if len(sys.argv) > 2 else 1))
    else:
        print("usage: python -m digest.llm usage [days]")
