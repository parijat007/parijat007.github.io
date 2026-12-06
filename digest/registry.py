"""Versioned prompt and skill registry for model jobs (v5.0 PR 1).

Every editorial model call gets its system prompt from here, assembled from exactly the skill assets that
skills/manifest.yaml names for its role, in that order. So the writer, its revision and every fallback provider
receive identical instructions, and the reviewers judge against the same charter.

A job HOLDS (raises Hold, a SystemExit) when an asset is missing, a skill's version differs from the version the
manifest pins, or a prompt's placeholders differ from the fields it declares. Each call can be recorded in a private
trace (~/.watchfloor/prompt_trace.jsonl): asset IDs, versions and hashes, sizes, tokens and outcome. Never prompt text,
model output or keys.

    python -m digest.registry check     # validate every role; exit 1 on a problem
    python -m digest.registry show      # roles, assets, versions and hashes
"""
from __future__ import annotations

import hashlib
import json
import logging
import string
import sys
from datetime import datetime, timezone
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
SKILLS = ROOT / "skills"
log = logging.getLogger("digest.registry")


class Hold(SystemExit):
    """A job cannot run safely without its mandatory instructions: stop it and say why."""

    def __init__(self, why: str):
        super().__init__(f"HOLD: {why}")
        self.why = why


def sha(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def _rel(path: Path) -> str:
    try:
        return str(path.relative_to(ROOT))
    except ValueError:
        return str(path)


def _front(path: Path) -> tuple[dict, str]:
    try:
        raw = path.read_text()
    except OSError:
        raise Hold(f"missing skill asset {_rel(path)}") from None
    if not raw.startswith("---\n") or "\n---\n" not in raw[4:]:
        raise Hold(f"{_rel(path)} has no front matter")
    head, body = raw[4:].split("\n---\n", 1)
    try:
        meta = yaml.safe_load(head) or {}
    except yaml.YAMLError:
        raise Hold(f"{_rel(path)} has malformed front matter") from None
    return meta, body.strip("\n")


def manifest(root: Path | None = None) -> dict:
    try:
        m = yaml.safe_load(((root or SKILLS) / "manifest.yaml").read_text()) or {}
    except (OSError, yaml.YAMLError):
        raise Hold("skills/manifest.yaml is missing or malformed") from None
    if not isinstance(m.get("roles"), dict) or not isinstance(m.get("skills"), dict):
        raise Hold("skills/manifest.yaml needs 'skills' and 'roles'")
    return m


def skill(name: str, root: Path | None = None) -> dict:
    """A skill's SKILL.md metadata, checked against the version the manifest pins."""
    root = root or SKILLS
    pinned = manifest(root)["skills"].get(name)
    if pinned is None:
        raise Hold(f"skill {name} is not in skills/manifest.yaml")
    meta, _ = _front(root / name / "SKILL.md")
    if meta.get("version") != pinned:
        raise Hold(f"skill {name} is version {meta.get('version')}; the manifest pins {pinned}")
    return meta | {"dir": root / name}


def _fields(text: str) -> set[str]:
    return {f for _, f, _, _ in string.Formatter().parse(text) if f}


def asset(ref: str, root: Path | None = None) -> dict:
    """One prompt asset, "skill/prompt": its text, declared fields, version and hash."""
    name, _, key = ref.partition("/")
    sk = skill(name, root)
    rel = (sk.get("prompts") or {}).get(key)
    if not rel:
        raise Hold(f"skill {name} has no prompt '{key}'")
    path = (sk["dir"] / rel).resolve()
    base = (root or SKILLS).resolve()
    if base not in path.parents:                 # a symlink or ../ can never pull instructions from elsewhere
        raise Hold(f"{ref} resolves outside the repository's skills folder")
    meta, body = _front(path)
    if meta.get("id") != ref:
        raise Hold(f"{name}/{rel} declares id {meta.get('id')!r}, expected {ref!r}")
    declared = set(meta.get("fields") or [])
    if declared and _fields(body) != declared:
        raise Hold(f"{ref}: placeholders {sorted(_fields(body))} differ from declared fields {sorted(declared)}")
    return {"id": ref, "version": meta.get("version"), "skill": name, "skill_version": sk["version"],
            "fields": declared, "text": body, "sha": sha(body)}


def assemble(role: str, root: Path | None = None, **fields) -> tuple[str, dict]:
    """The system prompt for a role and its record (no text). Fields fill the declared placeholders; "kind" picks
    the channel profile. Policy is never truncated or reordered here."""
    refs = manifest(root)["roles"].get(role)
    if not refs:
        raise Hold(f"no role '{role}' in skills/manifest.yaml")
    parts, used = [], []
    for ref in refs:
        if "{kind}" in ref:
            if not fields.get("kind"):
                raise Hold(f"role {role} needs a kind for {ref}")
            ref = ref.replace("{kind}", str(fields["kind"]))
        a = asset(ref, root)
        text = a["text"]
        if a["fields"]:
            missing = sorted(a["fields"] - fields.keys())
            if missing:
                raise Hold(f"{ref} needs {', '.join(missing)}")
            text = text.format(**{k: fields[k] for k in a["fields"]})
        parts.append(text)
        used.append({k: a[k] for k in ("id", "version", "sha")})
    system = "\n\n".join(parts)
    return system, {"role": role, "assets": used, "system_sha": sha(system), "system_chars": len(system)}


def text(ref: str, root: Path | None = None) -> str:
    """A field-free asset's text (e.g. the house policy sent to a reviewer as data)."""
    a = asset(ref, root)
    if a["fields"]:
        raise Hold(f"{ref} has placeholders; use assemble()")
    return a["text"]


def data(name: str, key: str, root: Path | None = None) -> dict:
    """A YAML data file a skill declares in its SKILL.md (e.g. formats: formats.yaml)."""
    sk = skill(name, root)
    if not sk.get(key):
        raise Hold(f"skill {name} declares no {key}")
    try:
        d = yaml.safe_load((sk["dir"] / sk[key]).read_text()) or {}
    except (OSError, yaml.YAMLError):
        raise Hold(f"{name}/{sk[key]} is missing or malformed") from None
    if not isinstance(d, dict) or not d:
        raise Hold(f"{name}/{sk[key]} is empty")
    return d


def formats(root: Path | None = None) -> dict[str, str]:
    f = data("editorial-strategist", "formats", root).get("formats") or {}
    if len(f) < 2:
        raise Hold("editorial-strategist/formats.yaml lists no formats")
    return f


def rubric(name: str = "editorial-qa", root: Path | None = None) -> dict:
    sk = skill(name, root)
    if not sk.get("rubric"):
        raise Hold(f"skill {name} has no rubric")
    try:
        r = yaml.safe_load((sk["dir"] / sk["rubric"]).read_text()) or {}
    except (OSError, yaml.YAMLError):
        raise Hold(f"{name}/{sk['rubric']} is missing or malformed") from None
    w = r.get("weights") or {}
    if sum(w.values()) != 100 or not r.get("pass"):
        raise Hold(f"{name} rubric weights must total 100 and set a pass mark")
    return r


# ---- context fit -----------------------------------------------------------------------------------------------
def est_tokens(text: str) -> int:
    """Conservative token estimate (3 characters a token; real English runs nearer 4)."""
    return len(text) // 3 + 1


def fits(pc: dict, system: str, user: str) -> tuple[bool, int, int]:
    """Whether a request fits a provider's context (providers.<name>.context_tokens, default 32,768) with room for
    its answer. Returns (fits, estimated tokens needed, limit)."""
    limit = int(pc.get("context_tokens") or 32768)
    need = est_tokens(system) + est_tokens(user) + int(pc.get("max_output_tokens") or 4000)
    return need <= limit, need, limit


# ---- private trace ---------------------------------------------------------------------------------------------
def trace(rec: dict) -> None:
    """Append one call record to the private trace. Only IDs, hashes, sizes, counts and outcomes: callers must not
    pass prompt text, output or anything secret. Best effort: a trace failure never stops a job."""
    from .llm import _state_dir  # noqa: PLC0415
    keep = ("run", "job", "role", "kind", "attempt", "provider", "model", "assets", "system_sha", "system_chars",
            "user_chars", "est_tokens", "context_limit", "items", "tokens_in", "tokens_out", "outcome", "reason")
    row = {"t": datetime.now(timezone.utc).isoformat(timespec="seconds")} | {k: rec[k] for k in keep if k in rec}
    try:
        _state_dir().mkdir(parents=True, exist_ok=True)
        with (_state_dir() / "prompt_trace.jsonl").open("a") as f:
            f.write(json.dumps(row) + "\n")
    except OSError:
        log.warning("prompt trace not written")


def check(root: Path | None = None) -> list[str]:
    """Every role assembles with placeholder values: the startup and doctor check."""
    problems = []
    dummy = {"kind": "press", "series": "S", "words": "700 to 1,000", "floor": 600, "voice": "V", "position": "",
             "linkedin": "1,300", "formats": "- f: d"}
    try:
        roles = manifest(root)["roles"]
    except Hold as e:
        return [e.why]
    for role, refs in roles.items():
        kinds = ("press", "expert") if any("{kind}" in r for r in refs) else (None,)
        for k in kinds:
            try:
                assemble(role, root, **(dummy | ({"kind": k} if k else {})))
            except Hold as e:
                problems.append(f"{role}{'/' + k if k else ''}: {e.why}")
    for fn in (rubric, formats):
        try:
            fn(root=root)
        except Hold as e:
            problems.append(e.why)
    return problems


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if argv[:1] == ["show"]:
        for role, refs in manifest()["roles"].items():
            for ref in refs:
                for r in ([ref.replace("{kind}", k) for k in ("press", "expert")] if "{kind}" in ref else [ref]):
                    a = asset(r)
                    print(f"{role:10} {a['id']:32} v{a['version']}  {a['sha'][:12]}")
        return 0
    problems = check()
    for p in problems:
        print(f"PROBLEM: {p}")
    print("registry OK" if not problems else f"{len(problems)} problem(s)")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
