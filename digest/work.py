"""Selected work: one page per framework and per eligible paper, built from site/profile.yaml.

Content rules (owner decisions, 12 Dec 2026):
- problem, limitations and abstracts come from the owner's published papers, never from a model; a page is built
  only once its content is filled in (preview builds show the gaps);
- every framework says whether it is a design proposal or independently validated, and "validated" needs a source;
- a paper gets a page only if it has a slug, a published status and a resolving https source link; the
  Non-Human Identity paper is deliberately left without one until its DOI and volume are cleared;
- no placeholders, no employer names in the new text.
"""
from __future__ import annotations

import re

VALIDATION = {"design proposal": "Design proposal: not yet independently validated",
              "validated": "Independently validated"}
PLACEHOLDER = re.compile(r"\[[^\]]*\]")


def _text(*parts) -> str:
    out = []
    for x in parts:
        out.extend(x if isinstance(x, list) else [x or ""])
    return " ".join(str(x) for x in out)


def problems(p: dict, never_name: list[str]) -> list[str]:
    out = []
    papers = {w["slug"]: w for w in p.get("publications") or [] if isinstance(w, dict) and w.get("slug")}
    for f in p.get("frameworks") or []:
        if not f.get("slug"):
            continue
        tag = f.get("short") or f["slug"]
        if f.get("validation") not in VALIDATION:
            out.append(f"{tag}: validation must be one of {sorted(VALIDATION)}")
        if f.get("validation") == "validated" and not str(f.get("validation_source", "")).startswith("https://"):
            out.append(f"{tag}: 'validated' needs validation_source, an https link to the independent evaluation")
        if f.get("related_paper") and f["related_paper"] not in papers:
            out.append(f"{tag}: related_paper {f['related_paper']} has no paper page")
        text = _text(f.get("problem"), f.get("limitations"))
        if PLACEHOLDER.search(text):
            out.append(f"{tag}: placeholder text in problem or limitations")
        out += [f"{tag}: names an employer ({n})" for n in never_name if n.lower() in text.lower()]
    for slug, w in papers.items():
        if w.get("status") != "published":
            out.append(f"{slug}: only published papers get a page")
        if not str(w.get("url", "")).startswith("https://"):
            out.append(f"{slug}: a paper page needs an https source link")
        if not w.get("authors"):
            out.append(f"{slug}: authors missing")
        text = _text(w.get("abstract"))
        if PLACEHOLDER.search(text):
            out.append(f"{slug}: placeholder text in the abstract")
        out += [f"{slug}: names an employer ({n})" for n in never_name if n.lower() in text.lower()]
    return out


def gaps_of_framework(f: dict) -> list[str]:
    return [g for g, ok in (("problem statement", f.get("problem")), ("limitations", f.get("limitations"))) if not ok]


def gaps_of_paper(w: dict) -> list[str]:
    return [] if w.get("abstract") else ["abstract"]


def citation(w: dict) -> str:
    authors = w.get("authors") or []
    names = ", ".join(f"{a.split()[-1]}, {a.split()[0][0]}." for a in authors)
    return f"{names} ({w.get('year')}). {w['title']}. {w.get('venue')}. {w.get('url')}"


def select(p: dict, preview: bool) -> dict:
    """Pages to build: complete ones always; incomplete ones only in a preview build, with their gaps listed."""
    fw, pp, gaps = [], [], []
    for f in p.get("frameworks") or []:
        if not f.get("slug"):
            continue
        g = gaps_of_framework(f)
        gaps += [f"framework {f['short']}: {x}" for x in g]
        if not g or preview:
            fw.append(dict(f, gaps=g, validation_label=VALIDATION.get(f.get("validation"), "")))
    for w in p.get("publications") or []:
        if not (isinstance(w, dict) and w.get("slug")):
            continue
        g = gaps_of_paper(w)
        gaps += [f"paper {w['slug']}: {x}" for x in g]
        if not g or preview:
            pp.append(dict(w, gaps=g, citation=citation(w)))
    ready = {x["slug"] for x in fw + pp}
    for f in fw:
        f["paper_page"] = f.get("related_paper") if f.get("related_paper") in ready else None
    for w in pp:
        w["frameworks"] = [f for f in fw if f.get("related_paper") == w["slug"]]
    return {"frameworks": fw, "papers": pp, "gaps": gaps}
