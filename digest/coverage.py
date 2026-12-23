"""Evidence relevance and claim coverage for imported Press drafts (owner requirement, 7 Dec: sufficiency is more
than source length).

claim_coverage: every row of the draft's claim table is checked against the evidence it cites, not against the
whole package. Identifiers (CVE IDs, version numbers, percentages, CVSS-like scores, multi-digit numbers) must
appear in the cited items' text; a claim whose identifiers are only in another item cites the wrong evidence.
Content words give a weaker signal: a claim sharing under half of them with its cited text is reported as weakly
supported (advisory; paraphrase is allowed).

relevance: which evidence items the article actually uses (linked or cited by a claim), and how much of each item's
vocabulary the article shares. Unused items are reported (advisory).
"""
from __future__ import annotations

import re

IDENT = re.compile(r"CVE-\d{4}-\d{4,}|\b\d+(?:\.\d+){1,3}\b|\b\d+(?:\.\d+)?\s?%|\b\d{2,}\b", re.IGNORECASE)
WORD = re.compile(r"[a-z][a-z-]{3,}")
STOP = set("""that this with from were have been their there which would could should about into over under than
then them they these those such also only more most other some when where what while your will does each very much
many after before being both because between during against within without among across says said""".split())


def _norm(s: str) -> str:
    return " ".join(str(s).lower().replace("’", "'").split())


def idents(text: str) -> set[str]:
    return {m.group(0).lower().replace(" ", "") for m in IDENT.finditer(text)}


def words(text: str) -> set[str]:
    return {w for w in WORD.findall(_norm(text)) if w not in STOP}


def claim_coverage(rows: list[dict], records: list[dict]) -> list[dict]:
    """[{n, claim, cited, status: covered|weak|uncovered, missing, elsewhere, overlap}]"""
    by = {r["id"]: r for r in records}
    out = []
    for c in rows:
        cited = " ".join(str(by[e].get("text", "")) + " " + str(by[e].get("title", ""))
                         for e in c["evidence"] if e in by)
        have = idents(cited)
        missing = sorted(i for i in idents(c["claim"]) if i not in have)
        elsewhere = sorted({r["id"] for r in records if r["id"] not in c["evidence"]
                            and any(i in idents(str(r.get("text", "")) + " " + str(r.get("title", "")))
                                    for i in missing)})
        cw = words(c["claim"])
        ov = round(len(cw & words(cited)) / len(cw), 2) if cw else 1.0
        status = "uncovered" if missing else ("weak" if ov < 0.5 else "covered")
        out.append({"n": c["n"], "claim": c["claim"], "cited": c["evidence"], "status": status,
                    "missing": missing, "elsewhere": elsewhere, "overlap": ov})
    return out


def coverage_problems(cov: list[dict]) -> list[str]:
    """Hard: a claim whose identifiers its cited evidence does not contain."""
    out = []
    for c in cov:
        if c["status"] == "uncovered":
            where = f" (found in {', '.join(c['elsewhere'])}: cite that)" if c["elsewhere"] else ""
            out.append(f"claim {c['n']}: {', '.join(c['missing'])} not in its cited evidence "
                       f"{', '.join(c['cited'])}{where}")
    return out


def coverage_advisories(cov: list[dict], rel: list[dict]) -> list[str]:
    out = [f"claim {c['n']} shares only {int(c['overlap'] * 100)}% of its key words with "
           f"{', '.join(c['cited'])}: check that the source says this" for c in cov if c["status"] == "weak"]
    out += [f"{r['id']} ({r['title'][:60]}) is in the package but the article does not use it"
            for r in rel if not r["used"]]
    return out


def relevance(records: list[dict], article: str, rows: list[dict]) -> list[dict]:
    linked = {u for u in re.findall(r"\]\((https?://[^)\s]+)\)", article)}
    cited = {e for c in rows for e in c["evidence"]}
    aw = words(article)
    out = []
    for r in records:
        rw = words(str(r.get("text", "")) + " " + str(r.get("title", "")))
        out.append({"id": r["id"], "title": str(r.get("title") or ""), "used": r["url"] in linked or r["id"] in cited,
                    "shared_vocabulary": round(len(rw & aw) / len(rw), 2) if rw else 0.0})
    return out
