"""Site build: CVE numbers the fact check cut from stored briefs (22 and 25 Dec 2026)."""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def test_site_puts_back_cve_numbers_the_fact_check_cut():
    # 22 and 25 Dec 2026 briefs were stored with "(CVE-2026-" (U+2011 hyphens, number cut as "invented"). The site
    # completes the ID from the item's own identifiers, and only when exactly one CVE of that year is listed.
    sys.path.insert(0, str(ROOT / "site"))
    import build as B
    nb = "\u2011"
    assert B.complete_cves(f"CISA adds CatDV zero{nb}day to KEV (CVE{nb}2026{nb}", ["CVE-2026-156441"]) == \
        f"CISA adds CatDV zero{nb}day to KEV (CVE-2026-156441)"
    assert B.complete_cves(f"CVE{nb}2026{nb}: .NET Framework flaw", ["CVE-2026-142748"]) == "CVE-2026-142748: .NET Framework flaw"
    assert B.complete_cves("Two flaws (CVE-2026-", ["CVE-2026-1111", "CVE-2026-2222"]) == "Two flaws (CVE-2026-"   # no guess
    assert B.complete_cves("Fine (CVE-2026-1234)", ["CVE-2026-1234"]) == "Fine (CVE-2026-1234)"


def test_thin_summaries_are_recognised():
    # UX plan item 10: the 25 Dec top item's summary only repeated its "Exploited, confirmed" tag.
    sys.path.insert(0, str(ROOT / "site"))
    import build as B
    assert B.thin("Active exploitation confirmed.") and B.thin("Actively exploited in the wild") and B.thin("") and B.thin(None)
    assert not B.thin("Critical OpenJDK vulnerability allows remote code execution when processing Base64 input")
