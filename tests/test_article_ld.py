"""Sentinel plan item 13: schema.org Article data on note pages, from the note's own front matter."""
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "site"))
import build as B  # noqa: E402

P = {"name": "Owner Name", "brand": "Watchfloor", "site_url": "https://site.test"}
NOTE = {"title": "Flaw </script><script>alert(1)</script> " + "x" * 200, "summary": "Two  lines\nof summary.",
        "date": "2026-12-30", "tags": ["AI security"], "authorship": "model-drafted"}


def test_model_drafted_note_names_the_site_and_carries_the_page_facts():
    ld = json.loads(str(B.article_ld(NOTE, P, "expert-zone/x/", "og/note-x.png")))
    assert ld["@type"] == "Article" and len(ld["headline"]) == 110
    assert ld["author"] == {"@type": "Organization", "name": "Watchfloor"}      # matches the AI-drafted byline
    assert ld["description"] == "Two lines of summary."
    assert ld["datePublished"] == ld["dateModified"] == "2026-12-30"
    assert ld["url"] == ld["mainEntityOfPage"] == "https://site.test/expert-zone/x/"
    assert ld["image"] == "https://site.test/og/note-x.png" and ld["keywords"] == ["AI security"]


def test_owner_note_names_the_owner_and_an_update_sets_date_modified():
    ld = json.loads(str(B.article_ld({**NOTE, "authorship": "owner", "updated": "2027-01-01"}, P, "press/y/", "og/y.png")))
    assert ld["author"] == {"@type": "Person", "name": "Owner Name", "url": "https://site.test/"}
    assert ld["dateModified"] == "2027-01-01"


def test_no_closing_tag_can_end_the_script_element():
    assert "</" not in str(B.article_ld(NOTE, P, "expert-zone/x/", "og/note-x.png"))

