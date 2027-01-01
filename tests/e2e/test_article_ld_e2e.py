"""Sentinel plan item 13: every built note page carries one valid schema.org Article block."""
import json
import re

import pytest


def test_every_note_page_has_one_article_block(site_dir):
    if not site_dir:
        pytest.skip("needs E2E_SITE_DIR")
    pages = sorted(site_dir.glob("expert-zone/20*/index.html")) + sorted(site_dir.glob("press/20*/index.html"))
    assert pages
    for f in pages:
        blocks = re.findall(r'<script type="application/ld\+json">(.*?)</script>', f.read_text(), re.S)
        assert len(blocks) == 1, f
        ld = json.loads(blocks[0])
        canon = re.search(r'<link rel="canonical" href="([^"]+)">', f.read_text()).group(1)
        assert ld["@type"] == "Article" and ld["headline"] and ld["url"] == canon
        assert re.fullmatch(r"\d{4}-\d\d-\d\d", ld["datePublished"])
