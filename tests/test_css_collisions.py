"""UX plan item 9: one class name, two meanings (25 Dec 2026).

The Expert Zone box class .plain (a block with padding, background and border) was also the link utility a.plain,
and the home card class .live was also a modifier on the hero rail span. Every a.plain link and the rail took the
box styles, and the brief headline rendered as overlapping boxes. This test fails when a class that paints a box
(background, padding, border or shadow) on its own is used both on block elements and on inline elements.
"""
import re
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
INLINE = {"a", "span", "button", "li", "b", "strong", "em", "code", "time", "label", "summary", "small", "abbr", "img"}
BOX = re.compile(r"\b(?:background(?:-color)?|padding(?:-[a-z]+)?|border(?:-[a-z]+)?|box-shadow)\s*:", re.I)


def box_classes(css: str) -> dict[str, list[str]]:
    """Classes that paint a box when they are the subject of a rule with no tag in front of them."""
    css = re.sub(r"/\*.*?\*/", "", css, flags=re.S)
    out = defaultdict(list)
    for sel, body in re.findall(r"([^{}]+)\{([^{}]*)\}", css):
        if not BOX.search(body):
            continue
        for s in (x.strip() for x in sel.split(",")):
            if not s or s.startswith("@"):
                continue
            subject = re.sub(r":{1,2}[\w-]+(\([^)]*\))?", "", re.split(r"[\s>+~]+", s)[-1])
            if re.match(r"^[a-z]", subject):          # tag-qualified (a.plain): scoped on purpose
                continue
            for c in re.findall(r"\.([\w-]+)", subject):
                out[c].append(s)
    return out


def class_tags(templates: Path) -> dict[str, set[str]]:
    uses = defaultdict(set)
    for t in templates.glob("*.html"):
        for tag, cls in re.findall(r"<(\w+)\b[^>]*?\sclass=\"([^\"]*)\"", t.read_text()):
            for c in re.sub(r"\{\{.*?\}\}|\{%.*?%\}", " ", cls).split():
                uses[c].add(tag)
    return uses


def collisions(css: str, templates: Path) -> list[str]:
    uses = class_tags(templates)
    bad = []
    for c, rules in sorted(box_classes(css).items()):
        tags = uses.get(c, set())
        if tags & INLINE and tags - INLINE:
            bad.append(f".{c} paints a box ({rules[0]}) and is used on {sorted(tags)}")
    return bad


def test_no_box_class_is_used_on_both_block_and_inline_elements():
    assert not collisions((ROOT / "site/static/style.css").read_text(), ROOT / "site/templates")


def test_the_25_december_collisions_are_caught(tmp_path):
    (tmp_path / "a.html").write_text('<section class="plain"></section><a class="plain" href="#">x</a>'
                                     '<aside class="live"></aside><span class="rail live"></span>')
    css = ".plain { padding: 1rem; } .live { background: #000; } a.plain { text-decoration: none; }"
    assert [b.split(" ")[0] for b in collisions(css, tmp_path)] == [".live", ".plain"]
