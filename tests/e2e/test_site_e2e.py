"""Browser and link tests for theparijat.com. See conftest.py for how to run them."""
from __future__ import annotations

import json
import re
import xml.etree.ElementTree as ET
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import urljoin, urlparse

import pytest

KEY_PAGES = ["/", "/today/", "/watch/", "/expert-zone/", "/press/", "/research/", "/archive/", "/method/", "/trends/", "/cve/", "/feeds/",
             "/status/", "/security/", "/corrections/"]


def sitemap_paths(site_dir: Path) -> list[str]:
    ns = {"s": "http://www.sitemaps.org/schemas/sitemap/0.9"}
    locs = [e.text for e in ET.parse(site_dir / "sitemap.xml").getroot().findall("s:url/s:loc", ns)]
    return sorted({urlparse(u).path or "/" for u in locs})


class Links(HTMLParser):
    def __init__(self):
        super().__init__()
        self.refs = []

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        for k in ("href", "src"):
            if a.get(k) and not (tag == "link" and a.get("rel") in ("canonical", "alternate") and k == "href"):
                self.refs.append(a[k])


def _resolve(site_dir: Path, page: Path, ref: str) -> Path | None:
    """The file an internal link points at, or None for external/anchor/mailto links."""
    u = urlparse(ref)
    if u.scheme in ("http", "https", "mailto", "tel", "data") or ref.startswith(("#", "//")):
        return None
    rel = page.parent.relative_to(site_dir).as_posix()
    target = urljoin(f"/{rel}/" if rel != "." else "/", u.path)
    f = site_dir / target.lstrip("/")
    return f / "index.html" if target.endswith("/") else f


# ---------- static: every page, every link, every feed ----------

def test_every_internal_link_resolves(site_dir):
    if not site_dir:
        pytest.skip("needs E2E_SITE_DIR")
    broken = []
    for page in site_dir.rglob("*.html"):
        p = Links()
        p.feed(page.read_text(errors="replace"))
        for ref in p.refs:
            f = _resolve(site_dir, page, ref)
            if f is not None and not f.exists():
                broken.append(f"{page.relative_to(site_dir)} -> {ref}")
    assert not broken, "broken internal links:\n" + "\n".join(sorted(set(broken))[:40])


def test_glossary_links_match_where_this_appears(site_dir):
    """Sentinel item 11, whatever the data: every term link in a note goes to a glossary page that lists that note,
    and the glossary index lists every term page."""
    if not site_dir:
        pytest.skip("needs E2E_SITE_DIR")
    g = site_dir / "glossary"
    if not (g / "index.html").exists():
        pytest.skip("no glossary terms in this build")
    index = (g / "index.html").read_text()
    for term in (d for d in g.iterdir() if d.is_dir()):
        assert f'href="../glossary/{term.name}/"' in index, term.name
    for page in list((site_dir / "expert-zone").glob("*/index.html")) + list((site_dir / "press").glob("*/index.html")):
        slug = page.parent.name
        for term in set(re.findall(r'class="gloss" href="\.\./\.\./glossary/([a-z0-9-]+)/"', page.read_text())):
            tp = g / term / "index.html"
            assert tp.exists(), f"{slug} -> {term}"
            assert f"/{slug}/" in tp.read_text(), f"{term} page does not list {slug}"


def test_method_page_opens_with_why_trust_it_and_its_limits(site_dir):
    if not site_dir:
        pytest.skip("needs E2E_SITE_DIR")
    page = (site_dir / "method" / "index.html").read_text()
    trust = page[page.index('id="trust"'):page.index("Which sources, and why they are trusted")]
    assert 'href="../security/"' in trust and 'href="../corrections/"' in trust
    assert "no person reviews them" in trust and "registered sources" in trust
    assert "style=" not in trust and "<script" not in trust
    briefs = sorted((site_dir / "brief").glob("*/index.html"))
    if briefs:                                          # every brief's run details link to it
        assert all('method/#trust"' in b.read_text() for b in briefs if 'id="run"' in b.read_text())


def test_sitemap_feeds_and_api_are_valid(site_dir):
    if not site_dir:
        pytest.skip("needs E2E_SITE_DIR")
    paths = sitemap_paths(site_dir)
    assert len(paths) > 20
    missing = [p for p in paths if not (site_dir / p.lstrip("/") / "index.html").exists() and not (site_dir / p.lstrip("/")).is_file()]
    assert not missing, f"sitemap lists pages that were not built: {missing[:10]}"
    for f in [site_dir / "feed.xml", *(site_dir / "feeds").glob("*.xml")]:
        ET.parse(f)                                            # RSS parses
    for f in (site_dir / "api").rglob("*.json"):
        json.loads(f.read_text())
    json.loads((site_dir / "build.json").read_text())


# ---------- browser: every page loads clean ----------

def test_every_page_loads_without_errors(site_dir, base_url, page_with_checks):
    if not site_dir:
        pytest.skip("needs E2E_SITE_DIR")
    page, failures = page_with_checks, []
    for path in sitemap_paths(site_dir):
        page.problems.clear()
        resp = page.goto(base_url + path, wait_until="load")
        problems = list(page.problems) + page.evaluate("window.__problems || []")
        if not resp or resp.status != 200:
            problems.append(f"status {resp.status if resp else 'none'}")
        if not page.title().strip():
            problems.append("empty <title>")
        if page.locator("h1").count() != 1:
            problems.append(f"{page.locator('h1').count()} h1 elements")
        if page.locator("html[lang]").count() != 1:
            problems.append("no lang on <html>")
        if (n := page.locator("img:not([alt])").count()):
            problems.append(f"{n} images without alt text")
        if problems:
            failures.append(f"{path}: " + "; ".join(problems))
    assert not failures, "\n".join(failures[:30])


@pytest.mark.live
@pytest.mark.parametrize("path", KEY_PAGES)
def test_key_pages_live_and_clean(base_url, page_with_checks, path):
    page = page_with_checks
    resp = page.goto(base_url + path, wait_until="load")
    assert resp and resp.status == 200, f"{path}: status {resp.status if resp else None}"
    problems = list(page.problems) + page.evaluate("window.__problems || []")
    assert not problems, f"{path}: {problems}"
    assert page.locator("nav a").count() >= 5


@pytest.mark.live
@pytest.mark.parametrize("path", ["/", "/watch/", "/today/", "/trends/", "/cve/"])
def test_no_sideways_scroll_on_a_phone(browser, base_url, path):
    ctx = browser.new_context(viewport={"width": 375, "height": 812}, is_mobile=True)
    page = ctx.new_page()
    page.goto(base_url + path, wait_until="load")
    # The page itself must not scroll sideways; content inside its own scroll box (nav, wide tables) may.
    over = page.evaluate("""() => {
      const de = document.documentElement;
      if (de.scrollWidth <= de.clientWidth + 1) return [];
      const boxed = el => { for (let p = el.parentElement; p; p = p.parentElement) {
        if (['auto', 'scroll', 'hidden'].includes(getComputedStyle(p).overflowX)) return true; } return false; };
      return [...document.querySelectorAll('body *')].filter(el =>
        el.getBoundingClientRect().right > de.clientWidth + 1 && !boxed(el)).slice(0, 5)
        .map(el => {   // a CSS-like path with classes and the overflow, so the culprit rule is easy to find
          const name = e => e.tagName.toLowerCase() + (typeof e.className === 'string' && e.className.trim()
            ? '.' + e.className.trim().split(/\s+/).join('.') : '');
          const path = [];
          for (let e = el; e && e !== document.body && path.length < 4; e = e.parentElement) path.unshift(name(e));
          const r = el.getBoundingClientRect();
          return `${path.join(' > ')} (right edge ${Math.round(r.right)}px, width ${Math.round(r.width)}px)`;
        });
    }""")
    ctx.close()
    assert not over, f"{path} scrolls sideways on a 375px screen because of: {over}"


# ---------- browser: features work ----------

@pytest.mark.live
def test_watch_filters_and_live_times(base_url, page_with_checks):
    page = page_with_checks
    page.goto(base_url + "/watch/", wait_until="load")
    rows = page.locator("table.watch tbody tr")
    assert rows.count() > 0
    page.click(".filters button[data-f='KEV']")
    kinds = page.eval_on_selector_all("table.watch tbody tr:not([hidden])", "rs => rs.map(r => r.dataset.kind)")
    assert kinds and set(kinds) == {"KEV"}
    assert page.get_attribute(".filters button[data-f='KEV']", "aria-pressed") == "true"
    page.click(".filters button[data-f='all']")
    assert page.locator("table.watch tbody tr:not([hidden])").count() == rows.count()
    agos = page.eval_on_selector_all("time[data-ago]", "ts => ts.map(t => t.textContent)")
    assert agos and all(re.search(r"ago|just now", a) for a in agos), agos[:5]


@pytest.mark.live
def test_cve_anatomy_and_trends_render(base_url, page_with_checks):
    page = page_with_checks
    page.goto(base_url + "/cve/", wait_until="load")
    first = page.locator("table.watch tbody tr a.id").first
    href = first.get_attribute("href")
    page.goto(urljoin(base_url + "/cve/", href), wait_until="load")
    assert page.locator("h1").inner_text().strip()
    page.goto(base_url + "/trends/", wait_until="load")
    # The first month can be the new month-to-date with no KEVs yet (1 Dec), so open the first one with a count.
    months = page.locator(".trend-months li")
    href = next(months.nth(i).locator("a").get_attribute("href") for i in range(months.count())
                if int(months.nth(i).locator(".bar-n").inner_text()) > 0)
    page.goto(urljoin(base_url + "/trends/", href), wait_until="load")
    assert page.locator(".bars li").count() > 0 and page.locator("table.watch tbody tr").count() > 0


@pytest.mark.live
def test_note_share_and_comments(base_url, page_with_checks):
    page = page_with_checks
    page.goto(base_url + "/expert-zone/", wait_until="load")
    page.goto(urljoin(base_url + "/expert-zone/", page.locator("main a[href*='expert-zone/2']").first.get_attribute("href")),
              wait_until="load")
    assert "/expert-zone/" in page.url and page.locator(".series-label").count() >= 1
    assert page.locator(".share a").count() >= 2
    btn = page.locator("button[data-comments]")
    if btn.count():                                  # comments configured: nothing from giscus until clicked
        assert not [s for s in page.eval_on_selector_all("script", "ss => ss.map(s => s.src)") if "giscus" in s]
    assert not (page.problems + page.evaluate("window.__problems || []"))


@pytest.mark.live
def test_old_note_url_lands_on_the_new_page(base_url, page_with_checks):
    """v4.6-4: notes moved from /notes/ to /expert-zone/; an old link must still reach the same note."""
    page = page_with_checks
    page.goto(base_url + "/expert-zone/", wait_until="load")
    href = page.locator("main a[href*='expert-zone/2']").first.get_attribute("href")
    slug = href.rstrip("/").rsplit("/", 1)[-1]
    page.goto(base_url + f"/notes/{slug}/", wait_until="load")
    page.wait_for_url(f"**/expert-zone/{slug}/")
    assert page.locator("h1").count() == 1 and page.locator(".series-label").count() >= 1
    page.goto(base_url + "/notes/", wait_until="load")
    page.wait_for_url("**/expert-zone/")
    assert not (page.problems + page.evaluate("window.__problems || []"))


def test_old_note_urls_are_redirect_stubs_not_in_sitemap(site_dir):
    if not site_dir:
        pytest.skip("needs E2E_SITE_DIR")
    stubs = list((site_dir / "notes").rglob("index.html"))
    assert stubs, "no redirect pages under /notes/"
    for f in stubs:
        html = f.read_text()
        assert 'http-equiv="refresh"' in html and 'rel="canonical"' in html and "expert-zone/" in html
        assert "<script" not in html and "style=" not in html and "<style" not in html
    assert not [p for p in sitemap_paths(site_dir) if p.startswith("/notes/")]


@pytest.mark.live
def test_hidden_files_are_published(browser, base_url):
    """Dot-folders must ship: security.txt (RFC 9116) is the reporting contact, and the integrity check
    compares it with the signed build."""
    page = browser.new_page()
    resp = page.goto(base_url + "/.well-known/security.txt")
    body = page.inner_text("body") if resp else ""
    page.close()
    assert resp and resp.status == 200 and body.startswith("Contact:"), f"security.txt not served: {resp and resp.status}"


@pytest.mark.live
def test_watch_affected_icons_and_filter(base_url, page_with_checks):
    page = page_with_checks
    page.goto(base_url + "/watch/", wait_until="load")
    assert page.locator("table.watch tbody tr .affected svg use").count() > 0
    opts = page.eval_on_selector_all("select[data-cat] option", "os => os.map(o => o.value).filter(Boolean)")
    assert opts
    page.select_option("select[data-cat]", opts[0])
    cats = page.eval_on_selector_all("table.watch tbody tr:not([hidden])", "rs => rs.map(r => r.dataset.cats)")
    assert cats and all(opts[0] in c.split() for c in cats)
    page.select_option("select[data-cat]", "")
    assert page.locator("table.watch tbody tr:not([hidden])").count() == page.locator("table.watch tbody tr").count()


@pytest.mark.live
def test_priority_bottom_line_and_ticket(base_url, page_with_checks):
    page = page_with_checks
    page.goto(base_url + "/watch/", wait_until="load")
    levels = set(page.eval_on_selector_all("table.watch tbody tr", "rs => rs.map(r => r.dataset.prio)"))
    assert levels and levels <= {"act", "attend", "track"}
    page.select_option("select[data-prio]", "act")
    shown = page.eval_on_selector_all("table.watch tbody tr:not([hidden])", "rs => rs.map(r => r.dataset.prio)")
    assert all(p == "act" for p in shown)
    page.goto(base_url + "/archive/", wait_until="load")
    page.goto(urljoin(base_url + "/archive/", page.locator("a[href*='brief/']").first.get_attribute("href")), wait_until="load")
    assert page.locator(".bottomline li").count() == 3


def test_my_stack_marks_rows_and_entries(base_url, page_with_checks):
    page = page_with_checks
    page.goto(base_url + "/watch/", wait_until="load")
    assert page.is_disabled("button[data-f='mine']")
    # The first row's category may be "other", which "My stack" rightly cannot select (1 Dec): pick the first
    # category that has a checkbox, so the test never depends on today's data.
    cat = page.evaluate("""() => {
        const boxes = new Set([...document.querySelectorAll('[data-ms-cat]')].map(b => b.value));
        for (const r of document.querySelectorAll('table.watch tbody tr'))
            for (const c of (r.dataset.cats || '').split(' ')) if (boxes.has(c)) return c;
        return null; }""")
    if cat is None:
        pytest.skip("no watch row in a selectable category today")
    page.click("[data-mystack] summary")
    page.check(f"[data-ms-cat][value='{cat}']")
    page.click("[data-ms-save]")
    assert page.locator("table.watch tbody tr.mine").count() > 0
    page.click("button[data-f='mine']")
    assert page.locator("table.watch tbody tr:not([hidden])").count() == page.locator("table.watch tbody tr.mine").count()
    page.click("[data-ms-clear]")
    assert page.locator("table.watch tbody tr.mine").count() == 0


def test_category_and_act_feeds_are_valid(site_dir):
    if not site_dir:
        pytest.skip("needs E2E_SITE_DIR")
    for f in ["act-now.xml", "affects-os.xml", "affects-network.xml"]:
        root = ET.parse(site_dir / "feeds" / f).getroot()
        assert root.tag == "rss" and root.find("channel/title").text


@pytest.mark.live
@pytest.mark.parametrize("width", [390, 1280])
def test_header_never_covers_the_page_title(browser, base_url, width):
    page = browser.new_page(viewport={"width": width, "height": 900})
    try:
        for path in ["/", "/today/", "/watch/", "/trends/"]:
            page.goto(base_url + path, wait_until="load")
            bar = page.eval_on_selector(".bar", "e => e.getBoundingClientRect().bottom")
            nav = page.eval_on_selector(".nav", "e => e.getBoundingClientRect().bottom")
            h1 = page.eval_on_selector("main h1", "e => e.getBoundingClientRect().top")
            assert bar >= nav - 1, (path, width, bar, nav)
            assert h1 >= bar, (path, width, h1, bar)
    finally:
        page.close()


@pytest.mark.live
@pytest.mark.parametrize("width", [1288, 1000, 375])
def test_brief_hero_and_header_layout(browser, base_url, width):
    """25 Dec 2026: the note box class .plain also styled every a.plain link and the home card class .live also
    styled the hero rail, so the brief headline sat in overlapping boxes behind a 46px rail; the nav wrapped."""
    ctx = browser.new_context(viewport={"width": width, "height": 900})
    page = ctx.new_page()
    page.goto(base_url + "/today/", wait_until="load")
    if page.locator(".hero").count():
        rail = page.eval_on_selector(".hero .rail", "e => e.getBoundingClientRect().width")
        link = page.eval_on_selector("#top-h a", "e => [getComputedStyle(e).paddingLeft, getComputedStyle(e).backgroundColor]")
        assert rail <= 8 and link == ["0px", "rgba(0, 0, 0, 0)"], (rail, link)
    nav = page.eval_on_selector_all(".nav a", "as => as.map(a => Math.round(a.getBoundingClientRect().top))")
    assert len(set(nav)) == 1, f"nav links on {len(set(nav))} rows at {width}px"
    first = page.eval_on_selector(".nav a", "a => a.getBoundingClientRect().left")
    assert first >= 0, "first nav link scrolled out of reach"
    page.goto(base_url + "/", wait_until="load")
    bg = page.eval_on_selector_all("a.plain", "as => as.map(a => getComputedStyle(a).backgroundColor)")
    assert set(bg) <= {"rgba(0, 0, 0, 0)"}, "a.plain links styled as boxes on the home page"
    ctx.close()


@pytest.mark.live
def test_header_has_seven_links_and_moved_pages_stay_reachable(base_url, page_with_checks):
    """25 Dec 2026: Research and Featured in moved under Profile, KEV trends under Archive; all in the footer."""
    page = page_with_checks
    page.goto(base_url + "/trends/", wait_until="load")
    assert page.locator(".nav a").count() == 7
    assert page.locator(".nav a[aria-current='page']").inner_text() == "Archive"
    footer = page.eval_on_selector_all("footer a", "as => as.map(a => a.getAttribute('href'))")
    assert any(h.endswith("research/") for h in footer) and any(h.endswith("trends/") for h in footer)
    page.goto(base_url + "/research/", wait_until="load")
    assert page.locator(".nav a[aria-current='page']").inner_text() == "Profile"
    page.goto(base_url + "/archive/", wait_until="load")
    assert page.locator("main a[href$='trends/']").count() >= 1


def test_styles_and_scripts_carry_a_content_fingerprint(site_dir):
    """25 Dec 2026: browsers kept the old style.css (GitHub Pages caches 10 minutes) under new HTML, so the brief
    headline still rendered as overlapping boxes after the fix deployed. Every link must name its file's content."""
    if not site_dir:
        pytest.skip("needs E2E_SITE_DIR")
    import hashlib
    bad = []
    for page in [site_dir / "index.html", site_dir / "today" / "index.html", site_dir / "watch" / "index.html"]:
        for name, v in re.findall(r'static/([a-z_]+\.(?:css|js))(?:\?v=([0-9a-f]+))?"', page.read_text()):
            want = hashlib.sha256((site_dir / "static" / name).read_bytes()).hexdigest()[:10]
            if v != want:
                bad.append(f"{page.relative_to(site_dir)}: {name} v={v or 'none'}")
    assert not bad, bad


@pytest.mark.layout
@pytest.mark.live
def test_today_on_a_phone_puts_the_ranked_list_first_and_every_brief_says_how_it_was_made(browser, base_url):
    """UX plan items 1 and 2 (25 Dec 2026): on a phone the first ranked item sat 2,150px down, under the stats and the
    24-hour strip; how a brief was made was only in Run details at the bottom."""
    ctx = browser.new_context(viewport={"width": 375, "height": 812}, is_mobile=True)
    page = ctx.new_page()
    page.goto(base_url + "/today/", wait_until="load")
    if page.locator("ol.entries > li").count():
        top = lambda sel: page.eval_on_selector(sel, "e => e.getBoundingClientRect().top + scrollY")  # noqa: E731
        first = top("ol.entries > li")
        assert first < top(".today > .side") and first < top(".strip"), "ranked list is not before stats and strip"
        assert first <= 812 * 1.25, f"first ranked item {first:.0f}px down on a phone"
        assert top(".hero .madeby") < first
    ctx.close()
    page = browser.new_page()
    for path in ("/today/", "/archive/"):
        page.goto(base_url + path, wait_until="load")
    page.goto(urljoin(base_url + "/archive/", page.locator("ul.archive a").first.get_attribute("href")), wait_until="load")
    made = page.locator(".page-head .madeby")
    assert made.count() == 1 and "No person reviews it" in made.inner_text()
    assert page.locator(made.locator("a").get_attribute("href")).count() == 1      # #run exists
    page.close()


@pytest.mark.live
def test_watch_on_a_phone_folds_filters_and_clips_nothing(browser, base_url):
    """UX plan item 3: the filters filled the first screen and the Item column cut text mid-word."""
    ctx = browser.new_context(viewport={"width": 375, "height": 812}, is_mobile=True)
    page = ctx.new_page()
    page.goto(base_url + "/watch/", wait_until="load")
    box = page.locator("details.filter-box")
    assert box.get_attribute("open") is None and box.bounding_box()["height"] < 200
    page.click("details.filter-box > summary")
    page.click(".filters button[data-f='KEV']")
    kinds = page.eval_on_selector_all("table.watch tbody tr:not([hidden])", "rs => rs.map(r => r.dataset.kind)")
    assert set(kinds) <= {"KEV"}
    clipped = page.eval_on_selector_all("table.cards td", "ts => ts.filter(t => t.offsetParent && t.scrollWidth > t.clientWidth + 1).length")
    assert clipped == 0, f"{clipped} watch cells clip their text at 375px"
    ctx.close()


@pytest.mark.live
@pytest.mark.parametrize("path", ["/", "/today/", "/watch/", "/cve/", "/method/"])
def test_tap_targets_and_text_size_on_a_phone(browser, base_url, path):
    """UX plan items 4 and 5: nav links were about 22px tall; text went down to 11-12px."""
    ctx = browser.new_context(viewport={"width": 375, "height": 812}, is_mobile=True)
    page = ctx.new_page()
    page.goto(base_url + path, wait_until="load")
    page.evaluate("document.querySelectorAll('details').forEach(d => d.open = true)")
    short = page.eval_on_selector_all(".nav a, .filters button, .share-btn, .filter-box > summary",
                                      "es => es.filter(e => e.offsetParent && e.getBoundingClientRect().height < 24).map(e => e.textContent.trim())")
    assert not short, f"tap targets under 24px on {path}: {short[:5]}"
    small = page.evaluate("""() => [...document.querySelectorAll('main *')].filter(e =>
        [...e.childNodes].some(n => n.nodeType === 3 && n.textContent.trim()) && e.getClientRects().length
        && parseFloat(getComputedStyle(e).fontSize) < 12.9).map(e => e.tagName + '.' + e.className).slice(0, 5)""")
    assert not small, f"text under 13px on {path}: {small}"
    ctx.close()


COVERED_JS = """() => {
  // Painted boxes that overlap text they should not: (1) a background with no text of its own (a rail, a bar) over
  // text, (2) a line of an inline element with a background (a padded link) over another line's text.
  const H = innerHeight * 3, out = [];
  const shown = el => el.checkVisibility({ contentVisibilityAuto: true, visibilityProperty: true, opacityProperty: true });
  const lines = [];
  const walker = document.createTreeWalker(document.querySelector('main'), NodeFilter.SHOW_TEXT);
  for (let n = walker.nextNode(); n; n = walker.nextNode()) {
    if (!n.textContent.trim() || !shown(n.parentElement)) continue;
    const r = document.createRange(); r.selectNodeContents(n);
    for (const b of r.getClientRects()) if (b.width > 4 && b.top < H) lines.push({ n, b });
  }
  const painted = el => { const c = getComputedStyle(el).backgroundColor; const m = c.match(/[\d.]+/g);
    return m && (m.length < 4 || +m[3] > 0.05); };
  for (const el of document.querySelectorAll('main *')) {
    if (out.length > 4 || !shown(el) || !painted(el)) continue;
    const inline = getComputedStyle(el).display === 'inline';
    if (!inline && el.textContent.trim()) continue;            // a panel behind its own text is normal
    const frags = inline ? [...el.getClientRects()] : [el.getBoundingClientRect()];
    for (const f of frags) for (const { n, b } of lines) {
      const own = el.contains(n);
      if (own && (!inline || f.top <= b.top + 1)) continue;     // own text, or own earlier line under a later one
      const h = Math.min(f.bottom, b.bottom) - Math.max(f.top, b.top), w = Math.min(f.right, b.right) - Math.max(f.left, b.left);
      if (h > b.height * 0.25 && w > 4) { out.push(`"${n.textContent.trim().slice(0, 30)}" under ${el.tagName.toLowerCase()}.${el.className}`); break; }
    }
  }
  return out;
}"""


@pytest.mark.live
@pytest.mark.parametrize("width", [375, 1000, 1288])
@pytest.mark.parametrize("path", ["/", "/today/", "/watch/", "/expert-zone/", "/archive/"])
def test_no_box_covers_text(browser, base_url, path, width):
    """UX plan item 9: a box painted over text fails here (25 Dec 2026: a 46px rail covered the hero text)."""
    ctx = browser.new_context(viewport={"width": width, "height": 900})
    page = ctx.new_page()
    page.goto(base_url + path, wait_until="load")
    covered = page.evaluate(COVERED_JS)
    ctx.close()
    assert not covered, f"text covered on {path} at {width}px: {covered[:5]}"


def test_no_page_shows_a_cut_cve_id(site_dir):
    """25 Dec 2026: every CVE headline in the brief ended "(CVE-2026-" and all layout tests passed. A page that
    shows a CVE ID without its number now stops the deploy."""
    if not site_dir:
        pytest.skip("needs E2E_SITE_DIR")
    cut = re.compile(r"CVE[-\u2010\u2011]\d{4}[-\u2010\u2011](?![\dX])")
    bad = []
    pages = [site_dir / "index.html", site_dir / "today" / "index.html", site_dir / "archive" / "index.html",
             *site_dir.glob("brief/*/index.html")]
    for page in pages:
        text = re.sub(r"<[^>]+>", " ", page.read_text(errors="replace"))
        bad += [f"{page.relative_to(site_dir)}: ...{text[max(0, m.start() - 40):m.end() + 5]!r}" for m in cut.finditer(text)]
    assert not bad, "CVE ids without their number:\n" + "\n".join(bad[:10])


@pytest.mark.layout
@pytest.mark.live
def test_note_pages_put_simple_words_first_with_contents_and_share_at_the_end(browser, base_url):
    """UX plan item 6: on a phone six share buttons came before "In simple words"; long notes had no contents."""
    ctx = browser.new_context(viewport={"width": 375, "height": 812}, is_mobile=True)
    page = ctx.new_page()
    page.goto(base_url + "/expert-zone/", wait_until="load")
    hrefs = page.eval_on_selector_all("main a[href*='expert-zone/2']", "as => [...new Set(as.map(a => a.href))]")
    checked = 0
    for href in hrefs:
        page.goto(href, wait_until="load")
        if page.locator("section.simple").count():
            top = page.eval_on_selector("section.simple", "e => e.getBoundingClientRect().top + scrollY")
            assert top < 812, f"{href}: In simple words starts {top:.0f}px down"
            checked += 1
        share = page.locator(".share")
        if share.count():
            assert page.evaluate("""() => { const s = document.querySelector('.share'), h = document.querySelector('.note-body');
                return !!(h.compareDocumentPosition(s) & Node.DOCUMENT_POSITION_FOLLOWING); }"""), f"{href}: share before the body"
        if page.locator("nav.toc").count():
            targets = page.eval_on_selector_all("nav.toc a", "as => as.map(a => a.getAttribute('href'))")
            missing = [t for t in targets if not page.locator(t).count()]
            assert len(targets) >= 5 and not missing, (href, missing)
            checked += 1
    assert checked, "no note with a simple-words box or a contents list was found"
    ctx.close()


@pytest.mark.live
def test_brief_jump_links_open_their_target_and_hunt_lines_copy(browser, base_url):
    """UX plan item 7: jump links to Act, Attend, Hunt and all items; a copy button on each Hunt line."""
    ctx = browser.new_context(viewport={"width": 1288, "height": 900}, permissions=["clipboard-read", "clipboard-write"])
    page = ctx.new_page()
    page.goto(base_url + "/archive/", wait_until="load")
    page.goto(urljoin(base_url + "/archive/", page.locator("ul.archive a").first.get_attribute("href")), wait_until="load")
    if not page.locator("ol.entries > li").count():
        pytest.skip("quiet day: no items")
    jumps = page.eval_on_selector_all(".jumps a", "as => as.map(a => a.getAttribute('href'))")
    assert "#items" in jumps and all(page.locator(h).count() == 1 for h in jumps), jumps
    if "#bl-hunt" in jumps:
        page.click(".jumps a[href='#bl-hunt']")
        page.locator(".hunt-leads[open]").wait_for(timeout=3000)
    first = next((h for h in jumps if h.startswith("#item-")), None)
    if first:
        page.click(f".jumps a[href='{first}']")
        page.locator(f"{first} details[open]").wait_for(timeout=3000)
        top = page.eval_on_selector(first, "e => e.getBoundingClientRect().top")
        head = page.eval_on_selector(".bar", "e => e.getBoundingClientRect().bottom")
        assert top >= head - 1, f"jump target {first} hidden under the sticky header ({top:.0f}px < {head:.0f}px)"
    line = page.locator("ol.entries .huntline").first
    if line.count():
        page.evaluate("document.querySelectorAll('ol.entries details').forEach(d => d.open = true)")
        line.locator("[data-copy-line]").click()
        want = line.locator(".hunt-text").inner_text().strip()
        assert page.evaluate("navigator.clipboard.readText()") == want
        assert line.locator(".copied").inner_text() == "Copied."
    ctx.close()


@pytest.mark.live
def test_cve_index_is_short_and_finds_older_cves(browser, base_url):
    """UX plan item 8: /cve/ was 21,000px tall with every tracked CVE in one table."""
    page = browser.new_page(viewport={"width": 1288, "height": 900})
    page.goto(base_url + "/cve/", wait_until="load")
    height = page.evaluate("document.documentElement.scrollHeight")
    assert height < 6000, f"/cve/ is {height}px tall"
    older = page.locator("details.cve-older tbody tr a.id")
    if older.count():
        cve = older.first.text_content().strip()      # inner_text is empty inside a closed <details>
        page.fill("[data-cve-q]", cve.lower())
        assert page.eval_on_selector("details.cve-older", "d => d.open")
        visible = page.eval_on_selector_all("table.cards tbody tr:not([hidden]) a.id", "as => as.map(a => a.textContent.trim())")
        assert cve in visible and page.locator("[data-cve-count]").inner_text().endswith(("match", "matches"))
    page.close()


@pytest.mark.live
def test_top_item_summary_says_more_than_its_tags(base_url, page_with_checks):
    """UX plan item 10: the hero showed "Active exploitation confirmed." next to the "Exploited, confirmed" tag."""
    page = page_with_checks
    page.goto(base_url + "/today/", wait_until="load")
    if not page.locator(".hero .summary").count():
        return
    summary = page.locator(".hero .summary").inner_text().strip()
    words = re.findall(r"[a-z0-9]+", summary.lower())
    assert len(words) >= 6, f"hero summary too thin: {summary!r}"
    tags = {t.strip().lower() for t in page.eval_on_selector_all(".hero .tags li", "ls => ls.map(l => l.textContent)")}
    assert summary.lower().rstrip(".") not in tags
