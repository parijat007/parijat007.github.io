# UX plan

Why: on 25 Dec 2026 the brief page broke (two CSS class collisions and a stale cached stylesheet) and the owner made
UX the top priority. This plan lists what to fix, for whom, and the check that proves each fix. Status changes only
in the PR that does the work, as in docs/SENTINEL_PLAN.md.

## Readers
- **SOC analyst at 06:00, on a phone or laptop:** wants what to act on, the deadline and what to hunt, in the first
  screen, then gets out.
- **Executive or press reader:** wants the one-paragraph picture, how much to trust it, and a clean read of
  longer pieces.

## Baseline (25 Dec 2026, local build of main, Chromium)
- axe-core 4: no violations on 11 key pages (home, today, watch, Expert Zone index and a note, press, archive, method,
  CVE index, trends, a brief). The gaps are layout, density and reading order, not basic accessibility.
- First ranked item on /today/ at 375px: 2,150px down (about 2.4 screens).
- /watch/ at 375px: 17,765px tall; filters fill most of the first screen; the Item column clips text mid-word.
- /cve/: 21,038px tall at 1288px, 413 links, no headings.
- Text under 13px: 154 elements on /watch/, 39 on /today/, 28 on a brief, 27 on /method/.
- Nav links about 22px tall, under the 24px target size of WCAG 2.2 (2.5.8).
- The AI Hulud note (1,443 words, 10 sections, 5,471px) has no table of contents; six share buttons come before
  "In simple words" on a phone.
- Briefs say who made them (models, second-model check) only in "Run details" at the bottom of the page.

## Rules for every item
- AGENTS.md wins: strict CSP (no inline script or style, no eval, no WebAssembly permission), facts only, banned words.
- Each item ships with a browser test that fails before the change, plus screenshots at 375, 1000 and 1288px in the PR.
- No new dependency for the site. No analytics or trackers, so changes are judged by tests and screenshots.

## Done (25 Dec 2026)
- Brief hero and home card rendered as overlapping boxes: class collisions fixed (#177).
- Header cut to seven links on one row (#178).
- Stylesheet and scripts fingerprinted so new HTML never meets an old cached copy (#179).

## Items
Status: Done, In review (PR open), Not started, Needs owner (a decision before code).

| # | Pri | Reader | Item | Check that proves it | Status | PR |
|---|---|---|---|---|---|---|
| 1 | P0 | SOC | /today/ on a phone: compact top item, then the bottom line and the ranked list; stats, pulse and 24 h strip move below the list (desktop layout unchanged) | first ranked item starts within 900px at 375px | Done | #181 |
| 2 | P0 | Exec | One line under every brief title: automated, AI-assisted, checked by a second model, not reviewed by a person, with a link to how it is made | the line appears above the first item on /today/ and each brief | Done | #181 |
| 3 | P0 | SOC | /watch/ on a phone: rows as cards with nothing clipped; filters folded into one "Filter" control | no cell clips text at 375px; filters under 200px tall when closed | Done | #182 |
| 4 | P0 | Both | Tap targets of at least 24px for nav, tags, share and filter buttons | no nav, share or filter control under 24px tall at 375px | Done | #182 |
| 5 | P0 | Both | Smallest text 13px | no visible text under 13px on the key pages | Done | #182 |
| 6 | P1 | Exec | Note pages: "In simple words" directly under the title, share buttons at the end, table of contents for notes with five or more sections (built at build time, no script) | AI Hulud note has a contents list and the simple-words box within the first screen at 375px | Done | #186 |
| 7 | P1 | SOC | Briefs: jump links (Act, Attend, Hunt) and a copy button on each Hunt line | jump links reach their sections; copy puts the Hunt line on the clipboard | Done | #187 |
| 8 | P1 | SOC | CVE index: the 60 most recently seen CVEs by default, the rest folded under "Older CVEs", and a search over all of them | /cve/ under 6,000px tall at 1288px; search finds an older CVE | Done | #188 |
| 9 | P1 | Both | Layout guard: a static check that no box-painting class is used on both block and inline elements, and a browser check at three widths that no painted box overlaps text (not stored screenshots: the data changes hourly and Chromium versions differ, so image diffs would fail for no reason) | both checks fail on the 25 Dec broken build and pass on main | Done | #183, #185 |
| 10 | P1 | Exec | Top-item summary: when the item's summary is under six words or only repeats the exploitation tag ("Active exploitation confirmed."), show its own "Do this" action instead | no hero summary under six words or equal to a tag text | In review | |
| 11 | P2 | Both | Search over titles, dates, CVE IDs and tags: a build-time JSON index and a small script (no Pagefind: it needs a WebAssembly CSP permission) | CSP tests pass unchanged; index listed in build.json; search finds a CVE by ID | Not started | |
| 12 | P2 | Exec | Home on a phone: what comes first (profile or today's top item) | owner decision | Needs owner | |
| 13 | P2 | SOC | Hunt queries (KQL/SPL) only from approved templates, never written freely by a model | owner decision | Needs owner | |
| 14 | P2 | SOC | Print stylesheet (`@media print`): briefs and notes print without the header, jump links, share and copy buttons, so a CVE or Hunt section can go into a ticket | a print-media render of a brief shows no nav, jump links or buttons and keeps every Hunt line | Not started | |
| 15 | P2 | Both | 44px tap targets for the most used phone controls (Hunt copy buttons, filter pills, drawer toggles), up from the 24px floor where spacing allows | those controls measure at least 44px at 375px; no new sideways scroll | Not started | |

## Not planned
- A second sticky triage bar: the header already sticks and takes two rows under 1200px; jump links (item 7) do
  the job without losing screen.
- Five-pillar navigation: merging Today with Watch and Expert Zone with Press would hide the line between reporting
  and opinion; seven links already fit on one row.
