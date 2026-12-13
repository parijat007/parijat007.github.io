# Weekly Press with ChatGPT (manual desk)

ChatGPT writes the weekly Press column; Watchfloor prepares the evidence, verifies the exact text, keeps editorial
memory, asks for your approval and publishes. You carry two files each way; nothing automates ChatGPT.

Before the first run, in ChatGPT: Settings → Data controls → turn off "Improve the model for everyone". A ChatGPT
Project named "Watchfloor Press" keeps the weekly chats together (the package carries the instructions each time).

## The Architect's Perspective (handoff, 7 Dec)
ChatGPT writes the weekly series: research, topic, the editorial and its LinkedIn version. Watchfloor validates it,
asks for your approval on Telegram, publishes the page and distributes the LinkedIn version. From your phone:
1. Send `/press export` to the desk bot (or `/press export 2026-W50-b` for a second package in a week). It replies
   with `package.md` and `prompt.txt`.
2. Upload `package.md` to ChatGPT with the prompt, yourself. Nothing automates ChatGPT.
3. Save ChatGPT's reply as a `.md` file in iCloud Drive > Watchfloor Inbox (on the phone: Share > Save to Files),
   or in `~/Watchfloor Inbox` on the Mac. The bot does not download files sent to it: Telegram puts the bot token
   in the download link. One-time setup: create the folder in iCloud Drive; the first run may ask macOS to allow
   the desk to read iCloud Drive.
4. Within about 10 minutes the desk checks it and replies: PASS with the draft and Publish / Drop; FAIL with the
   correction request attached (paste it into ChatGPT and send the new reply); or a hold with the reason.
5. Publish puts the exact reviewed text on the site. When the page is live, its LinkedIn version arrives as a
   separate draft with Post / Skip.
`/press status ISSUE` shows where an issue stands. `python -m digest.receipts SLUG` shows the publication receipts:
website (verified when the live page carries the title), LinkedIn profile and organization page (verified when the post
reads back with the approved text; "unverifiable" when LinkedIn does not grant the read permission). A piece is never
posted twice to the same channel. The organization page is off until it is configured and LinkedIn approves the
Community Management API; then `python -m digest.linkedin publish-org ID`. The internal writer is off for this series; it runs only as a
benchmark (`python -m digest.editorial draft --series ... --benchmark`, printed, never offered).

Before any review, the desk runs a preflight: files, format, required lines, configuration, the reviewer's key,
the attempts left today and the budget. A failure prints `PREFLIGHT FAILED` with every problem and spends nothing.
`python -m digest.preflight` shows attempts used per provider. A review that finished is kept for 7 days, so if a
later step fails (Telegram, disk), running the same command again reuses it instead of calling the reviewer twice.
A changed text is a new review; an issue already staged is never staged again.

## Each week (about 15 minutes)

```zsh
cd ~/watchfloor && git pull
.venv/bin/python -m digest.press_desk export            # issue = this ISO week, e.g. 2026-W50
```
This writes `~/.watchfloor/press/<issue>/package.md` and `prompt.txt`.

1. In ChatGPT, upload `package.md` and paste the text of `prompt.txt`.
2. Save ChatGPT's reply (the whole Markdown document, starting with `---`) as a file, e.g.
   `~/.watchfloor/press/<issue>/reply-v1.md`.
3. Import it:
   ```zsh
   .venv/bin/python -m digest.press_desk import ~/.watchfloor/press/<issue>/reply-v1.md
   ```
   - **PASS**: Telegram shows the headline, thesis, decision, the GPT-5.5 supplementary result, the LinkedIn text,
     and the full article as an attachment. Publish puts that exact text on the site. LinkedIn is approved
     separately afterwards, as before.
   - **FAIL**: `correction-v1.md` is written in the issue folder. Paste it into the same ChatGPT chat, save the new
     reply as `reply-v2.md` and import it. One correction round only; a second failure holds the issue.
   - **Rejected** (format, hashes, links, secrets): nothing is stored and no round is used. Ask ChatGPT to return
     the document in the package's format and import again.

   - **HOLD - REVIEW_UNAVAILABLE**: no qualified reviewer could review it (model not running, missing key, quota,
     outage). This is not an editorial verdict: no score, no correction request, no round used. Check who can
     review, fix it, then re-review the stored draft (the same file and fingerprints; nothing to re-import):
     ```zsh
     .venv/bin/python -m digest.press_desk reviewers --probe
     .venv/bin/python -m digest.press_desk retry-review <issue>
     ```
     `retry-review` also repairs the first pilot's record from before this fix (it voids `correction-v1.md` and
     gives the round back).

Final reviewers, in order (`editorial.final_reviewers`): the Mac's local model, Gemini (free tier), then Llama 3.3
70B on Cloudflare's free allocation. OpenAI models are never eligible. `import` and `retry-review`
load the Keychain keys and start the local model themselves. Keychain items (account `watchfloor`) the reviewers
use: `gemini-apikey`, `cloudflare-account`, `cloudflare-token`; check one with
`security find-generic-password -a watchfloor -s gemini-apikey -w | wc -c` (prints a length, never the key).

Other commands:
```zsh
.venv/bin/python -m digest.press_desk status <issue>          # read-only: decisions, scores, reviewers, findings, rounds, approval state (--json for all fields)
.venv/bin/python -m digest.press_desk bundle <issue>     # zip for independent assessment
.venv/bin/python -m digest.memory list [--all]
.venv/bin/python -m digest.memory add viewpoint "..." --tags ai-agents   # then: memory approve ID
.venv/bin/python -m digest.memory add correction_lesson "..." --check "regex the draft must not match"
```

## Evidence
Export fetches the full page for each authority or vendor item on `editorial.primary_hosts` (up to 9,000
characters for the anchor, 5,000 for the others). The package says, item by item, whether ChatGPT is reading the
primary page or only the feed summary, and why. Pages that need scripts (MSRC) keep their summary. Sentences
carrying instruction-like text are removed and counted. Evidence-led formats (investigative-analysis,
incident-lessons, architectural-critique) need a primary anchor of at least 1,500 characters, two primary
sources, and a retrieval no older than 7 days. A source's own age never holds a draft: an older authoritative
advisory is fine while it is relevant. An older retrieval is revalidated at import (each primary page fetched again
and compared; `press_desk revalidate ISSUE` does it by hand). If a page changed or cannot be reached, the import is held (no round used, recorded in the issue's
`audit.jsonl`) and the package tells ChatGPT which formats are unavailable.

## What decides
Code checks first (structure, evidence links, claim map, facts, versions, dates, banned words, roundup and copy
checks, recorded lessons, duplicates), then an independent non-OpenAI reviewer from `editorial.final_reviewers`
(local model or Gemini) whose result decides; GPT-5.5 adds a supplementary review within $5 a month and two paid
calls per issue. Publishing refuses any Press draft whose decision is not PASS for its current text.

One reviewer per issue: a corrected version goes to the reviewer that judged the earlier one while it is available.
A review cut off at its output limit is an outage (retry-review later), never handed to another reviewer. A perfect
score, a swing of more than 15 points between versions, or a change of reviewer is shown as a review flag in
`status` and on Telegram; flags never change the decision. First-person and banned-word findings quote the sentence.

## Pilot rule
Until three pilot issues are reviewed and accepted, ChatGPT uses only the package's evidence, and no schedule runs.
After acceptance, new sources ChatGPT finds will be allowed only once Watchfloor has fetched and verified them.

## Priority adoption on either Mac

Use a checkout containing the approved source policy and the priority inbox changes. Keep all manuscripts private.
Run `zsh mac/press.sh doctor` for Keychain readability, duty, registry, and reviewer eligibility.
An empty item can exist in Keychain. A readable value can still fail authentication, and the doctor does
not start the local model. For a live model probe use `.venv/bin/python -m digest.press_desk reviewers --probe`.
GitHub CLI sign-in is separate from the private-store token. On a new Mac, use `zsh mac/press.sh provision` once in a local terminal. macOS prompts for missing
items under account watchfloor, with no secret in command arguments. Existing items are preserved. Use the
private-store-only token described in RESTORE.md and the existing LinkedIn OAuth application. OAuth can require a
browser sign-in. Never put credentials in an inbox, environment file, or repository. Check the GitHub login and
write access separately before publishing. Only a clean main checkout may publish priority pages.

The regular desk scans its configured inboxes. To scan only the priority files immediately use
`zsh mac/press.sh run`. Use either of the following formats.

* A Watchfloor-AP*.zip archive containing priority-press/adoption.md and priority-press/manuscript.md. Optional
  release-notes.md, source-verification.json, and SHA256SUMS belong in the same directory. The worker checks any
  supplied checksum list and fetches fresh evidence. No archive member is extracted to its supplied path.
* A NAME.adoption.md file paired with NAME.adoption.source in the same folder. The source is the Markdown
  manuscript with a top-level headline and the exact adoption sections. The front matter binds its SHA-256.

The archive is untrusted. It cannot choose a provider or authorize publication. The private store uses
ops/press-N.json per issue. The claim includes an immutable text fingerprint, stable date, and a one-hour lease.
A pending infrastructure failure retries after ten minutes. An expired review lease can move to another host.
The current claim must still match before staging. Once staging starts, the original Mac owns recovery because
its local review and delivery records are needed. Conflicting text and negative verdicts require editorial
resolution. Retain the private files for audit. A different filename does not reset an issue.

Gemini stays pinned by default. The proposed owner option `editorial.series.qualified_fallbacks: true` tries
the pinned reviewer first and then eligible local, Gemini, or Cloudflare entries in final_reviewers. Each path
runs preflight and the existing independent review and gates. A failed verdict ends review. A truncated response
stops that attempt. No inbox file controls this option.

### Owner policy for unattended retries

Off by default. The owner may opt in locally with `zsh mac/press.sh enable-resume`. Only subsequent authenticated
Publish and Post commands for priority pieces can create a local retry record. These remain separate decisions.
The record identifies one draft, channel, and exact text hash. The desk retries pre-send failures on later runs
while the draft is pending. `zsh mac/press.sh disable-resume` suspends retries. Drop or Skip cancels the draft.
Owner approval of this policy alone never authorizes a post.

A create-only private record per issue and destination precedes the outbound write. A lost response or interrupted
write leaves the reservation in place. Check the destination and receipts before any recovery. Never clear a
reservation to force an automatic retry. LinkedIn requires a verified website receipt, the reviewed companion,
and its own passing judge. Lack of LinkedIn read access can leave a post unverifiable.

## Standby desk

Deploy the same merged main revision on both Macs before enabling standby. The scheduled script uses the existing
private drafts store to elect one desk. The active host renews a 15-minute lease on each ten-minute launch.
A standby may take over at its next launch after expiry. A sleeping or disconnected reader checks ownership
before polling, acting, and acknowledging updates. No store means no scheduled reader. Keep the Macs on network
time with distinct local host names. The ordinary brief and watch duty record is unchanged.

After provisioning, the owner can run `zsh mac/press.sh enable-standby` on the second Mac. This uses the
existing LinkedIn launch agent only. Keep the duty desk on the same code. Do not run a manual Telegram listener
alongside launchd. A priority scan via `zsh mac/press.sh run` uses the issue claim without polling Telegram.

This is takeover for pending work. Delivery, post drafts, approval records, and receipts remain local. The standby
does not assume that a missing local receipt means a send failed. An interrupted external send or a partially
staged issue can require reconciliation on the originating machine. A new machine cannot act on another Mac's
unavailable local approval files.
