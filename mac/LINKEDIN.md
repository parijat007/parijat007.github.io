# LinkedIn agent: setup (about 10 minutes, once)

The agent drafts posts from your Expert Zone notes or daily brief, checks them, and sends the draft
to Telegram. **Nothing is posted until you run `publish` and type `y`.**

## 1. Create a LinkedIn app (free, self-serve)
1. Go to https://www.linkedin.com/developers/apps and choose **Create app**. LinkedIn asks for a
   Company Page to associate the app with; create a free page for "Watchfloor" if you have none.
2. On the **Products** tab, add **Share on LinkedIn** and **Sign In with LinkedIn using OpenID Connect**.
3. On the **Auth** tab, add the redirect URL `http://localhost:8766/callback`.
4. Copy the **Client ID** and **Client Secret**.

## 2. Save the keys and sign in
```
cd ~/watchfloor && git pull --rebase
./mac/setup.sh                 # press Enter past saved keys; paste the LinkedIn ID and Secret
./mac/linkedin.sh auth         # a browser opens; approve; the token goes to Keychain
```
The token lasts 60 days. `./mac/linkedin.sh status` shows when to sign in again.

## 3. Use it
```
./mac/linkedin.sh draft --from note     # latest analyst note
./mac/linkedin.sh draft --from brief    # today's brief
./mac/linkedin.sh list
./mac/linkedin.sh judge ID              # re-run the judge after editing a draft
./mac/linkedin.sh publish ID            # judge, open the image, show the post, ask before publishing
```
Replace `ID` with the id the draft command prints (no angle brackets: zsh reads `<` as a redirect).
Drafts and their images are stored in `~/.watchfloor/linkedin/` (not in the public repo). To change a
draft, edit its `text` field in that JSON file, then run `judge` or `publish` again.

## The image
Every draft from a note gets a 1080x1350 branded image with the theparijat.com watermark. What it says
comes from the note's `visual:` front-matter block (title, a numbered chain of steps if the note has a
real sequence, up to three figures marked confirmed or reported). A note without one gets a title card.
The image is drawn by code, not an image model, so it cannot add a fact the note does not contain.

## The judge
Before the publish prompt, the judge checks the post and the image text against the source:
1. Facts: every CVE id, version, percentage and number must appear in the source.
2. Review: a second model (never the one that drafted) reports unsupported or overstated claims,
   dropped caveats, incomplete fix steps and ambiguous sentences.

A FAIL blocks publishing. If no second model answers, publishing is blocked unless you add
`--skip-judge` after checking the post yourself. A PASS does not publish: you still type `y`.

## Checks every draft must pass
- 3,000 characters or fewer; contains the link to the note or brief
- only links that appear in the source
- no employer or client names (`linkedin.never_name` in config.yaml)
- no banned phrases; at most five hashtags

Check your employer's social media policy before posting about security topics.

## Autopilot: approve from Telegram
Once you have signed in (`./mac/linkedin.sh auth`), `zsh mac/setup.sh` adds a job that runs every 10
minutes while the Mac is awake. It pulls new notes from GitHub, drafts a post for any note from the last
three days, runs the judge, and sends you the draft and its image on Telegram. Reply:

    /post ID     publish it (the judge runs again; a FAIL or no second model means it is not posted)
    /skip ID     drop it

Only messages from your own private chat with the bot are obeyed. Log: `/tmp/watchfloor.linkedin.log`.

## Claude as your LinkedIn desk (MCP server)
`zsh mac/setup.sh` also registers `watchfloor-linkedin` in the Claude desktop app
(`~/Library/Application Support/Claude/claude_desktop_config.json`). Quit and reopen the app; Claude can then,
from any chat on this Mac or linked to it:

| Tool | What it does | Changes LinkedIn? |
|---|---|---|
| `linkedin_status`, `linkedin_list_drafts`, `linkedin_show_draft` | read | no |
| `linkedin_create_draft` | draft from the latest note or brief (write, check, judge, revise, image) | no |
| `linkedin_update_draft`, `linkedin_judge` | change a draft's text, re-run the judge | no |
| `linkedin_publish` | publish a draft with its image | yes |
| `linkedin_edit_post` | replace the text of a live post (image and reactions stay) | yes |

Publish and edit need `confirm=true`, which Claude sends only after you say yes in the chat, and the app asks
you before each call. Both run the judge and refuse on FAIL. Tokens stay in Keychain; no tool returns them.
The server is plain Python with no extra packages (`digest/linkedin_mcp.py`); its log is
`/tmp/watchfloor.linkedin-mcp.log`.

## AI Security notes on autopilot
After the 5:45 brief, the Mac drafts an AI Security note while the local model is loaded: a short daily
note, or the weekly Spotlight on Wednesdays. It uses only what the brief collected, and only on days with
real AI security news. The draft goes to Telegram (full text in `~/.watchfloor/notes/`). Reply:

    /note ok ID      publish it to theparijat.com/expert-zone/ (the LinkedIn draft follows within 10 minutes)
    /note drop ID    discard it

Each weekday there is also an **AI Security Topics** explainer: the next topic in
`data/topics/ai_security.yaml` (OWASP Top 10 for LLM Applications 2025 and MITRE ATLAS techniques, 34 topics,
about seven weeks per cycle), written only from that topic's official text. Same approval: `/note ok ID`.

Published notes say they were drafted by a model from the cited sources and approved by you.

**Desk heartbeat (optional, recommended).** After each 9-minute listening run the desk pings a Healthchecks.io
check, so a desk that stops (Mac off, crash loop, lost login session) is reported without the desk itself. On
the free Healthchecks.io account: add a check with schedule type **Cron**, `*/10 7-22 * * *`, time zone
**America/New_York**, grace **30 minutes** (silence overnight is then expected, not an alert). Save its ping URL:

    security add-generic-password -U -a watchfloor -s healthcheck-url-desk -w

`python -m digest.run doctor` warns while it is not set. The URL is never printed or logged.

## Press editorials (v4.8)
Opinion columns for theparijat.com/press/, drafted from what the brief collected and reviewed by a second model:

    python -m digest.run editorial draft --series "Challenge the Status Quo" [--query "KEV|BOD"] [--dry-run]
    python -m digest.run editorial draft --series "Beyond Compliance" --position "your one-line thesis"
    python -m digest.run editorial verdict ID "your position"     # replace a proposed verdict before Publish

Series: Challenge the Status Quo, Incident to Architecture, The Architect's Debate, Uncomfortable Security
Questions, Beyond Compliance, Securing Autonomous AI. `--kind expert` sends a technical guide to the Expert Zone.
Telegram shows the reviewer's score (advisory), any hard gate, the verdict and the LinkedIn version. Publish
approves the site article; the LinkedIn version is approved separately once the page is live. With
`--position`, the verdict and the LinkedIn version are in your voice; otherwise nothing is written as "I".

**Press quality gate (v4.9 Press PR decision, 5 Dec 2026).** Press drafts on AI security topics by default
(`--query REGEX` picks another topic, `--any-topic` drops the filter). The author is Groq gpt-oss-120b, then the local
model; if neither answers, nothing is drafted. Code checks run before any paid call: a 600-word floor, dates, versions,
scores and CVEs only from the sources (KEV dates and days worked out in code), citations as links rather than bare
URLs, clean LinkedIn lists, and nothing in the LinkedIn version that the article does not say. Both reviewers use one
eight-part rubric. On an executive FAIL the author gets one revision guided by the findings, and the exact final text is
reviewed again: at most two executive calls and $0.20 a run. Publishing a Press piece, by button, `/note ok` or the
command line, needs an executive PASS on the current text: any edit after the review means re-running it. A draft
says "awaiting the owner's approval" until you publish it.

**Executive review (paid, capped; owner-approved 5 Dec 2026).** Every Press draft also goes to OpenAI GPT-5.5 before
it can be approved: hard failures (unsupported facts, wrong versions or fixes, a false counterargument, employer
details, a LinkedIn line the article does not support) or a score under 85 mean no Publish button on any route. If
the reviewer is unavailable or the month's budget ($5, estimated from logged tokens) is spent, the draft is HELD,
never passed. Re-run it with `python -m digest.run editorial review ID`. One-time setup: create a key in your
OpenAI account, set the account's monthly limit to $5 as a second stop, and save the key (never paste it in chat).
The `security ... -w` prompt cuts anything pasted to 128 characters, and OpenAI keys are longer, so read it first:

    read -rs "k?OpenAI key: "; echo; security add-generic-password -U -a watchfloor -s openai-apikey -w "$k"; unset k

Check it without printing it (expect 200; 401 means truncated or revoked):

    security find-generic-password -a watchfloor -s openai-apikey -w | sed 's/^/Authorization: Bearer /' | curl -s -o /dev/null -w "%{http_code}\n" -H @- https://api.openai.com/v1/models
