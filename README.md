# Watchfloor

**Free, auditable threat briefs: evidence-linked sources, action-oriented guidance, open for anyone to run.**

Early-stage and experimental: read it as a supplementary source, not as independently verified intelligence.

Watchfloor publishes an **hourly watch** of newly exploited vulnerabilities and vendor advisories and a **daily
brief** with a patch action and a hunting line per item, at [theparijat.com](https://theparijat.com). It uses no paid APIs
or hosting: GitHub Pages, GitHub Actions and free model tiers, on a local model when the Mac is on.

- **Read it:** [today's brief](https://theparijat.com/today/) · [hourly watch](https://theparijat.com/watch/) ·
  [Expert Zone](https://theparijat.com/expert-zone/) · [RSS feeds](https://theparijat.com/feeds/) ·
  [JSON API](https://theparijat.com/api/latest.json)
- **Why trust it:** every published item cites sources that were actually collected; only a government source, the
  vendor or a CISA KEV listing can mark exploitation *confirmed*; each summary sentence needs an exact quote that code
  finds in its sources, or it is removed; a second model checks briefs against their
  sources, and statements it finds unsupported are removed and contradicted items held out (each brief lists what
  was removed); every build is signed and checked hourly; corrections are public. Details:
  [Sources and method](https://theparijat.com/method/) · [Security of this site](https://theparijat.com/security/) ·
  [Corrections](https://theparijat.com/corrections/)
- **For readers new to security:** newer notes carry an *In simple words* box, an *Am I affected?* checklist, read-only
  check scripts and a [glossary](https://theparijat.com/glossary/).

Architecture and full flow: [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md). Rules for coding agents:
[`AGENTS.md`](AGENTS.md).

## How it stays up without your laptop

| Situation | What happens |
|---|---|
| Mac on at 6:35 AM | Local llama-server (Qwen3.6-35B-A3B) writes the brief, pushes it, site deploys |
| Mac on but port busy (e.g. SEC545 batch) | Mac uses Gemini, then Groq, then OpenRouter |
| Mac asleep/off | 7:20 AM ET: GitHub Actions writes it with Gemini, then Groq, then OpenRouter |
| Every model fails or is rate-limited | Facts-only brief from KEV/NVD data, no commentary |
| Mac wakes later | launchd catch-up runs, sees today's brief exists, does nothing |
| Any hour | Hourly watch runs on GitHub, no model; KEV hit on your stack alerts WhatsApp + Teams |

No paid APIs or hosting (public repo Actions + Pages, free model tiers); the real costs are the Mac, power and
maintenance time. Optional custom domain.

## Trusted sources
`sources.yaml` is the only list of inputs. Each entry records operator, tier and why it is trusted.
Enforced in code:
- HTTPS only; feed links that point outside the source's own domains are dropped.
- Only **authority** (CISA, NIST, GitHub Advisory) or **vendor** PSIRTs, or a KEV listing, can mark
  exploitation *confirmed*. Press-only claims become *Exploitation reported*, confidence capped at medium.
- Every published item must cite a URL that was actually collected.
- Source health from the latest run is shown on `/method/`.
- Re-verify each source quarterly (`verified_on`); new sources go through the admission criteria at the top of the file.

## Setup

### 1. GitHub (15 min)
1. Create a **public** repo named `<username>.github.io` (gives you the clean root URL). Push this folder to `main`.
2. Settings → Pages → Source: **GitHub Actions**.
3. Settings → Secrets → Actions:
   | Secret | Needed for |
   |---|---|
   | `CALLMEBOT_PHONE`, `CALLMEBOT_APIKEY` | WhatsApp |
   | `TEAMS_WEBHOOK_URL` | Teams (see below) |
   | `GEMINI_API_KEY` | second cloud backup (free key at aistudio.google.com) |
   | `NVD_API_KEY` | higher NVD rate limits (optional) |
   | `HEALTHCHECK_URL_WATCH`, `HEALTHCHECK_URL_BRIEF` | missed-run alerts (optional, healthchecks.io) |
   Cloud backups: `GEMINI_API_KEY`, `GROQ_API_KEY`, `OPENROUTER_API_KEY` (all free, no card). Any one is enough; more means more resilience.
4. Actions → *Hourly watch* → Run workflow. Then *Cloud brief* → Run workflow.
5. Set `site.url` in `config.yaml`; fill the `[brackets]` in `site/profile.yaml`.

### 2. Microsoft Teams (5 min)
Office 365 connector webhooks are retired. In the target channel: **••• → Workflows →
"Post to a channel when a webhook request is received"** → copy the URL into `TEAMS_WEBHOOK_URL`
(and the Mac Keychain). Posts appear as an Adaptive Card from the Workflows bot.
Use a personal or community team; check your organisation's policy before posting into a corporate tenant.

### 3. Mac (15 min)
1. Clone to `~/watchfloor`; copy `mac/brief.env.example` → `mac/brief.env`, set `MODEL_PATH` and `GITHUB_REPO`.
2. Fine-grained GitHub token: repository *Contents: read/write* on this repo; account *Models: read*.
3. `zsh mac/setup.sh` — venv, secrets into Keychain, launchd job (6:35 AM + on login), 6:30 AM wake.
4. Test: `zsh mac/run_brief.sh && tail -50 ~/Library/Logs/watchfloor.log`

### 4. Before going public
- Check your employer's outside-activity and social media policy; `show_employers: false` hides names.
- Pin every `uses:` action to a commit SHA; enable Dependabot, branch protection, and a `correction` issue label.
- Verify the cloud model ids in `config.yaml` against AI Studio, Groq and OpenRouter model lists.

## Local commands
```bash
python -m pytest -q tests                          # offline unit tests
python -m digest.watch --no-alert                  # update hourly watch data
python -m digest.main --dry-run                    # full brief; print WhatsApp text and Teams card size
WF_LLM_CHAIN=gemini,groq,openrouter python -m digest.main --dry-run   # simulate Mac-off path
python site/build.py && python -m http.server -d _site 8000
```

## Layout
```
digest/        collectors, llm (provider chain), render (validate), notify, teams, watch, main
sources.yaml   trusted source registry          config.yaml   chain, watchlist, delivery
site/          templates, CSS, logo, fonts, profile.yaml, build.py
mac/           launchd runner + setup           .github/workflows/  watch, brief, pages, ci
data/          published JSON (git history = audit trail)          docs/ architecture
```

## Licence, citation and author
- Code: [MIT](LICENSE). Published content (briefs, watch, notes, glossary, `data/`): [CC BY 4.0](LICENSE-CONTENT.md),
  credited as "Watchfloor by Parijat Sharma, https://theparijat.com". The Watchfloor name and marks are not
  licensed for reuse.
- Cite it with [`CITATION.cff`](CITATION.cff) (GitHub shows "Cite this repository").
- Built and maintained by [Parijat Sharma](https://theparijat.com)
  ([ORCID 0009-0000-9233-3352](https://orcid.org/0009-0000-9233-3352)). Not affiliated with or endorsed by any
  employer.
