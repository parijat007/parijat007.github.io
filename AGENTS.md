# AGENTS.md

Rules for any coding agent working on this repo (Claude, the fixer, a local model). Short on purpose:
the full design is in [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md), the risks in
[`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md).

## What this is
Watchfloor: a static site (theparijat.com) plus a daily threat brief and an hourly watch.
- `digest/`: the pipeline. `main.py` writes the brief, `watch.py` the hourly watch, `llm.py` routes model calls,
  `run.py` is the one entry point for Mac jobs (`python -m digest.run note|topic|linkedin|doctor|model|fence`).
- `site/`: Jinja templates and `build.py`. `data/` and `state/` are written by the jobs; don't hand-edit them.
- `mac/`: launchd scripts for the Mac (local model, 05:45 ET brief). `.github/workflows/`: the cloud side.
- `desk/`: the cloud desk Worker (Cloudflare free plan, D1): Publish and Drop with the Mac off (`mac/DESK_CLOUD.md`).
- `config.yaml`: providers, chains per job (`llm.jobs`), daily caps, local time budgets.

## Prompts and skills (v5.0)
- Editorial instructions live in versioned skills, not in code: `skills/manifest.yaml` pins each skill's version
  and lists, per role (writer, reviewer, executive), the exact prompt assets in order. `digest/registry.py`
  assembles them for every call, on every provider and fallback; a missing asset, a version mismatch or a
  placeholder that differs from the asset's declared `fields` HOLDS the job. Check with
  `python -m digest.registry check` (also run by `doctor`).
- To change an instruction, edit the asset and bump its skill's `version` in both SKILL.md and the manifest, in a
  PR the owner merges. Never put mandatory rules in retrieved memory or a chat.
- Every editorial model call writes one row to the private trace (`~/.watchfloor/prompt_trace.jsonl`): asset IDs,
  versions and hashes, sizes, tokens, outcome. Never prompt text, output or keys.
- Weekly Press is written by ChatGPT through a manual desk (`digest/press_desk.py`, `mac/PRESS_DESK.md`): never
  automate ChatGPT, never let an OpenAI model make the final decision on a ChatGPT draft, never offer an import
  that failed any check. Editorial memory lives only in the private drafts store (`digest/memory.py`).
- Requirement status lives in `docs/TRACEABILITY.md`: a requirement is never "done" because a prompt mentions it.

## Working principles
Adapted from the Karpathy coding guidelines (multica-ai/andrej-karpathy-skills, MIT); the hard rules below win.
- **Think before coding.** State your assumptions in the PR. When a request reads two ways and a wrong guess is
  expensive, ask once; otherwise pick the reading that fits the owner's decisions and say which you took.
- **Simplicity first.** The least code that solves the stated problem: no speculative options, layers or
  configuration, no handling for cases that cannot happen. If it could be half the size, make it half the size.
- **Surgical changes.** Touch only what the task needs; match the surrounding style; do not refactor or reformat
  unrelated code. Remove what your change made unused; mention other dead code rather than deleting it.
- **Verify against the goal.** Define done as a check that can fail (a test, a replay of a real failure, a live
  page), run it, and report what it showed. A prompt change is not done until real outputs pass.

## Before you open a PR
```sh
python -m pytest -q -p no:cacheprovider tests          # unit tests (must pass)
python site/build.py --out _site && python -m pytest -q -p no:cacheprovider tests/e2e   # site + browser tests
actionlint                                              # if you touched a workflow
```
- Smallest change that fixes the problem. No new dependency without a reason in the PR.
- Tests must not depend on today's date or on files in `data/`: pin the clock (see the LinkedIn and trends
  tests) and pick data by content, not position.
- Pin actions by full commit SHA. Keep workflow permissions minimal.

## Hard rules
- **Merging:** nothing merges without the owner's "merge N" naming the PR, with required checks green.
  "Go ahead" is not a merge approval. Agents open PRs with the `hold` label; they never merge.
- **Keys:** never print, log, commit or ask for a key. They live only in GitHub secrets and the Mac Keychain
  (account `watchfloor`), plus the cloud desk Worker's own secrets (`mac/DESK_CLOUD.md`: webhook secret, Mac and
  Actions tokens for the Worker, an Actions-only GitHub token for this repo).
- **Models:** free providers only, no card, no paid tiers, with one owner-approved exception (5 Dec 2026): the
  OpenAI executive reviewer (`llm.providers.openai`), Press and escalations only, capped at its
  `monthly_budget_usd`. Add no other paid provider. Never automate a chat UI.
- **Content:** facts only, no invented numbers. Every claim cites a collected source. No employer details
  on the public site. No brand logos.
- **Words:** never use testament, substrate, landscape, delve, elevate, paradigm, furthermore, moreover,
  in conclusion.
- **LinkedIn:** publish or edit only after the owner's yes to the exact text.
- **Site:** strict CSP (`site/templates/base.html`): no inline scripts or styles, no `eval`. The only outside
  script is giscus comments, allowed per page; add no other.
- **Destructive actions** (force push to main, deleting data or branches someone else made) need the owner's yes.

## Known traps
- `gh pr create` (GraphQL) is blocked here: open PRs with `gh api repos/:owner/:repo/pulls`.
- Workflows that write `data/` share the `data-writer` concurrency group, which keeps only one waiting run:
  a third run cancels the one waiting. A job that must not be dropped (like KEV trends) gets its own group.
- The local model must not be forced to a JSON schema (`llm.any_json`), or it returns empty notes.
- Days 1-3 of a month run the monthly trends step; a new month starts with an empty trends file.
