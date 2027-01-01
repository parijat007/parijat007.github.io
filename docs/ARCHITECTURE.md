# Watchfloor architecture

```mermaid
flowchart TB
  subgraph SRC["Trusted sources (sources.yaml)"]
    A1[CISA KEV · NVD · GitHub Advisory<br/>authority]
    A2[MSRC · Palo Alto · Fortinet · Cisco · AWS<br/>vendor PSIRTs]
    A3[Unit 42 · Google TI · Microsoft TI<br/>research]
    A4[BleepingComputer · THN · SecurityWeek · The Record · Krebs<br/>press]
    A5[EPSS · PoC-in-GitHub · GitHub search<br/>data]
  end

  subgraph GATE["Collect and gate (no LLM)"]
    G1[HTTPS only · off-domain links dropped]
    G2[Enrich: KEV flag + due date, CVSS, EPSS,<br/>PoC count, corroboration count, stack match]
    G3[Dedupe · pre-rank · cap items]
  end
  SRC --> G1 --> G2 --> G3

  subgraph HOURLY["GitHub Actions · every hour"]
    H1[watch.py: KEV + vendor + critical GHSA]
    H2{New KEV hits<br/>stack watchlist?}
  end
  G3 --> H1 --> H2

  subgraph DAILY["Daily brief · model chain"]
    M0{Mac awake?<br/>6:35 AM + on wake}
    M1[Local llama-server<br/>Qwen3.6-35B-A3B · JSON grammar]
    M2[Gemini · Groq · OpenRouter<br/>free tiers]
    M3[next provider in chain]
    M4[Facts-only brief<br/>no model]
    C0{Cloud check 7:20 AM ET:<br/>brief already published?}
  end
  G3 --> M0
  M0 -- yes --> M1
  M0 -- no --> C0
  C0 -- no --> M2
  C0 -- yes --> SKIP[skip]
  M1 -- fails / busy --> M2
  M2 -- fails / quota --> M3
  M3 -- fails --> M4

  subgraph VAL["Validate before publish"]
    V1[Schema check]
    V2[Every URL must be collected]
    V3[Claim guard: press-only cannot be<br/>'confirmed'; confidence capped]
    V4[Caps: 5 threats + 3 repos]
  end
  M1 & M2 & M3 & M4 --> V1 --> V2 --> V3 --> V4

  subgraph OUT["Publish and deliver"]
    D1[(data/briefs/*.json<br/>data/watch.json<br/>git = audit trail)]
    D2[GitHub Pages: profile + today + watch<br/>+ archive + sources + RSS/JSON]
    D3[WhatsApp · CallMeBot]
    D4[Microsoft Teams · Workflows webhook<br/>Adaptive Card]
  end
  V4 --> D1 --> D2
  V4 --> D3 & D4
  H1 --> D1
  H2 -- yes --> D3 & D4

  subgraph OPS["Operate"]
    O1[CI tests on every change]
    O2[Dead-man's switch pings]
    O3[Source health on /method]
    O4[Report-an-error issues]
  end
  D2 -.-> O3

## Editorial engine: versioned skills and context assembly (v5.0)

Expert Zone and Press pieces (`digest/editorial.py`) get every instruction from versioned skills, never from code
constants or retrieved memory:

```mermaid
flowchart LR
  MAN[skills/manifest.yaml<br/>pins skill versions,<br/>assets per role] --> REG[digest/registry.py<br/>assemble · validate · hash]
  SK1[editorial-voice<br/>charter · channel profiles] --> REG
  SK2[editorial-writer<br/>method · JSON contract] --> REG
  SK3[editorial-qa<br/>reviewer · executive · policy · rubric] --> REG
  SK4[editorial-strategist<br/>research question · formats] --> REG
  EVS[digest/evidence.py<br/>anchor E1 + up to 4] --> ST
  REG --> ST[strategist outline<br/>accepted by code]
  ST --> W
  REG -->|same system prompt on<br/>every provider and fallback| W[writer / revision]
  REG --> RV[local reviewer]
  REG --> EX[executive reviewer]
  W & RV & EX --> TR[(private trace<br/>~/.watchfloor/prompt_trace.jsonl<br/>IDs, hashes, tokens, outcome)]
```

- **Angle first (PR 2a).** `evidence.select` picks one anchor source (E1) and up to four supporting ones. The
  strategist (arm A: free chain; arm B: GPT-5.5, Press only, leaving one paid review) returns an outline: research
  question, competing explanations, one of eight formats, thesis, three or four beats each resting on one or two
  evidence IDs, objection, limits, architectural choice and question. Code accepts it (`outline_problems`; one
  retry) before the writer starts; the writer argues from it. Code gates then reject news roundups (half the
  paragraphs are attribution chains), copied source sentences, every banned word, rubric parts under their minimums
  and remedies that call affected versions safe (`digest/factcheck.py`).
- **Roles.** strategist = charter + channel profile + strategist method; writer = charter + channel profile (press or expert) + LinkedIn profile + writer method; reviewer and
  executive = charter + their review prompt. The executive reviewer gets only the final text, the evidence, the house
  policy and the local findings, in a fresh call.
- **Fail closed.** A missing asset, a skill version other than the pinned one, a malformed rubric, or placeholders
  that differ from an asset's declared fields raise `registry.Hold`: the job stops with `HOLD: <reason>` before any
  model call. `doctor` reports the same check.
- **Context fit.** Before each call the request plus its answer budget is compared with the provider's
  `context_tokens`. Items are trimmed per provider (`providers.<name>.editorial`); a request that still does not fit
  skips that provider (traced as `context`). The charter and method are never truncated.
- **Trace.** One private row per call: run ID, role, channel, provider, model, asset IDs, versions and hashes, system
  hash and size, user size, estimated and actual tokens, outcome and reason. No prompt text, output or keys.
  Each Monday the Mac's morning run sends Telegram the week's calls, skipped calls (by reason) and timed-out calls
  per job, counts only (`digest/trace_report.py`, Sentinel item 18).
- **Changes** to an instruction are a PR that edits the asset and bumps the skill version; the hash change shows in
  every later trace row.

## Weekly Press: ChatGPT-led desk (v5.0, 6 Dec 2026)

ChatGPT (run by the owner, no automation) writes the weekly Press column; Watchfloor prepares evidence, verifies the
exact text, keeps memory, manages approval and publishes (`digest/press_desk.py`, runbook `mac/PRESS_DESK.md`).

```mermaid
flowchart LR
  EX[press_desk export<br/>package.md + prompt.txt] -->|owner uploads| CG[ChatGPT]
  CG -->|owner saves reply.md| IM[press_desk import]
  IM --> V1[structure · hashes · links · claim map · secrets]
  V1 --> V2[facts · versions · dates · roundup · lessons · duplicates]
  V2 --> RV[non-OpenAI reviewer decides<br/>GPT-5.5 supplementary]
  RV -->|fail| CR[correction-vN.md → ChatGPT, one round, then HOLD]
  RV -->|pass| TG[Telegram: exact text + LinkedIn] -->|owner Publish| PUB[site; LinkedIn approved separately]
  MEM[(private memory<br/>drafts store)] --> EX
  IM --> MEM
  PUB --> MEM
```

- The package carries the charter, Press and LinkedIn profiles and the desk brief from versioned skills, with their
  combined hash; a reply under any other instructions is rejected as stale. ChatGPT may use only the exported
  evidence in the pilot.
- Memory (`digest/memory.py`): approved pieces, viewpoints, preferences, rejections, revision requests and correction
  lessons in `memory/records.jsonl` of the private drafts store (compare-and-swap writes, local copy). Only approved
  records are retrieved (SQLite FTS5 in memory); promotion to a permanent rule is a skill PR.
- The internal writer (strategist + writer) remains as a benchmark route; Expert Zone and the brief are unchanged.
- Reviewer outages (6 Dec pilot) are infrastructure outcomes, never verdicts: `HOLD - REVIEW_UNAVAILABLE`, no score,
  no correction request, no round used; `press_desk retry-review` re-reviews the stored draft once a qualified
  reviewer answers. The desk commands load the Keychain keys and lease the local model themselves
  (`run.prepare`), and route only to `editorial.final_reviewers` that are eligible now (`press_desk reviewers`).
- Preflight standard (7 Dec 2026): any job that spends a model call validates first (`digest/preflight.py`): its
  input files, their format and required fields, fingerprints against the last attempt, the configuration it needs,
  and for each provider the credentials, the attempts left today and the budget. Every problem is listed at once and
  nothing is fetched or called. Each provider attempt counts against its daily cap, fallback models and failures
  included. A completed review is stored under a hash of its exact inputs (`digest/responses.py`, private state
  directory, 7 days) so a later failure (Telegram, disk, reconciliation) never repeats a valid, unchanged call; a
  changed draft is a new key and a new review. No new service, queue or framework.

