# PR 2c evaluation kit (not production)

Candidate tools are evaluated **outside** the repository in `~/watchfloor-eval`, at pinned commits, with no global
installs, no install scripts and no keys. Nothing here is imported by `digest/` or run by a schedule.

| Tool | Pin | Licence | What it is | Decision so far |
|---|---|---|---|---|
| OpenGrammar | `73cdc6d` (backend 2.0.0) | Apache-2.0 (repo; backend package.json says MIT) | Node rule engine + optional BYOK LLM | **Rejected** (6 Dec). Its useful checks live in `digest/readability.py` as advisory notes |
| TextChecker | `7b66d78` | MIT | Browser extension; one prompt to Gemini/OpenAI/Anthropic | Bounded benchmark of its prompt on the local model (`tc_bench.py`, max 3 drafts); rejected unless it helps |
| Karpathy skills | `2c60614` | MIT (README; no LICENSE file) | 4 coding principles (CLAUDE.md, plugin) | **Adopted as text**: "Working principles" in AGENTS.md; nothing installed |
| Superpowers | `22f0b46` (7.0.2) | MIT | 14 dev-workflow skills + SessionStart hook | One-week isolated trial, telemetry off (`TRIAL-superpowers.md`) |
| RAGFlow | `v1.0.0` (not cloned) | Apache-2.0 | Docker RAG platform | Deferred until the PR 6 retrieval benchmark shows a measurable need |

## Run (Mac)
```zsh
cd ~/watchfloor && zsh tools/eval/setup.sh
(cd ~/watchfloor-eval/opengrammar/opengrammar/backend && PORT=8787 npx tsx server-node.ts) &
python3 -I tools/eval/og_bench.py ~/.watchfloor/press/2026-W49/draft-v1.md data/notes/2026-12-03-*.md > /tmp/og.json
kill %1
# TextChecker's prompt on the local model (the script starts and stops the model; at most 3 drafts):
.venv/bin/python -I tools/eval/tc_bench.py ~/.watchfloor/press/2026-W49/draft-v1.md data/notes/2026-12-03-*.md > /tmp/tc.json
```
Label each issue in the JSON (`label`: valid / false / harmful) to compute precision.

## Development skills (never global, never in ~/watchfloor)
```zsh
# in a hardened Ruflo worktree (see the ruflo skill), project scope only:
export SUPERPOWERS_DISABLE_TELEMETRY=1 DISABLE_TELEMETRY=1
claude plugin marketplace add ~/watchfloor-eval/superpowers      # local path, pinned commit
claude plugin install superpowers --scope project
cp ~/watchfloor-eval/karpathy-skills/CLAUDE.md ./KARPATHY.md      # read, then decide what (if anything) joins AGENTS.md
```
Editorial prompts cannot be affected: `digest/registry.py` loads instructions only from this repository's
`skills/` (anything that resolves elsewhere HOLDS the job; test
`test_editorial_instructions_load_only_from_the_repository_skills`).

## Rollback
`rm -rf ~/watchfloor-eval` removes every tool. In a worktree: `claude plugin uninstall superpowers --scope project`
and `git worktree remove`. Nothing in ~/watchfloor, `.venv`, Homebrew or the global npm prefix is changed.

## Acceptance tests before any production use
- OpenGrammar or TextChecker: precision of 80% or more on labelled issues from at least five Watchfloor drafts, no
  suggestion that introduces an error accepted automatically, under 5 s per article, nothing sent off the Mac.
- Superpowers / Karpathy: a one-week trial in a worktree with fewer reverted changes and no extra owner questions per
  PR; no hook or skill active outside that worktree; editorial registry check unchanged.
- RAGFlow: only after the PR 6 benchmark shows full-text retrieval falls short, on the M3 Max, with its own approval.
