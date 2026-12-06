# Superpowers trial (one week, development only)

Owner-approved 6 Dec 2026: isolated, telemetry off, development workflows only. Never user scope, never in
~/watchfloor, never near the editorial pipeline (the registry refuses instructions from outside `skills/`).

## Start (Mac)
```zsh
cd ~/watchfloor && zsh tools/eval/setup.sh                       # pinned clone in ~/watchfloor-eval/superpowers
# a hardened Ruflo-style worktree for the trial (see the ruflo skill for the full hardening):
git -C ~/watchfloor worktree add ~/ruflo-work/watchfloor-superpowers -b trial/superpowers origin/main
cd ~/ruflo-work/watchfloor-superpowers
export SUPERPOWERS_DISABLE_TELEMETRY=1 DISABLE_TELEMETRY=1 CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1
claude plugin marketplace add ~/watchfloor-eval/superpowers
claude plugin install superpowers --scope project
claude                                                            # use it for the week's development tasks here only
```

## Record per task (append below)
| Date | Task | Skills that fired | Owner questions asked | Changes reverted | Tests first? | Notes |
|---|---|---|---|---|---|---|

## Pass to keep using it (after one week)
Fewer reverted changes and no more owner questions per PR than without it; no hook or skill active outside the
worktree (`claude plugin list` in ~/watchfloor shows nothing from it); `python -m digest.registry check` unchanged.

## End or roll back
```zsh
cd ~/ruflo-work/watchfloor-superpowers && claude plugin uninstall superpowers --scope project
claude plugin marketplace remove superpowers
cd ~/watchfloor && git worktree remove ~/ruflo-work/watchfloor-superpowers     # after pushing anything worth keeping
```
