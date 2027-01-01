#!/bin/zsh
# Watchfloor daily brief on the Mac: collect -> local model (cloud models if local fails) -> validate -> WhatsApp -> push data -> site deploys.
# Started by launchd (see com.threatbrief.daily.plist). Safe to run by hand.
set -euo pipefail
export PATH="/opt/homebrew/bin:/usr/local/bin:$PATH"
HERE="${0:A:h}"
source "$HERE/brief.env"
LOG="$HOME/Library/Logs/watchfloor.log"
exec >>"$LOG" 2>&1
say() { echo "$(date '+%F %T') $*"; }   # every step line carries a timestamp, to find stalls
echo "=== $(date '+%F %T') brief run start ==="

kc() { security find-generic-password -a watchfloor -s "$1" -w 2>/dev/null || true; }
export CALLMEBOT_PHONE="$(kc callmebot-phone)" CALLMEBOT_APIKEY="$(kc callmebot-apikey)"
export NVD_API_KEY="$(kc nvd-apikey)" TEAMS_WEBHOOK_URL="$(kc teams-webhook-url)"
export GEMINI_API_KEY="$(kc gemini-apikey)"
export TELEGRAM_BOT_TOKEN="$(kc telegram-bot-token)" TELEGRAM_CHAT_ID="$(kc telegram-chat-id)"
export WF_LOCAL_BASE_URL="http://127.0.0.1:${LLAMA_PORT}/v1"
GH_TOKEN="$(kc github-push-token)"
export ZAI_API_KEY="$(kc zai-apikey)" NVIDIA_API_KEY="$(kc nvidia-apikey)"
export WF_JOB=brief
export GROQ_API_KEY="$(kc groq-apikey)" OPENROUTER_API_KEY="$(kc openrouter-apikey)" CLOUDFLARE_ACCOUNT_ID="$(kc cloudflare-account)" CLOUDFLARE_API_TOKEN="$(kc cloudflare-token)"
HC_URL="$(kc healthcheck-url-brief)"

cd "$REPO_DIR"
# Use a Keychain token if one was stored; otherwise the gh CLI sign-in (gh auth setup-git) handles auth.
# The token goes in an HTTP header through environment config, never in the URL: a URL with a token
# is written in plain text to .git/logs (the reflog) and shows in the process list.
REMOTE="origin"
if [[ -n "$GH_TOKEN" ]]; then
  export GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0="http.https://github.com/.extraheader"
  export GIT_CONFIG_VALUE_0="AUTHORIZATION: basic $(printf 'x-access-token:%s' "$GH_TOKEN" | base64 | tr -d '\n')"
  REMOTE="https://github.com/${GITHUB_REPO}.git"
fi
SELF_SUM="$(shasum "$0")"
# A run interrupted mid-rebase would block every later run: clear it first.
[[ -d .git/rebase-merge || -d .git/rebase-apply ]] && { echo "clearing an unfinished rebase"; git rebase --abort || true; }
# -X ours: during a rebase "ours" is the published copy. When the cloud already published a brief or
# state file, the published version wins and the Mac's own copy of that file is dropped.
say "pulling the published copy"
git pull --rebase --autostash -X ours --quiet "$REMOTE" main || {
  say "pull failed; aborting the rebase and continuing on the published copy"
  git rebase --abort 2>/dev/null || true
}
# If the pull changed this script, run the new version (once) instead of finishing the old one.
if [[ -z "${WF_REEXEC:-}" && "$(shasum "$0")" != "$SELF_SUM" ]]; then
  say "run_brief.sh was updated by the pull; restarting with the new version"
  export WF_REEXEC=1
  exec /bin/zsh "$0" "$@"
fi
# Pre-flight checks (keys present, model file, repo up to date, disk). Problems go to Telegram; the brief still runs.
"$REPO_DIR/.venv/bin/python" -m digest.run doctor --notify || say "doctor found problems (listed above; sent to Telegram)"

# The local model: one manager for every job (digest/localmodel.py). It uses our model if it is already serving,
# never touches another model (e.g. a SEC545 batch), logs why a start failed, and at the end stops the model
# only if this run started it.
cleanup() { "$REPO_DIR/.venv/bin/python" -m digest.run model down || true; }
trap cleanup EXIT
MODEL_STATE="$("$REPO_DIR/.venv/bin/python" -m digest.run model up | tail -1)" || MODEL_STATE=unavailable
say "local model: ${MODEL_STATE}"
# Run status (plan 4.3a): one line per step in ~/.watchfloor/runs/<date>.jsonl, for reading a morning back later.
mark() { "$REPO_DIR/.venv/bin/python" -m digest.run status "$1" "$2" 2>/dev/null || true; }
mark model "$MODEL_STATE"
[[ "$MODEL_STATE" == ready ]] || export WF_SKIP_PROVIDERS=local   # each job keeps its own order, minus local

# Dependencies: reinstall from the hash-locked file only when it changed. A package whose fingerprint does not
# match is refused; if that happens the run keeps the existing environment rather than missing the brief.
if ! shasum -a 256 -c "$REPO_DIR/.venv/.lock-sha" >/dev/null 2>&1; then
  if "$REPO_DIR/.venv/bin/pip" install -q --require-hashes -r "$REPO_DIR/requirements.lock"; then
    (cd "$REPO_DIR" && shasum -a 256 requirements.lock > .venv/.lock-sha); echo "dependencies updated from requirements.lock"
  else
    say "WARNING: hash-locked install failed; keeping the current environment"
  fi
fi

# caffeinate keeps the Mac awake for the duration of the run only
export WF_BRIEF_WINDOW_UTC="9-17"    # 4 AM-noon EST / 5 AM-1 PM EDT: covers the Mac's 5:45 AM run all year
say "brief: starting the writer${WF_SKIP_PROVIDERS:+ (skipping $WF_SKIP_PROVIDERS)}"
# WF_FORCE=1 zsh mac/run_brief.sh: rewrite today's brief on this Mac and publish it over the one already out
# (e.g. a weak cloud brief). Owner use only; it skips the fence and the note and topic drafts.
WRITER_ARGS=(--skip-if-exists --fence)   # --fence: send nothing if the cloud published today's brief meanwhile
[[ "${WF_FORCE:-}" == 1 ]] && { WRITER_ARGS=(); say "brief: forced run: replacing today's brief"; }
caffeinate -i "$REPO_DIR/.venv/bin/python" -m digest.main "${WRITER_ARGS[@]}"
say "brief: writer finished; publishing"
mark brief written

# Fence: re-check GitHub right before publishing. If the cloud published today's brief while this run was
# working (a slow Mac), drop this run's files instead of mixing two briefs; tomorrow's pull then starts clean.
if [[ "${WF_FORCE:-}" == 1 ]] || FENCE="$("$REPO_DIR/.venv/bin/python" -m digest.run fence)"; then
  say "brief: ${FENCE:-forced run, fence skipped}"
  # Commit + push, recording the brief in the tamper-evident ledger on top of the published chain.
  # On a conflict the copy already published wins (the cloud may have pushed first).
  PREFER=ours; [[ "${WF_FORCE:-}" == 1 ]] && PREFER=theirs   # ours: the published copy wins; theirs: this run
  if PYTHON="$REPO_DIR/.venv/bin/python" PUBLISH_PREFER="$PREFER" tools/publish.sh "brief: $(date +%F)" "$REMOTE"; then
    say "GitHub Pages deploy starts automatically if anything was pushed"; mark publish pushed
  else
    say "publish failed; the cloud brief covers today"; mark publish failed
  fi
else
  say "brief: ${FENCE}; not publishing this run's files"; mark publish fenced
  git checkout -q -- data state 2>/dev/null || true
  git clean -fdq -- data state 2>/dev/null || true
fi
# Monday report (Sentinel item 18): the week's skipped and timed-out model calls per job, counts only. Once a week.
"$REPO_DIR/.venv/bin/python" -m digest.run trace-report || true
[[ -n "$HC_URL" ]] && curl -fsS -m 10 "$HC_URL" >/dev/null || true
echo "=== $(date '+%F %T') brief run done ==="
[[ "${WF_FORCE:-}" == 1 ]] && exit 0      # the morning run already drafted today's note and topic

# AI Security note (daily; the weekly Spotlight on Wednesdays) while the local model is still loaded. It is only
# a draft: it goes to Telegram and is published when you reply /note ok <id>. Never blocks the brief.
# When the cloud wrote today's brief, it also drafted today's note and topic (Telegram, plan 4.3a): don't repeat them.
if "$REPO_DIR/.venv/bin/python" -m digest.run cloud-covered; then
  say "AI note and topic: the cloud drafted them with today's brief; skipping"; mark drafts cloud
else
say "AI note: starting"
if caffeinate -i "$REPO_DIR/.venv/bin/python" -m digest.run note auto; then mark note ok
else echo "AI note draft failed (the brief is unaffected)"; mark note failed; fi
# AI Topic explainer (weekdays), from the next topic's official OWASP or MITRE ATLAS text. Also a draft.
say "AI topic: starting"
if caffeinate -i "$REPO_DIR/.venv/bin/python" -m digest.run topic; then mark topic ok
else echo "AI topic draft failed (the brief is unaffected)"; mark topic failed; fi
fi

# Sentinel Researcher (plan item 8a, shadow): research cards for strong new shadow items to Telegram. Publishes
# nothing; never blocks the brief.
say "Sentinel research: starting"
if caffeinate -i "$REPO_DIR/.venv/bin/python" -m digest.run sentinel; then mark sentinel ok
else echo "Sentinel research failed (the brief is unaffected)"; mark sentinel failed; fi

# Mondays: last week's model use to Telegram (plan 6.1), from this Mac's usage log. Facts only, no prompts or keys.
if [[ "$(date +%u)" == "1" ]]; then
  "$REPO_DIR/.venv/bin/python" -m digest.llm weekly --send >/dev/null || echo "weekly usage summary failed"
fi

# Sundays: a full git bundle outside GitHub (an off-site copy if the repo or account is ever lost). Keeps 8.
if [[ "$(date +%u)" == "7" ]]; then
  mkdir -p "$HOME/watchfloor-backups"
  b="$HOME/watchfloor-backups/watchfloor-$(date +%F).bundle"
  git bundle create "$b" --all --quiet && git bundle verify "$b" >/dev/null && echo "backup written: $b"
  ls -1t "$HOME"/watchfloor-backups/watchfloor-*.bundle 2>/dev/null | tail -n +9 | while read -r old; do rm -f "$old"; done
fi
