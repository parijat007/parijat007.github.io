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

STARTED=0
cleanup() { if [[ $STARTED == 1 ]]; then kill "$LLAMA_PID" 2>/dev/null || true; echo "llama-server stopped"; fi; }
trap cleanup EXIT

if pgrep -x llama-server >/dev/null && ! curl -fsS -m 3 "http://127.0.0.1:${LLAMA_PORT}/health" >/dev/null 2>&1; then
  # Another model is loaded (e.g. SEC545 generator or 70B judge). Two models can exceed 64 GB: use cloud.
  say "another llama-server is running; not loading a second model. Using free cloud models."
  export WF_SKIP_PROVIDERS=local   # each job keeps its own order, minus local
elif curl -fsS -m 3 "http://127.0.0.1:${LLAMA_PORT}/health" >/dev/null 2>&1; then
  # Something is already serving (e.g. an overnight SEC545 batch). Don't hijack it.
  if ! curl -fsS -m 3 "http://127.0.0.1:${LLAMA_PORT}/v1/models" | grep -qi "$(basename "$MODEL_PATH" .gguf)"; then
    say "port ${LLAMA_PORT} busy with another model (e.g. SEC545 batch); using free cloud models instead"
    export WF_SKIP_PROVIDERS=local   # each job keeps its own order, minus local
  fi
else
  say "starting llama-server"
  # Same tuning as your existing setup: FlashAttention, Q8_0 KV cache, Jinja chat template (needed for JSON schema + no-think)
  "$LLAMA_SERVER" -m "$MODEL_PATH" --port "$LLAMA_PORT" -c "$LLAMA_CTX" -ngl 99 -fa on \
    -ctk q8_0 -ctv q8_0 --jinja --host 127.0.0.1 >>"$HOME/Library/Logs/watchfloor-llama.log" 2>&1 &
  LLAMA_PID=$!; STARTED=1
  for i in {1..90}; do curl -fsS -m 2 "http://127.0.0.1:${LLAMA_PORT}/health" >/dev/null 2>&1 && break; sleep 2; done
  curl -fsS -m 2 "http://127.0.0.1:${LLAMA_PORT}/health" >/dev/null 2>&1 && say "llama-server ready"
  curl -fsS -m 2 "http://127.0.0.1:${LLAMA_PORT}/health" >/dev/null 2>&1 || { say "llama-server failed to start; using cloud models"; export WF_SKIP_PROVIDERS=local; }
fi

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
caffeinate -i "$REPO_DIR/.venv/bin/python" -m digest.main --skip-if-exists
say "brief: writer finished; publishing"

# Commit + push, recording the brief in the tamper-evident ledger on top of the published chain.
# On a conflict the copy already published wins (the cloud may have pushed first).
if PYTHON="$REPO_DIR/.venv/bin/python" PUBLISH_PREFER=ours tools/publish.sh "brief: $(date +%F)" "$REMOTE"; then
  say "GitHub Pages deploy starts automatically if anything was pushed"
else
  say "publish failed; the cloud brief covers today"
fi
[[ -n "$HC_URL" ]] && curl -fsS -m 10 "$HC_URL" >/dev/null || true
echo "=== $(date '+%F %T') brief run done ==="

# AI Security note (daily; the weekly Spotlight on Wednesdays) while the local model is still loaded. It is only
# a draft: it goes to Telegram and is published when you reply /note ok <id>. Never blocks the brief.
say "AI note: starting"
caffeinate -i "$REPO_DIR/.venv/bin/python" -m digest.run note auto || echo "AI note draft failed (the brief is unaffected)"
# AI Security Topics explainer (weekdays), from the next topic's official OWASP or MITRE ATLAS text. Also a draft.
say "AI topic: starting"
caffeinate -i "$REPO_DIR/.venv/bin/python" -m digest.run topic || echo "AI topic draft failed (the brief is unaffected)"

# Sundays: a full git bundle outside GitHub (an off-site copy if the repo or account is ever lost). Keeps 8.
if [[ "$(date +%u)" == "7" ]]; then
  mkdir -p "$HOME/watchfloor-backups"
  b="$HOME/watchfloor-backups/watchfloor-$(date +%F).bundle"
  git bundle create "$b" --all --quiet && git bundle verify "$b" >/dev/null && echo "backup written: $b"
  ls -1t "$HOME"/watchfloor-backups/watchfloor-*.bundle 2>/dev/null | tail -n +9 | while read -r old; do rm -f "$old"; done
fi
