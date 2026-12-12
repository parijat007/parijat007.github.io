#!/bin/zsh
# One-time Mac setup. Run from the repo root: zsh mac/setup.sh
set -euo pipefail
REPO_DIR="${0:A:h:h}"
cd "$REPO_DIR"
[[ -f mac/brief.env ]] || { cp mac/brief.env.example mac/brief.env; echo "Edit mac/brief.env, then re-run."; exit 1; }

echo "1/3 Python environment"
# A fresh Mac's python3 is Apple's 3.9; the lock and CI use 3.12+. Use Homebrew's, never an older one.
PYBIN=""
for c in python3.13 python3.12 /opt/homebrew/bin/python3.13 /opt/homebrew/bin/python3.12; do
  command -v "$c" >/dev/null 2>&1 && { PYBIN="$(command -v "$c")"; break; }
done
[[ -n "$PYBIN" ]] || { echo "Python 3.12 or newer is needed: brew install python@3.12, then re-run."; exit 1; }
if [[ -x .venv/bin/python ]] && ! .venv/bin/python -c 'import sys; sys.exit(sys.version_info < (3, 12))'; then
  echo "   .venv uses Python older than 3.12; rebuilding it with $PYBIN"; rm -rf .venv
fi
"$PYBIN" -m venv .venv && .venv/bin/pip install -q --require-hashes -r requirements.lock && shasum -a 256 requirements.lock > .venv/.lock-sha

echo "2/3 Secrets -> macOS Keychain (input hidden; press Enter to skip optional ones)"
store() {
  # Re-runs keep existing keys: press Enter to keep (or skip), or paste a new value to replace
  local have=""; security find-generic-password -a watchfloor -s "$1" >/dev/null 2>&1 && have=" [saved; Enter keeps it]"
  local v; read -rs "?$2${have}: " v; echo
  if [[ -n "$v" ]]; then security add-generic-password -U -a watchfloor -s "$1" -w "$v"; fi
  return 0
}
store drafts-token       "Private drafts store token (fine-grained, watchfloor-drafts only; needed for duty status and Press)"
store github-push-token   "GitHub token (optional: press Enter to use your gh sign-in instead)"
store gemini-apikey       "Gemini API key from aistudio.google.com (optional backup)"
store groq-apikey         "Groq API key from console.groq.com/keys (optional backup)"
store openrouter-apikey   "OpenRouter API key from openrouter.ai/keys (optional backup)"
store cloudflare-account  "Cloudflare account ID (optional backup)"
store cloudflare-token    "Cloudflare API token with Workers AI read (optional backup)"
store nvidia-apikey       "NVIDIA API key from build.nvidia.com (optional backup)"
store telegram-bot-token  "Telegram bot token from @BotFather (optional)"
store telegram-chat-id    "Telegram chat id (optional)"
store teams-webhook-url   "Teams Workflows webhook URL (optional)"
store callmebot-phone     "CallMeBot phone (+1...)"
store callmebot-apikey    "CallMeBot API key"
store nvd-apikey          "NVD API key (optional)"
store linkedin-client-id  "LinkedIn app Client ID (optional, for the LinkedIn agent; see mac/LINKEDIN.md)"
store linkedin-client-secret "LinkedIn app Client Secret (optional)"
store healthcheck-url-brief "Healthchecks.io ping URL (optional)"
store healthcheck-url-desk "Healthchecks.io ping URL for the Telegram desk (optional)"

echo "3/3 Scheduled jobs, only if this Mac is on duty (mac/duty.sh)"
zsh mac/duty.sh on || echo "   Not on duty: scheduled jobs not installed here. Interactive work is fine on this Mac."
