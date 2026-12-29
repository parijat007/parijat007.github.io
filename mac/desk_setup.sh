#!/bin/zsh
# One-time setup of the cloud desk (Publish and Drop with the Mac off). Run on the Mac, in a terminal, by the owner.
#   ./mac/desk_setup.sh        create D1, deploy the Worker, set its secrets, point Telegram's webhook at it
#   ./mac/desk_setup.sh check  show the webhook's state (URL, waiting updates, last error), nothing changes
#   ./mac/desk_setup.sh off    remove the webhook: the Mac reads Telegram itself again (instant rollback)
# Cloudflare free plan (Workers and D1, no card). wrangler signs in through the browser; no Cloudflare token is
# stored. No secret is printed: each goes from the Keychain (account watchfloor) or a hidden prompt straight into
# the Worker. See mac/DESK_CLOUD.md.
set -euo pipefail
cd "${0:A:h:h}"
W=(npx --yes wrangler@4.177.0)
PY=.venv/bin/python
kc() { security find-generic-password -a watchfloor -s "$1" -w 2>/dev/null; }
tg() { local tok; tok=$(kc telegram-bot-token) || { echo "Keychain telegram-bot-token is missing" >&2; exit 1; }
       curl -fsS -X POST "https://api.telegram.org/bot${tok}/$1" "${@:2}"; }
info() { tg getWebhookInfo | $PY -c 'import json,sys; r=json.load(sys.stdin)["result"]; print("webhook:", r.get("url") or "(none, the Mac reads Telegram)"); print("waiting updates:", r.get("pending_update_count")); print("last error:", r.get("last_error_message") or "none")'; }

case "${1:-on}" in
  check) info; exit 0 ;;
  off)   tg deleteWebhook -o /dev/null && echo "Webhook removed: the Mac reads Telegram itself again."; exit 0 ;;
  on)    ;;
  *)     echo "usage: $0 [on|check|off]" >&2; exit 2 ;;
esac

chat=$(kc telegram-chat-id) || { echo "Keychain telegram-chat-id is missing" >&2; exit 1; }
# `wrangler whoami` exits 0 even when signed out, so read what it says; wrangler commands run in a pipe below
# are non-interactive and refuse to work without a saved sign-in (29 Dec 2026).
signed_in() { "${W[@]}" whoami 2>&1 | grep -qi "you are logged in"; }
signed_in || "${W[@]}" login
signed_in || { echo "Not signed in to Cloudflare. Run: npx --yes wrangler@4.177.0 login, then this script again." >&2; exit 1; }

# 1. D1 database (created once) and its tables (safe to apply again)
id() { "${W[@]}" d1 list --json 2>/dev/null | $PY -c 'import json,sys
try: print(next((d["uuid"] for d in json.load(sys.stdin) if d["name"]=="watchfloor-desk"), ""))
except ValueError: print("")'; }
db=$(id); [[ -n "$db" ]] || { "${W[@]}" d1 create watchfloor-desk >/dev/null; db=$(id); }
[[ -n "$db" ]] || { echo "Could not create or find the D1 database watchfloor-desk (see wrangler's message above)." >&2; exit 1; }
tmp=$(mktemp -d); cfg="$tmp/wrangler.toml"
trap 'rm -rf "$tmp"' EXIT
sed "s/SET_BY_DESK_SETUP/$db/; s#^main = \"worker.mjs\"#main = \"$PWD/desk/worker.mjs\"#" desk/wrangler.toml > "$cfg"
"${W[@]}" d1 execute watchfloor-desk --remote --file desk/schema.sql --config "$cfg" >/dev/null

# 2. Secrets, made here once and kept in the Keychain: the webhook secret, the Mac's token, and the Actions token
#    (also stored as the GitHub secret DESK_API_TOKEN through gh, which reads it from stdin; nothing is printed).
for name in desk-webhook-secret desk-queue-token desk-actions-token; do
  kc "$name" >/dev/null || $PY -c "import secrets; from digest.linkedin import save_secret; save_secret('$name', secrets.token_hex(32))"
done
"${W[@]}" deploy --config "$cfg" >/dev/null       # the script must exist before its secrets can be set
kc desk-webhook-secret | "${W[@]}" secret put WEBHOOK_SECRET --config "$cfg" >/dev/null
kc desk-queue-token    | "${W[@]}" secret put MAC_TOKEN      --config "$cfg" >/dev/null
kc desk-actions-token  | "${W[@]}" secret put ACTIONS_TOKEN  --config "$cfg" >/dev/null
kc desk-actions-token  | gh secret set DESK_API_TOKEN --repo parijat007/parijat007.github.io
print -rn -- "$chat"   | "${W[@]}" secret put OWNER_CHAT_ID  --config "$cfg" >/dev/null
if ! "${W[@]}" secret list --config "$cfg" | grep -q '"GITHUB_TOKEN"'; then
  echo "Paste the fine-grained GitHub token (this repository only; Actions: Read and write; nothing else)."
  echo "The input is hidden and goes straight into the Worker."
  "${W[@]}" secret put GITHUB_TOKEN --config "$cfg"
fi

# 3. Deploy and point Telegram at it
url=$("${W[@]}" deploy --config "$cfg" 2>&1 | grep -Eo 'https://watchfloor-desk\.[a-z0-9-]+\.workers\.dev' | head -1)
[[ -n "$url" ]] || { echo "deploy did not report the Worker's URL" >&2; exit 1; }
tg setWebhook --data-urlencode "url=$url/telegram" --data-urlencode "secret_token=$(kc desk-webhook-secret)" \
   --data-urlencode 'allowed_updates=["message","callback_query"]' -o /dev/null
info
echo
echo "Done. Set this in config.yaml (it is not a secret), so the Mac reads its queue:"
echo "  desk:"
echo "    worker_url: \"$url\""
