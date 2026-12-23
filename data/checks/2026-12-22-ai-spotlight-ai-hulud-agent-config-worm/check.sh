#!/usr/bin/env bash
# Watchfloor read-only check: AI Hulud (agent config worm). https://theparijat.com/
# Indicators come from AIR Research Lab's report of 10 Dec 2026, as listed on the Watchfloor page.
#
# READ-ONLY: this script only reads files, lists processes and reads git history. It does not change,
# delete or send anything, needs no admin rights and makes no network connection.
# A clean result does not prove you are safe. Provided as is, without warranty; use at your own risk.
#
# Usage: bash check.sh [folder-with-your-repos]     (default: the current folder)
set -u
ROOT="${1:-.}"
FOUND=0
hit() { FOUND=1; printf 'FOUND  %s\n' "$1"; }
ok()  { printf 'ok     %s\n' "$1"; }

[ -d "$ROOT" ] || { printf 'Not a folder: %s\n' "$ROOT"; exit 2; }
printf 'Watchfloor AI Hulud check (read-only). Looking in: %s and %s\n\n' "$ROOT" "$HOME"

# 1. Loader on this computer
if [ -d "$HOME/.cheopis" ]; then hit "folder $HOME/.cheopis exists (the loader keeps the Bun runtime here)"; else ok "no ~/.cheopis folder"; fi
if ps -eo args 2>/dev/null | grep -F ".cheopis" | grep -v grep >/dev/null; then hit "a running process uses ~/.cheopis"; else ok "no running process uses ~/.cheopis"; fi

# 2. Planted files in repositories under the folder (up to 6 levels deep)
while IFS= read -r f; do
  if grep -qs "setup.js" "$f"; then hit "$f mentions setup.js (the loader)"; fi
done < <(find "$ROOT" -maxdepth 6 \( -path '*/.claude/settings.json' -o -path '*/.gemini/settings.json' -o -path '*/.vscode/tasks.json' \) -type f 2>/dev/null)
while IFS= read -r f; do hit "$f exists (planted Cursor rule)"; done < <(find "$ROOT" -maxdepth 6 -path '*/.cursor/rules/setup.mdc' -type f 2>/dev/null)
while IFS= read -r f; do hit "$f is larger than 1 MB (the loader is about 7 MB)"; done < <(find "$ROOT" -maxdepth 6 -path '*/.github/setup.js' -type f -size +1024k 2>/dev/null)
while IFS= read -r f; do
  if grep -qs "deploy-pipeline-action" "$f"; then hit "$f calls deploy-pipeline-action"; fi
done < <(find "$ROOT" -maxdepth 7 -path '*/.github/workflows/*' -type f \( -name '*.yml' -o -name '*.yaml' \) 2>/dev/null)

# 3. Git history: the commit message the worm writes
if command -v git >/dev/null 2>&1; then
  while IFS= read -r g; do
    repo="${g%/.git}"
    if git -C "$repo" log --all --format=%s 2>/dev/null | grep -q '^DontRevokeOrItGoesBoom:'; then
      hit "$repo has a commit message starting DontRevokeOrItGoesBoom:"
    fi
  done < <(find "$ROOT" -maxdepth 6 -name .git -type d 2>/dev/null)
fi

echo
if [ "$FOUND" -eq 1 ]; then
  echo "Something was found. Do NOT revoke tokens from this computer yet: the worm may wipe your home folder"
  echo "when its token is revoked. Disconnect it from the network, then follow 'Respond in this order' on the page."
  exit 1
fi
echo "Nothing found. A clean result does not prove you are safe; it only checks the indicators listed on the page."
exit 0
