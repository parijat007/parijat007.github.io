#!/bin/zsh
# Both Macs use the same account. Only macOS reads a secret from the terminal.
set -euo pipefail
cd "${0:A:h:h}"
case "${1:-doctor}" in
  doctor|provision) ;;
  enable-standby)
    [[ "$(git branch --show-current)" == main ]] || { echo "Use the deployed main checkout"; exit 1; }
    for service in drafts-token telegram-bot-token telegram-chat-id linkedin-access-token linkedin-person-urn; do
      security find-generic-password -a watchfloor -s "$service" >/dev/null 2>&1 || { echo "$service missing"; exit 1; }
    done
    agent=com.watchfloor.linkedin
    file="$HOME/Library/LaunchAgents/$agent.plist"
    mkdir -p "$HOME/Library/LaunchAgents"
    sed "s#__REPO_DIR__#$PWD#g" "mac/$agent.plist" > "$file"
    plutil -lint "$file"
    launchctl bootout "gui/$(id -u)/$agent" 2>/dev/null || true
    launchctl bootstrap "gui/$(id -u)" "$file"
    exit 0 ;;

  enable-resume) mkdir -p "$HOME/.watchfloor/press"; touch "$HOME/.watchfloor/press/resume-approved"; exit 0 ;;
  disable-resume) unlink "$HOME/.watchfloor/press/resume-approved"; exit 0 ;;
  run) exec .venv/bin/python -m digest.press_queue ;;
  *) echo "usage: zsh mac/press.sh [doctor|provision|run|enable-standby|enable-resume|disable-resume]" >&2; exit 2 ;;
esac
if [[ "${1:-}" == provision && ! -t 0 ]]; then
  echo "Provisioning requires a local terminal." >&2
  exit 2
fi
for service in gemini-apikey drafts-token telegram-bot-token telegram-chat-id linkedin-client-id linkedin-client-secret linkedin-access-token linkedin-person-urn; do
  if security find-generic-password -a watchfloor -s "$service" >/dev/null 2>&1; then
    echo "$service present"
  elif [[ "${1:-}" == provision && "$service" != linkedin-access-token && "$service" != linkedin-person-urn ]]; then
    echo "Save missing $service in the login Keychain"
    security add-generic-password -a watchfloor -s "$service" -w
  else
    echo "$service missing"
  fi
done
if [[ "${1:-}" == provision ]]; then
  mkdir -p "$HOME/Watchfloor Inbox"
  if ! security find-generic-password -a watchfloor -s linkedin-access-token >/dev/null 2>&1 ||
     ! security find-generic-password -a watchfloor -s linkedin-person-urn >/dev/null 2>&1; then
    zsh mac/linkedin.sh auth
  fi
fi
.venv/bin/python -m digest.registry check
.venv/bin/python -m digest.duty status
.venv/bin/python -m digest.press_desk reviewers
