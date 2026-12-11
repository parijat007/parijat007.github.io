#!/bin/zsh
# Put this Mac on or off duty. The duty Mac runs the scheduled jobs: the 5:45 brief, the hourly watch backstop,
# the Telegram desk (LinkedIn autopilot) and the 5:46 wake. Only one Mac may hold duty (record: private store,
# ops/duty.json), so nothing runs twice. Any Mac can be used for interactive work.
#   zsh mac/duty.sh status
#   zsh mac/duty.sh on [--force]     # --force only if the other Mac is lost or wiped
#   zsh mac/duty.sh off
set -euo pipefail
REPO_DIR="${0:A:h:h}"
cd "$REPO_DIR"
PY=.venv/bin/python
AGENTS=(daily watch linkedin)
cmd="${1:-status}"

case "$cmd" in
status)
  $PY -m digest.duty status
  echo "scheduled jobs here:"; launchctl list | grep com.watchfloor || echo "  none"
  echo "wake schedule:"; pmset -g sched | grep -i wake || echo "  none"
  ;;
on)
  $PY -m digest.duty claim ${2:-}
  for a in daily watch; do
    sed "s#__REPO_DIR__#${REPO_DIR}#" mac/com.watchfloor.$a.plist > ~/Library/LaunchAgents/com.watchfloor.$a.plist
    launchctl bootout "gui/$(id -u)/com.watchfloor.$a" 2>/dev/null || true
    launchctl bootstrap "gui/$(id -u)" ~/Library/LaunchAgents/com.watchfloor.$a.plist
  done
  # Telegram desk and LinkedIn autopilot: only once signed in with ./mac/linkedin.sh auth
  if security find-generic-password -a watchfloor -s linkedin-access-token >/dev/null 2>&1; then
    sed "s#__REPO_DIR__#${REPO_DIR}#" mac/com.watchfloor.linkedin.plist > ~/Library/LaunchAgents/com.watchfloor.linkedin.plist
    launchctl bootout "gui/$(id -u)/com.watchfloor.linkedin" 2>/dev/null || true
    launchctl bootstrap "gui/$(id -u)" ~/Library/LaunchAgents/com.watchfloor.linkedin.plist
    echo "   Telegram desk on (every 10 min; log /tmp/watchfloor.linkedin.log)"
    CFG="$HOME/Library/Application Support/Claude/claude_desktop_config.json"
    mkdir -p "$(dirname "$CFG")"
    $PY - "$CFG" "${REPO_DIR}/mac/linkedin_mcp.sh" <<'PY'
import json, sys, pathlib
cfg, script = pathlib.Path(sys.argv[1]), sys.argv[2]
try:
    data = json.loads(cfg.read_text()) if cfg.exists() and cfg.read_text().strip() else {}
except ValueError:
    sys.exit(f"   {cfg} is not valid JSON; left unchanged. Add the watchfloor-linkedin server by hand (mac/LINKEDIN.md).")
data.setdefault("mcpServers", {})["watchfloor-linkedin"] = {"command": "/bin/zsh", "args": [script]}
cfg.write_text(json.dumps(data, indent=2))
PY
    echo "   LinkedIn MCP server registered: quit and reopen the Claude desktop app to load it"
  fi
  echo "   Wake at 5:46 daily, just after the 5:45 brief time, so launchd runs the missed brief the moment the Mac wakes (needs your Mac password; the Mac must be on power)"
  sudo pmset repeat wakeorpoweron MTWRFSU 05:46:00
  echo "On duty. Test with: zsh mac/run_brief.sh && tail -50 ~/Library/Logs/watchfloor.log"
  ;;
off)
  for a in $AGENTS; do
    launchctl bootout "gui/$(id -u)/com.watchfloor.$a" 2>/dev/null || true
    rm -f ~/Library/LaunchAgents/com.watchfloor.$a.plist
  done
  echo "   Scheduled jobs removed. Cancelling the daily wake (needs your Mac password)"
  sudo pmset repeat cancel
  $PY -m digest.duty release
  ;;
*)
  sed -n 2,7p "$0"; exit 2 ;;
esac
