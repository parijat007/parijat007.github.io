#!/bin/zsh
# Install or remove this Mac's scheduled jobs: the 5:45 AM Eastern brief, the hourly watch backstop, the Telegram
# desk (LinkedIn autopilot) and a daily wake one minute after the brief time. Watchfloor runs on one Mac.
# launchd and pmset use the Mac's own clock, so the times are worked out from Eastern time here: after travel or a
# time-zone change, run `zsh mac/schedule.sh on` again.
#   zsh mac/schedule.sh status
#   zsh mac/schedule.sh on
#   zsh mac/schedule.sh off
set -euo pipefail
REPO_DIR="${0:A:h:h}"
cd "$REPO_DIR"
PY=.venv/bin/python
AGENTS=(daily watch linkedin)
cmd="${1:-status}"

# Local hour, minute and wake time for 5:45 AM in America/New_York today (the wake is one minute later, so launchd
# runs the brief the moment the Mac wakes; a wake before the brief time lets it fall back asleep first).
read -r BH BM WAKE <<< "$($PY - <<'PY'
from datetime import datetime, timedelta
from zoneinfo import ZoneInfo
et = datetime.now(ZoneInfo("America/New_York")).replace(hour=5, minute=45, second=0, microsecond=0)
local = et.astimezone()
print(local.hour, local.minute, (local + timedelta(minutes=1)).strftime("%H:%M:00"))
PY
)"

case "$cmd" in
status)
  echo "brief time on this Mac's clock: $(printf '%02d:%02d' $BH $BM) (5:45 AM Eastern)"
  echo "scheduled jobs here:"; launchctl list | grep com.watchfloor || echo "  none"
  echo "wake schedule:"; pmset -g sched | grep -i wake || echo "  none"
  ;;
on)
  for a in daily watch; do
    sed -e "s#__REPO_DIR__#${REPO_DIR}#" -e "s#__HOUR__#${BH}#" -e "s#__MINUTE__#${BM}#" \
      mac/com.watchfloor.$a.plist > ~/Library/LaunchAgents/com.watchfloor.$a.plist
    launchctl bootout "gui/$(id -u)/com.watchfloor.$a" 2>/dev/null || true
    launchctl bootstrap "gui/$(id -u)" ~/Library/LaunchAgents/com.watchfloor.$a.plist
  done
  echo "   Brief at $(printf '%02d:%02d' $BH $BM) on this Mac's clock (5:45 AM Eastern)"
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
  echo "   Daily wake at ${WAKE} on this Mac's clock, one minute after the brief time (needs your Mac password; keep the Mac on power)"
  sudo pmset repeat wakeorpoweron MTWRFSU "${WAKE}"
  echo "Scheduled. Test with: zsh mac/run_brief.sh && tail -50 ~/Library/Logs/watchfloor.log"
  ;;
off)
  for a in $AGENTS; do
    launchctl bootout "gui/$(id -u)/com.watchfloor.$a" 2>/dev/null || true
    rm -f ~/Library/LaunchAgents/com.watchfloor.$a.plist
  done
  echo "   Scheduled jobs removed. Cancelling the daily wake (needs your Mac password)"
  sudo pmset repeat cancel
  ;;
*)
  sed -n 2,8p "$0"; exit 2 ;;
esac
