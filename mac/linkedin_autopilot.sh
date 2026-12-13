#!/bin/zsh
# launchd, every 10 minutes: pick up new notes from GitHub, draft them, act on /post and /skip replies in Telegram.
cd "${0:A:h:h}"
[[ "$(git branch --show-current)" == main ]] || exit 1
git fetch -q origin main && git merge --ff-only -q origin/main || exit 1
export WF_SHARED_DESK=1
# listen for taps for 9 of every 10 minutes, so Publish and Post act within seconds (hand runs read once and exit)
export WF_DESK_LISTEN_S=540
exec /bin/zsh mac/linkedin.sh autopilot
