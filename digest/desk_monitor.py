"""Checks on the publish path, run by the hourly Unblock agent (digest/unblock.py), each reported once.

- Cloud desk: an approval open for 10 to 70 minutes (stuck: the Worker restarts the desk every 2 minutes), an
  approval that failed in the last hour, a Worker that does not answer.
- Telegram webhook: not pointing at the Worker, an error in the last hour, updates piling up.
- Site: content committed 30 to 90 minutes ago and still not deployed.
- LinkedIn: the cloud's sign-in expires within 7 days, or has expired (once a day, at 14 UTC).
The time windows are one hour wide, and the agent runs about hourly, so a problem is reported once, not every hour.
Nothing here changes anything; it only reports. No token or URL with a token is ever logged.
"""
from __future__ import annotations

import logging
import os
from datetime import datetime, timedelta, timezone

import requests

log = logging.getLogger("digest.desk_monitor")


def check(now: datetime, worker_url: str, health: dict | None, webhook: dict | None,
          data_at: datetime | None, deploy_at: datetime | None, linkedin_expires: str = "") -> list[str]:
    out = []
    if linkedin_expires and now.hour == 14:
        try:
            left = (datetime.fromisoformat(linkedin_expires).date() - now.date()).days
        except ValueError:
            left = None
        if left is not None and left <= 7:
            out.append(("LinkedIn sign-in for cloud posting has expired: " if left < 0 else
                        f"LinkedIn sign-in for cloud posting expires in {left} day(s) ({linkedin_expires}): ")
                       + "run ./mac/linkedin.sh auth on the Mac with gh signed in; it updates the cloud too.")
    if worker_url:
        if health is None:
            out.append("Cloud desk: the Worker did not answer its health check, so Publish and Drop may not work. "
                       "Check it with ./mac/desk_setup.sh check.")
        else:
            m = health.get("oldest_open_min")
            if m is not None and 10 <= m < 70:
                out.append(f"Cloud desk: {health.get('pending', 0) + health.get('claimed', 0)} approval(s) open for "
                           f"{m} minutes. The Worker restarts the desk every 2 minutes, so something is stuck: see the "
                           f"latest Cloud desk run in Actions.")
            if health.get("failed_last_hour"):
                out.append(f"Cloud desk: {health['failed_last_hour']} approval(s) failed after 3 attempts in the last "
                           f"hour. Nothing was published for them; tap Publish again once the cause is fixed.")
        if webhook is not None:
            if webhook.get("url") != f"{worker_url}/telegram":
                out.append("Telegram's webhook is not pointing at the cloud desk, so taps may wait for the Mac. Run "
                           "./mac/desk_setup.sh, or clear desk.worker_url if you turned the cloud desk off on purpose.")
            err = webhook.get("last_error_date")
            if err and now - datetime.fromtimestamp(err, timezone.utc) < timedelta(hours=1):
                out.append(f"Telegram could not deliver taps to the cloud desk in the last hour: "
                           f"{str(webhook.get('last_error_message') or 'no reason given')[:120]}")
            if (webhook.get("pending_update_count") or 0) > 10:
                out.append(f"Telegram has {webhook['pending_update_count']} taps waiting for the cloud desk.")
    if data_at and (deploy_at is None or deploy_at < data_at) and \
            timedelta(minutes=30) <= now - data_at < timedelta(minutes=90):
        out.append(f"Site: content committed {int((now - data_at).total_seconds() // 60)} minutes ago is still not "
                   f"deployed. See the latest deploy run in Actions.")
    return out


def _ts(s: str) -> datetime:
    return datetime.fromisoformat(s.replace("Z", "+00:00"))


def run(repo: str, now: datetime, gh, cfg: dict) -> list[str]:
    """Gather what check() needs. Any one source failing is treated as 'unknown', never as a crash."""
    worker = ((cfg.get("desk") or {}).get("worker_url") or "").rstrip("/")
    health = webhook = data_at = deploy_at = None
    if worker:
        try:
            r = requests.get(f"{worker}/health", timeout=30,
                             headers={"Authorization": f"Bearer {os.environ.get('DESK_API_TOKEN', '')}"})
            health = r.json() if r.ok else None
        except (requests.RequestException, ValueError):
            health = None
        tok = os.environ.get("TELEGRAM_BOT_TOKEN")
        if tok:
            try:
                webhook = requests.get(f"https://api.telegram.org/bot{tok}/getWebhookInfo", timeout=30).json().get("result")
            except (requests.RequestException, ValueError):
                log.warning("desk monitor: Telegram did not answer getWebhookInfo")
    try:
        c = gh("GET", f"/repos/{repo}/commits?path=data&per_page=1")
        data_at = _ts(c[0]["commit"]["committer"]["date"]) if c else None
        d = gh("GET", f"/repos/{repo}/deployments?environment=github-pages&per_page=1")
        deploy_at = _ts(d[0]["created_at"]) if d else None
    except (RuntimeError, KeyError, IndexError, ValueError):
        data_at = None                                   # unknown: say nothing rather than guess
    return check(now, worker, health, webhook, data_at, deploy_at, os.environ.get("LINKEDIN_TOKEN_EXPIRES", ""))
