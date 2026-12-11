# Restoring Watchfloor

Three independent copies exist:

| Copy | Where | How fresh |
|---|---|---|
| GitHub repo | github.com/parijat007/parijat007.github.io | live |
| Mac clone | `~/watchfloor` (pulled every morning by the brief run) | daily |
| Weekly bundles | GitHub: **Actions → Weekly backup → latest run → Artifacts** (90 days). Mac: `~/watchfloor-backups/` (last 8 Sundays) | weekly |

A bundle holds every branch, commit, brief, watch entry and state file. Secrets are **not** in it: they live in GitHub's
repository secrets and the Mac Keychain.

## Restore into a new or emptied repository

```
git clone ~/watchfloor-backups/watchfloor-YYYY-MM-DD.bundle watchfloor-restore
cd watchfloor-restore
git remote set-url origin https://github.com/parijat007/parijat007.github.io.git
git push origin --all
```

For a GitHub artifact, download the zip, unzip it, check `sha256sum -c watchfloor-*.bundle.sha256`, then clone the bundle as above.

## Then

1. Re-add the repository secrets (Settings → Secrets and variables → Actions): `TELEGRAM_BOT_TOKEN`, `TELEGRAM_CHAT_ID`,
   `GEMINI_API_KEY`, `GROQ_API_KEY`, `CLOUDFLARE_ACCOUNT_ID`, `CLOUDFLARE_API_TOKEN`, `OPENROUTER_API_KEY`, `NVD_API_KEY`,
   and `VULNCHECK_API_KEY` if used.
2. Settings → Pages → Source: **GitHub Actions**; custom domain `theparijat.com`, Enforce HTTPS.
3. Run **Cloud brief** and **Hourly watch** once by hand (Actions → workflow → Run workflow) and check the site.
4. If the repository moved, update the three cron-job.org jobs' URLs and make a new fine-grained token for them.

## Two Macs: which one is on duty

Either Mac can be used for interactive work. Only the duty Mac runs the scheduled jobs (5:45 brief, hourly watch
backstop, Telegram desk, 5:46 wake), so nothing runs twice. The record is `ops/duty.json` in the private store.

- See it: `zsh mac/duty.sh status`
- Hand over: `zsh mac/duty.sh off` on the old Mac, then `zsh mac/duty.sh on` on the new one.
- Old Mac lost or wiped: `zsh mac/duty.sh on --force` on the new one.

`mac/setup.sh` only installs scheduled jobs through `duty.sh on`, so running it on a second Mac sets up the code and
keys without starting a second desk. Paid and quota-limited model jobs (Press reviews) also belong on the duty Mac:
each Mac keeps its own spend ledger and daily attempt counts until those move to the private store.
