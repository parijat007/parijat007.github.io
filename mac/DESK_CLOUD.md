# Cloud desk: Publish and Drop with the Mac off

A note's **Publish** or **Drop** tap in Telegram is handled in the cloud, whether the Mac is on or not:

```
tap ─▶ Cloudflare Worker + D1 (desk/worker.mjs, free plan) ─▶ GitHub "Cloud desk" (desk.yml) ─▶ deploy ─▶ Channel publisher
        Telegram's secret header, your private chat only      claims every pending approval,
        keeps the tap as a pending approval in D1             publishes only the exact text
        answers "Got it" at once                              you tapped (full SHA-256)
```

- **Nothing is lost.** D1 is the queue. Every Cloud desk run completes every pending approval, so a run GitHub
  drops loses nothing, and the Worker checks every 2 minutes and starts the desk again while anything is pending.
  A failure goes back to the queue, up to 3 attempts, and is then marked failed and reported. Nothing is deleted.
- **One decision per draft.** Publish and Drop, or the cloud and the Mac, can never both act on a draft: D1 allows
  one decision per draft. A second tap says what was already decided.
- **Exact text.** Each notice ends with the draft's full SHA-256. If the draft changed after the notice, nothing is
  published and you are told why.
- **The Mac** asks the Worker before it acts on a note, skips notes already on the site, and marks its own copies of
  drafts the cloud published while it was off.
- **Monitoring.** The hourly Unblock agent reports, once each, an approval stuck for 10 minutes or more, a failed
  approval, a Worker that does not answer, Telegram webhook errors, and content not deployed after 30 minutes.
- **Limits.** At most 20 approvals in 10 minutes; more are refused, not queued. Requests without the right secret
  or token are refused before anything is read or written.
- **Still on the Mac:** LinkedIn Post and Skip, page reminders, the Press desk, typed commands, and buttons on
  notices sent before this change. The Worker queues these, and the Mac picks them up when it is on.
- **About 3 to 4 minutes** from tap to channel post.

## One-time setup (on the Mac, about 10 minutes)

1. **GitHub token for the Worker.** GitHub → Settings → Developer settings → Fine-grained tokens → Generate:
   repository `parijat007/parijat007.github.io` only; **Actions: Read and write**; nothing else. Expiry 90 days
   (set a reminder). Keep it on screen; the script asks for it once, with hidden input.
2. **Run** `./mac/desk_setup.sh`. Sign in to Cloudflare in the browser when asked. On the first deploy, Cloudflare may
   ask you to pick a free `workers.dev` subdomain. `gh` must be signed in (it is used to store one GitHub secret).
   The script then:
   - creates the D1 database and its tables;
   - makes the webhook secret, the Mac's token and the Actions token, and keeps them in the Keychain;
   - stores the Actions token as the GitHub secret `DESK_API_TOKEN`;
   - sets the Worker's secrets, deploys it with its 2-minute check, and points Telegram's webhook at it.
3. **Set** `desk.worker_url` in `config.yaml` to the URL the script prints (it is not a secret), so the Mac reads its
   queue.
4. **Test with the Mac off.** Put the Mac to sleep, then tap Publish on the next draft notice. Within about a minute
   you should see "Published from the cloud", then the page, then the channel post. Tap Drop on the same notice: it
   should say the note was already decided. `./mac/desk_setup.sh check` shows the webhook's state and last error.

## Rollback

`./mac/desk_setup.sh off` removes the webhook. The Mac reads Telegram itself again on its next run, as before.
Nothing else needs changing.

## Where the secrets live

| Secret | Where | Used for |
|---|---|---|
| Webhook secret | Keychain `desk-webhook-secret`, Worker `WEBHOOK_SECRET` | Telegram proves a request is from Telegram |
| Mac token | Keychain `desk-queue-token`, Worker `MAC_TOKEN` | The Mac reads its queue and records its decisions |
| Actions token | Keychain `desk-actions-token`, GitHub secret `DESK_API_TOKEN`, Worker `ACTIONS_TOKEN` | Cloud desk runs claim approvals; the Unblock agent reads health |
| GitHub token (Actions read and write, this repo only) | Worker `GITHUB_TOKEN` | The Worker starts the Cloud desk |
| Telegram chat id | Keychain `telegram-chat-id`, Worker `OWNER_CHAT_ID` | Only your private chat counts |

The Worker holds no Telegram bot token and no Cloudflare token. It answers a tap in its webhook reply instead.
