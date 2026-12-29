# Cloud desk: Publish and Drop with the Mac off

A note's **Publish** or **Drop** tap in Telegram is handled in the cloud, whether the Mac is on or not:

```
tap ─▶ Cloudflare Worker (desk/worker.mjs, free plan) ─▶ GitHub "Cloud desk" (desk.yml) ─▶ deploy ─▶ Channel publisher
        checks Telegram's secret header and your chat       fetches the draft, publishes
        records the tap once in D1                           only if its hash matches
        answers "Got it" at once
```

- **Exact text.** Each notice's buttons carry a hash of the draft. If the draft changed after the notice, nothing is
  published and you are told why.
- **Once only.** Each tap is recorded in D1, so a double tap or a Telegram retry starts the desk once. Publishing a
  note that is already on the site does nothing.
- **Still on the Mac:** LinkedIn Post and Skip, page reminders, the Press desk, typed commands, and buttons on
  notices sent before this change. The Worker queues these, and the Mac picks them up when it is on.
- **About 3 to 4 minutes** from tap to channel post: about 30 seconds for the desk, about 2 to deploy, then the post
  as soon as the page is live.

## One-time setup (on the Mac, about 10 minutes)

1. **GitHub token for the Worker.** GitHub → Settings → Developer settings → Fine-grained tokens → Generate:
   repository `parijat007/parijat007.github.io` only; **Actions: Read and write**; nothing else. Expiry 90 days
   (set a reminder). Keep it on screen; the script asks for it once, with hidden input.
2. **Run** `./mac/desk_setup.sh`. Sign in to Cloudflare in the browser when asked. On the first deploy, Cloudflare may
   ask you to pick a free `workers.dev` subdomain. The script then:
   - creates the D1 database and its tables;
   - makes the webhook secret and the Mac's queue token, and keeps both in the Keychain;
   - sets the Worker's secrets, deploys it, and points Telegram's webhook at it.
3. **Set** `desk.worker_url` in `config.yaml` to the URL the script prints (it is not a secret), so the Mac reads its
   queue.
4. **Test.** Tap Publish on the next draft notice. Within about a minute you should see "Published from the cloud",
   then the page, then the channel post. `./mac/desk_setup.sh check` shows the webhook's state and last error.

## Rollback

`./mac/desk_setup.sh off` removes the webhook. The Mac reads Telegram itself again on its next run, as before.
Nothing else needs changing.

## Where the secrets live

| Secret | Where | Used for |
|---|---|---|
| Webhook secret | Keychain `desk-webhook-secret`, Worker `WEBHOOK_SECRET` | Telegram proves a request is from Telegram |
| Mac queue token | Keychain `desk-queue-token`, Worker `MAC_TOKEN` | The Mac reads its queue |
| GitHub token (Actions only, this repo) | Worker `GITHUB_TOKEN` | The Worker starts the Cloud desk |
| Telegram chat id | Keychain `telegram-chat-id`, Worker `OWNER_CHAT_ID` | Only your private chat counts |

The Worker holds no Telegram bot token and no Cloudflare token. It answers a tap in its webhook reply instead.
