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

## LinkedIn from the cloud (off until you turn it on)

The M1 still drafts every post, runs the code checks and the judge (a second model), and draws the image. With
`linkedin.cloud_publish: true`, a draft that passes them is also stored, exactly as shown to you, in the private
drafts store, and its notice ends with `Post SHA-256: ...`. Tapping **Post** then publishes it from the cloud, Mac on
or off, through the **Cloud LinkedIn** workflow:

- **Exact post.** It goes out only if the text, image, alt text and destination (your profile) hash to what you
  tapped, the page it links to is live, and the code checks still pass.
- **Once per piece.** Before posting, the Mac and the cloud both create a marker for the piece in the drafts store;
  GitHub lets only one create it. A second tap, the Mac waking up, or another draft of the same piece cannot post
  it again.
- **Unknown outcomes are never retried.** If LinkedIn does not answer, the post is marked unknown and you are asked
  to check your profile.
- **Checked after posting.** The post is read back, but LinkedIn restricts reading personal posts, so the receipt
  usually says "unverifiable". The Company Page repost stays a reminder with Done / Skip, as before.
- **When the M1 wakes,** drafts the cloud posted are marked published on the Mac, with a receipt.
- Drafts the judge could not check (no second model answered) keep the old Mac-only buttons.

### Turn it on

1. Run `./mac/linkedin.sh auth` with `gh` signed in. Besides the Keychain, it stores the sign-in as the `linkedin`
   Environment's secrets `LINKEDIN_ACCESS_TOKEN` and `LINKEDIN_PERSON_URN`, and the expiry date as the repository
   variable `LINKEDIN_TOKEN_EXPIRES`. Nothing is printed. Renewing later works the same way.
2. In GitHub → Settings → Environments → `linkedin` (only you can change these; agents never do):
   - **Deployment branches:** `main` only.
   - **Required reviewers** (optional): yourself. Each cloud post then waits for one more approval in GitHub; the
     notes desk is not affected, because it runs in a different workflow.
   - Protect `main` and make yourself code owner of `.github/workflows/`, so no change to `linkedin.yml` lands
     without your review.
3. Set `linkedin.cloud_publish: true` in `config.yaml`.
4. Test with the Mac asleep: tap Post on the next draft that shows `Post SHA-256`. You should get "Posted to your
   LinkedIn profile from the cloud", then the Company Page reminder.

The monitor warns at 14 UTC each day from 7 days before the sign-in expires.

## Rollback

`./mac/desk_setup.sh off` removes the webhook. The Mac reads Telegram itself again on its next run, as before.
Nothing else needs changing. To stop cloud LinkedIn posting only, set `linkedin.cloud_publish: false`: new notices then carry the
Mac-only buttons again.

## Where the secrets live

| Secret | Where | Used for |
|---|---|---|
| Webhook secret | Keychain `desk-webhook-secret`, Worker `WEBHOOK_SECRET` | Telegram proves a request is from Telegram |
| Mac token | Keychain `desk-queue-token`, Worker `MAC_TOKEN` | The Mac reads its queue and records its decisions |
| Actions token | Keychain `desk-actions-token`, GitHub secret `DESK_API_TOKEN`, Worker `ACTIONS_TOKEN` | Cloud desk runs claim approvals; the Unblock agent reads health |
| GitHub token (Actions read and write, this repo only) | Worker `GITHUB_TOKEN` | The Worker starts the Cloud desk |
| Telegram chat id | Keychain `telegram-chat-id`, Worker `OWNER_CHAT_ID` | Only your private chat counts |
| LinkedIn sign-in | Keychain, and the `linkedin` Environment's secrets (Cloud LinkedIn job only) | Posting your approved posts from the cloud |

The Worker holds no Telegram bot token and no Cloudflare token. It answers a tap in its webhook reply instead.
