// Watchfloor cloud desk: the Telegram webhook, on Cloudflare Workers (free plan) with D1.
//
// POST /telegram     Telegram's webhook. Accepted only with Telegram's secret header and only from the owner's
//                    private chat. Each update is recorded once (D1, keyed on update_id), so a Telegram retry or a
//                    double tap does nothing. A note's Publish or Drop (button data no|nd:<handle>:<content hash>, or
//                    "publish"/"drop" typed as a reply to that notice) starts .github/workflows/desk.yml, at most once
//                    per draft, hash and action. Everything else waits for the Mac in a queue.
// GET  /getUpdates   The Mac's read of that queue, in Telegram's getUpdates shape and offset rule (digest/linkedin.py).
//                    Bearer MAC_TOKEN.
//
// Secrets (wrangler secret put): WEBHOOK_SECRET, GITHUB_TOKEN (fine-grained: this repository, Actions read and write,
// nothing else), MAC_TOKEN. Vars (wrangler.toml): OWNER_CHAT_ID, REPO. No secret is ever logged or returned. The
// Worker holds no Telegram bot token: it answers a tap through the webhook response itself.

const APPROVAL = /^(no|nd):([0-9a-f]{12}):([0-9a-f]{16})$/;
const APPROVE = /^(?:publish|post|yes|approve|approved|go|go ahead|ok)(?:\s+(?:it|now|it now))?\s*[.!]*$/i;
const DROP = /^(?:skip|drop|no)\s*[.!]*$/i;

export default {
  async fetch(request, env) {
    return handle(request, env, fetch);
  },
};

export async function handle(request, env, fetchFn) {
  const path = new URL(request.url).pathname;
  if (path === "/telegram" && request.method === "POST") return telegram(request, env, fetchFn);
  if (path === "/getUpdates" && request.method === "GET") return macQueue(request, env);
  return new Response("not found", { status: 404 });
}

function same(a, b) {
  // constant-time comparison of two strings (a wrong secret takes as long as a right one)
  a = String(a || "");
  b = String(b || "");
  let diff = a.length ^ b.length;
  for (let i = 0; i < Math.max(a.length, b.length); i++) diff |= (a.charCodeAt(i) || 0) ^ (b.charCodeAt(i) || 0);
  return diff === 0 && a.length > 0;
}

const json = (body, status = 200) =>
  new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });

// What a tap or reply asks the cloud to do: {action, key, sha} or null (the Mac handles it).
export function approval(update) {
  const q = update.callback_query;
  if (q) {
    const m = APPROVAL.exec(q.data || "");
    return m ? { action: m[1] === "no" ? "publish" : "drop", key: m[2], sha: m[3] } : null;
  }
  const msg = update.message || {};
  const text = (msg.text || "").trim();
  if (!APPROVE.test(text) && !DROP.test(text)) return null;
  const rows = ((msg.reply_to_message || {}).reply_markup || {}).inline_keyboard || [];
  for (const row of rows) for (const b of row) {
    const m = APPROVAL.exec(b.callback_data || "");
    if (m) return { action: APPROVE.test(text) ? "publish" : "drop", key: m[2], sha: m[3] };
  }
  return null;
}

function fromOwner(update, owner) {
  const q = update.callback_query;
  const chat = q ? (q.message || {}).chat || {} : (update.message || {}).chat || {};
  const sender = q ? q.from || {} : (update.message || {}).from || {};
  return String(chat.id) === String(owner) && chat.type === "private" && String(sender.id) === String(owner);
}

function reply(update, text) {
  // the webhook response is itself a Bot API call: no bot token needed here
  const q = update.callback_query;
  if (q) return json({ method: "answerCallbackQuery", callback_query_id: q.id, text });
  return json({ method: "sendMessage", chat_id: update.message.chat.id, text });
}

async function telegram(request, env, fetchFn) {
  if (!same(request.headers.get("X-Telegram-Bot-Api-Secret-Token"), env.WEBHOOK_SECRET)) {
    return new Response("forbidden", { status: 403 });
  }
  let update;
  try {
    update = await request.json();
  } catch {
    return new Response("bad request", { status: 400 });
  }
  const id = update.update_id;
  if (!Number.isInteger(id)) return new Response("bad request", { status: 400 });
  const seen = await env.DB.prepare("INSERT OR IGNORE INTO updates (update_id) VALUES (?)").bind(id).run();
  if (!seen.meta.changes) return json({});                       // Telegram retried an update already handled
  await env.DB.prepare("DELETE FROM updates WHERE route <> 'mac' AND received < datetime('now', '-7 days')").run();
  if (!fromOwner(update, env.OWNER_CHAT_ID)) return json({});    // only the owner's private chat counts
  const a = approval(update);
  if (a) {
    const fresh = await env.DB.prepare(
      "INSERT OR IGNORE INTO approvals (key, sha, action, update_id, status) VALUES (?, ?, ?, ?, 'starting')",
    ).bind(a.key, a.sha, a.action, id).run();
    if (!fresh.meta.changes) return reply(update, "Already received. The cloud desk is on it.");
    const r = await fetchFn(`https://api.github.com/repos/${env.REPO}/actions/workflows/desk.yml/dispatches`, {
      method: "POST",
      headers: {
        authorization: `Bearer ${env.GITHUB_TOKEN}`,
        accept: "application/vnd.github+json",
        "x-github-api-version": "2022-11-28",
        "user-agent": "watchfloor-desk",
      },
      body: JSON.stringify({ ref: "main", inputs: { action: a.action, key: a.key, sha: a.sha } }),
    });
    if (r.status === 204) {
      await env.DB.prepare("UPDATE approvals SET status = 'started' WHERE update_id = ?").bind(id).run();
      return reply(update, a.action === "publish" ? "Got it. Publishing from the cloud." : "Got it. Dropping it.");
    }
    // GitHub did not take it: free the approval so a second tap can retry, and let the Mac act when it is on
    await env.DB.prepare("DELETE FROM approvals WHERE update_id = ?").bind(id).run();
    await queueForMac(env, id, update);
    return reply(update, `The cloud desk could not start (HTTP ${r.status}). Tap again, or the Mac acts when it is on.`);
  }
  await queueForMac(env, id, update);
  return update.callback_query ? reply(update, "Got it. The Mac acts on this when it is on.") : json({});
}

async function queueForMac(env, id, update) {
  await env.DB.prepare("UPDATE updates SET route = 'mac', body = ? WHERE update_id = ?")
    .bind(JSON.stringify(update), id).run();
}

async function macQueue(request, env) {
  const auth = request.headers.get("authorization") || "";
  if (!same(auth.replace(/^Bearer /, ""), env.MAC_TOKEN)) return new Response("forbidden", { status: 403 });
  const offset = Number(new URL(request.url).searchParams.get("offset") || 0);
  if (Number.isInteger(offset) && offset > 0) {
    // like Telegram: asking from an offset confirms everything before it
    await env.DB.prepare("DELETE FROM updates WHERE route = 'mac' AND update_id < ?").bind(offset).run();
  }
  const rows = await env.DB.prepare(
    "SELECT body FROM updates WHERE route = 'mac' AND body IS NOT NULL ORDER BY update_id LIMIT 100",
  ).all();
  return json({ ok: true, result: rows.results.map((r) => JSON.parse(r.body)) });
}
