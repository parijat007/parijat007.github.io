// Watchfloor cloud desk: the logic of the Telegram webhook Worker (desk/worker.mjs is its entry point), on
// Cloudflare Workers (free plan) with D1. Kept apart because the runtime reads every named export of the entry
// module as an entry point.
//
// D1 is the queue and the record of decisions (desk/schema.sql). A note's Publish or Drop becomes one pending
// approval; .github/workflows/desk.yml claims and completes every pending approval on each run, so a run GitHub
// drops loses nothing, and the cron below starts the desk again while anything is pending or stuck. A draft gets
// one decision only (Publish or Drop, from the cloud or the Mac), enforced by a unique index.
//
// POST /telegram     Telegram's webhook: Telegram's secret header, then the owner's private chat only. Each update
//                    is handled once. A note's Publish / Drop or a LinkedIn draft's Post / Skip carries the draft's id
//                    and a 16-hex hash prefix; the full SHA-256 is read from the notice text Telegram sends back with
//                    the tap. Anything else waits for the Mac in a queue.
// GET  /getUpdates   Mac: its queue, in Telegram's getUpdates shape and offset rule.
// POST /decide       Mac: claim the decision on a draft before acting on it.
// POST /claim        Actions: take the oldest pending approval of one kind ({kind: "note" | "linkedin"}).
// POST /result       Actions or Mac: finish a claimed approval (done, refused, failed, or retry up to 3 attempts).
// GET  /health       Actions: open and failed approvals and the Mac queue, for monitoring (digest/desk_monitor.py).
//
// Secrets: WEBHOOK_SECRET, GITHUB_TOKEN (this repository, Actions read and write only), MAC_TOKEN, ACTIONS_TOKEN,
// OWNER_CHAT_ID. Each token can reach only its own routes. No secret is logged or returned. The Worker holds no bot
// token: it answers a tap in the webhook reply.

const BUTTON = /^(no|nd):([0-9a-f]{12}):([0-9a-f]{16})$/;                           // a note: Publish / Drop
const POST_BUTTON = /^(p|s):([0-9]{8}-[0-9]{4}-[0-9a-f]{6}):([0-9a-f]{16})$/;          // a LinkedIn post: Post / Skip
const KEY = /^(?:[0-9a-f]{12}|li:[0-9]{8}-[0-9]{4}-[0-9a-f]{6})$/;
const FULL = /SHA-256: ([0-9a-f]{64})/;
const APPROVE = /^(?:publish|post|yes|approve|approved|go|go ahead|ok)(?:\s+(?:it|now|it now))?\s*[.!]*$/i;
const DROP = /^(?:skip|drop|no)\s*[.!]*$/i;
export const MAX_TAPS = 20;            // approvals per 10 minutes; more are refused, not queued
const OPEN = "('pending', 'claimed', 'done')";

const json = (body, status = 200) =>
  new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });
const forbidden = () => new Response("forbidden", { status: 403 });

function same(a, b) {
  // constant-time comparison: a wrong secret takes as long to refuse as a nearly right one
  a = String(a || "");
  b = String(b || "");
  let diff = a.length ^ b.length;
  for (let i = 0; i < Math.max(a.length, b.length); i++) diff |= (a.charCodeAt(i) || 0) ^ (b.charCodeAt(i) || 0);
  return diff === 0 && a.length > 0;
}

function role(request, env) {
  const token = (request.headers.get("authorization") || "").replace(/^Bearer /, "");
  if (same(token, env.MAC_TOKEN)) return "mac";
  if (same(token, env.ACTIONS_TOKEN)) return "actions";
  return null;
}

const ROUTES = {
  "GET /getUpdates": ["mac", macQueue],
  "POST /decide": ["mac", decide],
  "POST /claim": ["actions", claim],
  "POST /result": ["mac actions", result],
  "GET /health": ["actions", health],
};

export async function handle(request, env, fetchFn) {
  const url = new URL(request.url);
  if (url.pathname === "/telegram" && request.method === "POST") return telegram(request, env, fetchFn);
  const route = ROUTES[`${request.method} ${url.pathname}`];
  if (!route) return new Response("not found", { status: 404 });
  const who = role(request, env);
  if (!who || !route[0].split(" ").includes(who)) return forbidden();
  return route[1](request, env, who, url);
}

// ---------- Telegram ----------

// A button's decision: a note (key = its 12-hex handle) or a LinkedIn post (key = "li:<draft id>").
function decoded(data) {
  let b = BUTTON.exec(data || "");
  if (b) return { yes: b[1] === "no", key: b[2], prefix: b[3] };
  b = POST_BUTTON.exec(data || "");
  return b ? { yes: b[1] === "p", key: `li:${b[2]}`, prefix: b[3] } : null;
}

// What a tap or reply asks: {action, key, prefix, sha} (sha is null when the notice text carries no full hash,
// as on notices sent before this change), or null when it is not a decision the cloud makes.
export function approval(update) {
  const q = update.callback_query;
  let m, text;
  if (q) {
    const b = decoded(q.data);
    if (!b) return null;
    text = (q.message || {}).text || "";
    m = { action: b.yes ? "publish" : "drop", key: b.key, prefix: b.prefix };
  } else {
    const msg = update.message || {};
    const said = (msg.text || "").trim();
    if (!APPROVE.test(said) && !DROP.test(said)) return null;
    const rep = msg.reply_to_message || {};
    const b = ((rep.reply_markup || {}).inline_keyboard || []).flat().map((x) => decoded(x.callback_data)).find(Boolean);
    if (!b) return null;
    text = rep.text || "";
    m = { action: APPROVE.test(said) ? "publish" : "drop", key: b.key, prefix: b.prefix };
  }
  const full = FULL.exec(text);
  m.sha = full && full[1].startsWith(m.prefix) ? full[1] : null;
  return m;
}

function fromOwner(update, owner) {
  const q = update.callback_query;
  const chat = q ? (q.message || {}).chat || {} : (update.message || {}).chat || {};
  const sender = q ? q.from || {} : (update.message || {}).from || {};
  return String(chat.id) === String(owner) && chat.type === "private" && String(sender.id) === String(owner);
}

function reply(update, text) {
  // the webhook response is itself a Bot API call, so no bot token is needed here
  const q = update.callback_query;
  if (q) return json({ method: "answerCallbackQuery", callback_query_id: q.id, text });
  return json({ method: "sendMessage", chat_id: update.message.chat.id, text });
}

// Notes go to desk.yml; LinkedIn posts to linkedin.yml, the only workflow whose job can read the LinkedIn token.
const workflowFor = (key) => (key.startsWith("li:") ? "linkedin.yml" : "desk.yml");

async function dispatch(env, fetchFn, workflow) {
  // true when GitHub took the start; a refusal or a network error leaves the approval queued for the cron
  try {
    const r = await fetchFn(`https://api.github.com/repos/${env.REPO}/actions/workflows/${workflow}/dispatches`, {
      method: "POST",
      headers: {
        authorization: `Bearer ${env.GITHUB_TOKEN}`,
        accept: "application/vnd.github+json",
        "x-github-api-version": "2022-11-28",
        "user-agent": "watchfloor-desk",
      },
      body: JSON.stringify({ ref: "main" }),
    });
    return r.status === 204;
  } catch {
    return false;
  }
}

async function telegram(request, env, fetchFn) {
  if (!same(request.headers.get("X-Telegram-Bot-Api-Secret-Token"), env.WEBHOOK_SECRET)) return forbidden();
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
  if (a && a.sha) {
    const recent = await env.DB.prepare(
      "SELECT COUNT(*) AS n FROM approvals WHERE created > datetime('now', '-10 minutes')",
    ).first();
    if (recent.n >= MAX_TAPS) return reply(update, "Too many taps in ten minutes, so nothing was queued. Try again shortly.");
    const added = await env.DB.prepare(
      "INSERT OR IGNORE INTO approvals (key, sha, action, update_id, source, status) VALUES (?, ?, ?, ?, 'cloud', 'pending')",
    ).bind(a.key, a.sha, a.action, id).run();
    if (!added.meta.changes) {
      const d = await env.DB.prepare(`SELECT action, status FROM approvals WHERE key = ? AND status IN ${OPEN}`).bind(a.key).first();
      return reply(update, d && d.action === a.action ? "Already received. The cloud desk is on it."
        : `Already decided: ${d ? d.action : "another decision"}${d ? ` (${d.status})` : ""}. Nothing else was done.`);
    }
    const started = await dispatch(env, fetchFn, workflowFor(a.key));
    const post = a.key.startsWith("li:");
    const verb = a.action === "publish" ? (post ? "Posting" : "Publishing") : (post ? "Skipping" : "Dropping");
    return reply(update, started ? `Got it. ${verb} from the cloud.` : `Got it. Queued: the cloud desk starts within a few minutes.`);
  }
  await env.DB.prepare("UPDATE updates SET route = 'mac', body = ? WHERE update_id = ?").bind(JSON.stringify(update), id).run();
  return update.callback_query ? reply(update, "Got it. The Mac acts on this when it is on.") : json({});
}

// ---------- Cron: every 2 minutes (wrangler.toml) ----------

export async function sweep(env, fetchFn) {
  // a claim with no result for 15 minutes (a run that died) goes back to the queue, up to 3 attempts
  await env.DB.prepare(
    "UPDATE approvals SET status = CASE WHEN attempts >= 3 THEN 'failed' ELSE 'pending' END, " +
    "note = CASE WHEN attempts >= 3 THEN 'no result after 3 attempts' ELSE note END, updated = datetime('now') " +
    "WHERE status = 'claimed' AND updated < datetime('now', '-15 minutes')",
  ).run();
  const waiting = await env.DB.prepare(
    "SELECT DISTINCT CASE WHEN key LIKE 'li:%' THEN 'linkedin.yml' ELSE 'desk.yml' END AS workflow FROM approvals " +
    "WHERE status = 'pending' AND updated < datetime('now', '-2 minutes')",
  ).all();
  for (const { workflow } of waiting.results) {
    if (await dispatch(env, fetchFn, workflow)) {
      await env.DB.prepare(
        "UPDATE approvals SET updated = datetime('now') WHERE status = 'pending' AND " +
        "(CASE WHEN ? = 'linkedin.yml' THEN key LIKE 'li:%' ELSE key NOT LIKE 'li:%' END)",
      ).bind(workflow).run();
    }
  }
}

// ---------- Mac and Actions ----------

const body = async (request) => {
  try {
    return await request.json();
  } catch {
    return {};
  }
};

async function macQueue(request, env, who, url) {
  const offset = Number(url.searchParams.get("offset") || 0);
  if (Number.isInteger(offset) && offset > 0) {
    // like Telegram: asking from an offset confirms everything before it
    await env.DB.prepare("DELETE FROM updates WHERE route = 'mac' AND update_id < ?").bind(offset).run();
  }
  const rows = await env.DB.prepare(
    "SELECT body FROM updates WHERE route = 'mac' AND body IS NOT NULL ORDER BY update_id LIMIT 100",
  ).all();
  return json({ ok: true, result: rows.results.map((r) => JSON.parse(r.body)) });
}

async function decide(request, env) {
  const b = await body(request);
  if (!KEY.test(b.key || "") || !["publish", "drop"].includes(b.action)) return json({ ok: false, error: "bad request" }, 400);
  const row = await env.DB.prepare(
    "INSERT OR IGNORE INTO approvals (key, sha, action, update_id, source, status, attempts) " +
    "VALUES (?, '', ?, 0, 'mac', 'claimed', 1) RETURNING id",
  ).bind(b.key, b.action).first();
  if (row) return json({ ok: true, id: row.id });
  const d = await env.DB.prepare(`SELECT action, status, source FROM approvals WHERE key = ? AND status IN ${OPEN}`).bind(b.key).first();
  return json({ ok: false, existing: d });
}

async function claim(request, env) {
  // notes and LinkedIn posts are claimed by different jobs: only the LinkedIn job holds the LinkedIn token
  const kind = (await body(request)).kind === "linkedin" ? "li:%" : "note";
  const row = await env.DB.prepare(
    "UPDATE approvals SET status = 'claimed', attempts = attempts + 1, updated = datetime('now') " +
    "WHERE id = (SELECT id FROM approvals WHERE status = 'pending' AND source = 'cloud' AND " +
    "(CASE WHEN ? = 'note' THEN key NOT LIKE 'li:%' ELSE key LIKE ? END) ORDER BY id LIMIT 1) " +
    "RETURNING id, key, sha, action",
  ).bind(kind, kind).first();
  return json({ approval: row || null });
}

async function result(request, env, who) {
  const b = await body(request);
  if (!Number.isInteger(b.id) || !["done", "refused", "failed", "retry"].includes(b.status)) return json({ ok: false, error: "bad request" }, 400);
  const next = b.status === "retry" ? "CASE WHEN attempts >= 3 THEN 'failed' ELSE 'pending' END" : "?";
  const args = b.status === "retry" ? [] : [b.status];
  const r = await env.DB.prepare(
    `UPDATE approvals SET status = ${next}, note = ?, updated = datetime('now') WHERE id = ? AND status = 'claimed' AND source = ?`,
  ).bind(...args, String(b.note || "").slice(0, 300), b.id, who === "mac" ? "mac" : "cloud").run();
  return json({ ok: r.meta.changes > 0 });
}

async function health(request, env) {
  const a = await env.DB.prepare(
    "SELECT SUM(status = 'pending') AS pending, SUM(status = 'claimed') AS claimed, " +
    "CAST((julianday('now') - julianday(MIN(CASE WHEN status IN ('pending', 'claimed') THEN created END))) * 1440 AS INTEGER) AS oldest_open_min, " +
    "SUM(status = 'failed' AND updated > datetime('now', '-1 hour')) AS failed_last_hour FROM approvals",
  ).first();
  const m = await env.DB.prepare(
    "SELECT COUNT(*) AS waiting, CAST((julianday('now') - julianday(MIN(received))) * 1440 AS INTEGER) AS oldest_min " +
    "FROM updates WHERE route = 'mac' AND body IS NOT NULL",
  ).first();
  return json({
    pending: a.pending || 0, claimed: a.claimed || 0, oldest_open_min: a.oldest_open_min, failed_last_hour: a.failed_last_hour || 0,
    mac_waiting: m.waiting || 0, mac_oldest_min: m.oldest_min,
  });
}
