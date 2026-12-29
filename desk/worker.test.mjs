// node --test desk/worker.test.mjs   (Node 22.5+, no dependencies; also run by tests/test_pipeline.py)
// The Worker runs against a real SQLite database built from desk/schema.sql, through a small D1-shaped wrapper.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { DatabaseSync } from "node:sqlite";
import { handle, approval, sweep, MAX_TAPS } from "./desk.mjs";
import worker from "./worker.mjs";

function d1() {
  const db = new DatabaseSync(":memory:");
  db.exec(readFileSync(new URL("./schema.sql", import.meta.url), "utf8"));
  const stmt = (sql, args = []) => ({
    bind: (...a) => stmt(sql, a),
    run: async () => ({ meta: { changes: db.prepare(sql).run(...args).changes } }),
    first: async () => { const r = db.prepare(sql).get(...args); return r ? { ...r } : null; },   // D1 rows are plain objects
    all: async () => ({ results: db.prepare(sql).all(...args).map((r) => ({ ...r })) }),
  });
  return { prepare: (sql) => stmt(sql), raw: db };
}

const OWNER = 42, HANDLE = "a1b2c3d4e5f6";
const FULLHASH = "0123456789abcdef".repeat(4), PREFIX = FULLHASH.slice(0, 16);
const NOTICE = `Draft note: T\n\nText SHA-256: ${FULLHASH}`;
const env = (db) => ({ DB: db, WEBHOOK_SECRET: "s3cret", MAC_TOKEN: "mac-token", ACTIONS_TOKEN: "actions-token", GITHUB_TOKEN: "gh", OWNER_CHAT_ID: String(OWNER), REPO: "o/r" });
const tap = (id, data, { from = OWNER, text = NOTICE, handle = HANDLE } = {}) => ({ update_id: id, callback_query: {
  id: "q" + id, data: data.replace("H", handle), from: { id: from }, message: { text, chat: { id: from, type: "private" } } } });
const publish = (id, opts) => tap(id, `no:H:${PREFIX}`, opts);
const drop = (id, opts) => tap(id, `nd:H:${PREFIX}`, opts);
const hook = (update, secret = "s3cret") => new Request("https://desk.test/telegram", {
  method: "POST", body: JSON.stringify(update), headers: { "X-Telegram-Bot-Api-Secret-Token": secret } });
const api = (method, path, token, payload) => new Request(`https://desk.test${path}`, {
  method, headers: { authorization: `Bearer ${token}` }, body: payload ? JSON.stringify(payload) : undefined });
function github(status = 204) {
  const calls = [];
  const fn = async (url, init) => { calls.push({ url, body: JSON.parse(init.body) }); return new Response(null, { status }); };
  fn.calls = calls;
  return fn;
}
const rows = (db) => db.raw.prepare("SELECT key, sha, action, source, status, attempts FROM approvals ORDER BY id").all().map((r) => ({ ...r }));
const said = async (r) => (await r.json()).text;

test("requests without Telegram's secret, or with the wrong token, are refused and touch nothing", async () => {
  const db = d1(), gh = github();
  for (const s of ["", "wrong", "s3cret-but-longer"]) assert.equal((await handle(hook(publish(1), s), env(db), gh)).status, 403);
  assert.equal((await handle(api("POST", "/claim", "mac-token"), env(db), gh)).status, 403);      // Mac cannot claim
  assert.equal((await handle(api("POST", "/decide", "actions-token", {}), env(db), gh)).status, 403);   // Actions cannot decide
  assert.equal((await handle(api("GET", "/health", "nope"), env(db), gh)).status, 403);
  assert.equal(db.raw.prepare("SELECT COUNT(*) AS n FROM updates").get().n, 0);
  assert.equal(gh.calls.length, 0);
});

test("Publish queues one approval with the full hash from the notice; a retry or double tap adds nothing", async () => {
  const db = d1(), gh = github();
  assert.equal(await said(await handle(hook(publish(1)), env(db), gh)), "Got it. Publishing from the cloud.");
  assert.deepEqual(gh.calls[0].body, { ref: "main" });                         // the run drains D1; no inputs
  await handle(hook(publish(1)), env(db), gh);                                 // Telegram retried the update
  assert.equal(await said(await handle(hook(publish(2)), env(db), gh)), "Already received. The cloud desk is on it.");
  assert.deepEqual(rows(db), [{ key: HANDLE, sha: FULLHASH, action: "publish", source: "cloud", status: "pending", attempts: 0 }]);
  assert.equal(gh.calls.length, 1);
});

test("Publish then Drop on the same draft: only the first decision exists", async () => {
  const db = d1(), gh = github();
  await handle(hook(publish(1)), env(db), gh);
  assert.match(await said(await handle(hook(drop(2)), env(db), gh)), /^Already decided: publish \(pending\)/);
  assert.equal(rows(db).length, 1);
  const mac = await (await handle(api("POST", "/decide", "mac-token", { key: HANDLE, action: "drop" }), env(db), gh)).json();
  assert.deepEqual(mac, { ok: false, existing: { action: "publish", status: "pending", source: "cloud" } });   // nor the Mac
});

test("a claim is taken once; a retry goes back to the queue up to 3 attempts, then fails and frees the draft", async () => {
  const db = d1(), gh = github();
  await handle(hook(publish(1)), env(db), gh);
  const claim = async () => (await (await handle(api("POST", "/claim", "actions-token"), env(db), gh)).json()).approval;
  const result = async (id, status) => (await (await handle(api("POST", "/result", "actions-token", { id, status, note: "n" }), env(db), gh)).json()).ok;
  const a = await claim();
  assert.deepEqual(a, { id: 1, key: HANDLE, sha: FULLHASH, action: "publish" });
  assert.equal(await claim(), null);                                          // claimed: nobody else gets it
  assert.equal(await result(1, "retry"), true);
  assert.equal(rows(db)[0].status, "pending");
  for (let i = 0; i < 2; i++) { await claim(); await result(1, "retry"); }
  assert.deepEqual([rows(db)[0].status, rows(db)[0].attempts], ["failed", 3]);
  assert.equal(await result(1, "done"), false);                               // only a claimed approval can finish
  assert.equal(await said(await handle(hook(drop(9)), env(db), gh)), "Got it. Dropping from the cloud.");   // failed does not block
});

test("if GitHub refuses the start, the approval stays queued and the cron starts the desk later", async () => {
  const db = d1();
  const down = async () => { throw new TypeError("network error"); };
  assert.equal(await said(await handle(hook(publish(1)), env(db), down)), "Got it. Queued: the cloud desk starts within a few minutes.");
  await sweep(env(db), down);                                                 // a network error does not crash the cron
  db.raw.exec("DELETE FROM approvals; DELETE FROM updates");
  assert.equal(await said(await handle(hook(publish(1)), env(db), github(401))), "Got it. Queued: the cloud desk starts within a few minutes.");
  assert.equal(rows(db)[0].status, "pending");                                // kept, not deleted
  const gh = github();
  await sweep(env(db), gh);
  assert.equal(gh.calls.length, 0);                                           // waits 2 minutes before re-starting
  db.raw.exec("UPDATE approvals SET updated = datetime('now', '-3 minutes')");
  await sweep(env(db), gh);
  assert.equal(gh.calls.length, 1);
  assert.match(gh.calls[0].url, /workflows\/desk\.yml\/dispatches$/);
  db.raw.exec("UPDATE approvals SET status = 'claimed', attempts = 1, updated = datetime('now', '-16 minutes')");
  await sweep(env(db), gh);                                                   // a run died holding the claim
  assert.equal(rows(db)[0].status, "pending");
});

test("the Mac claims a decision before acting, and the cloud then refuses a different one", async () => {
  const db = d1(), gh = github();
  const d = await (await handle(api("POST", "/decide", "mac-token", { key: HANDLE, action: "publish" }), env(db), gh)).json();
  assert.deepEqual(d, { ok: true, id: 1 });
  assert.match(await said(await handle(hook(drop(2)), env(db), gh)), /^Already decided: publish \(claimed\)/);
  const done = await (await handle(api("POST", "/result", "mac-token", { id: 1, status: "done" }), env(db), gh)).json();
  assert.equal(done.ok, true);
  assert.equal((await (await handle(api("POST", "/result", "actions-token", { id: 1, status: "failed" }), env(db), gh)).json()).ok, false);
});

test("strangers, groups, old notices and LinkedIn taps never start the desk; the last two wait for the Mac", async () => {
  const db = d1(), gh = github();
  await handle(hook(publish(1, { from: 7 })), env(db), gh);
  const group = publish(2);
  group.callback_query.message.chat.type = "group";
  await handle(hook(group), env(db), gh);
  assert.match(await said(await handle(hook(publish(5, { text: "Draft note: an old notice" })), env(db), gh)), /Mac acts on this/);
  await handle(hook(tap(6, "p:20261229-1200-abc123")), env(db), gh);
  assert.equal(gh.calls.length, 0);
  assert.equal(rows(db).length, 0);
  const q = async (offset) => (await (await handle(api("GET", `/getUpdates?offset=${offset}`, "mac-token"), env(db), gh)).json()).result.map((u) => u.update_id);
  assert.deepEqual(await q(0), [5, 6]);
  assert.deepEqual(await q(6), [6]);                                         // an offset confirms what came before
});

test("a notice whose text hash does not match its button is not trusted", () => {
  const u = publish(1, { text: `Text SHA-256: ${"f".repeat(64)}` });
  assert.equal(approval(u).sha, null);
});

test('"publish" typed as a reply acts on that notice, with its full hash', () => {
  const msg = (text) => ({ update_id: 9, message: { text, chat: { id: OWNER, type: "private" }, from: { id: OWNER },
    reply_to_message: { text: NOTICE, reply_markup: { inline_keyboard: [[{ text: "Publish", callback_data: `no:${HANDLE}:${PREFIX}` }]] } } } });
  assert.deepEqual(approval(msg("publish")), { action: "publish", key: HANDLE, prefix: PREFIX, sha: FULLHASH });
  assert.equal(approval(msg("drop")).action, "drop");
  assert.equal(approval(msg("what is this")), null);
});

test(`more than ${MAX_TAPS} approvals in ten minutes are refused`, async () => {
  const db = d1(), gh = github();
  for (let i = 0; i < MAX_TAPS; i++) await handle(hook(publish(100 + i, { handle: i.toString(16).padStart(12, "0") })), env(db), gh);
  assert.match(await said(await handle(hook(publish(999)), env(db), gh)), /^Too many taps/);
  assert.equal(rows(db).length, MAX_TAPS);
});

test("health reports open, stuck and failed approvals", async () => {
  const db = d1(), gh = github();
  await handle(hook(publish(1)), env(db), gh);
  db.raw.exec("UPDATE approvals SET created = datetime('now', '-12 minutes')");
  const h = await (await handle(api("GET", "/health", "actions-token"), env(db), gh)).json();
  assert.deepEqual([h.pending, h.claimed, h.oldest_open_min, h.failed_last_hour], [1, 0, 12, 0]);
});

test("the entry module exports only the handler, which serves the routes", async () => {
  // the Workers runtime refuses an entry module with other named exports (caught under wrangler dev, 29 Dec)
  const mod = await import("./worker.mjs");
  assert.deepEqual(Object.keys(mod), ["default"]);
  assert.equal((await worker.fetch(new Request("https://desk.test/nope"), {})).status, 404);
});

test("a LinkedIn Post tap with its hash is queued for the LinkedIn job only; old Post buttons go to the Mac", async () => {
  const db = d1(), gh = github();
  const DID = "20261229-2200-abc123", POSTHASH = "fedcba9876543210".repeat(4);
  const li = (id, data, text = `LinkedIn draft ${DID}\n\nPost SHA-256: ${POSTHASH}`) => tap(id, data, { text });
  assert.equal(await said(await handle(hook(li(1, `p:${DID}:${POSTHASH.slice(0, 16)}`)), env(db), gh)), "Got it. Posting from the cloud.");
  assert.match(gh.calls[0].url, /workflows\/linkedin\.yml\/dispatches$/);       // its own workflow, not desk.yml
  assert.match(await said(await handle(hook(li(2, `s:${DID}:${POSTHASH.slice(0, 16)}`)), env(db), gh)), /^Already decided: publish/);
  assert.match(await said(await handle(hook(li(3, `p:20261229-2200-ffffff`)), env(db), gh)), /Mac acts on this/);   // no hash
  const claim = async (kind) => (await (await handle(api("POST", "/claim", "actions-token", kind ? { kind } : undefined), env(db), gh)).json()).approval;
  assert.equal(await claim(), null);                                         // the notes job never gets a post
  assert.deepEqual(await claim("linkedin"), { id: 1, key: `li:${DID}`, sha: POSTHASH, action: "publish" });
  await handle(hook(publish(4)), env(db), gh);
  assert.equal(await claim("linkedin"), null);                               // and the LinkedIn job never gets a note
  assert.equal((await claim()).key, HANDLE);
  const mac = await (await handle(api("POST", "/decide", "mac-token", { key: `li:${DID}`, action: "drop" }), env(db), gh)).json();
  assert.equal(mac.ok, false);                                               // the Mac sees the cloud's decision
});
