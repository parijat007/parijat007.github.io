// node --test desk/worker.test.mjs   (no dependencies; also run by tests/test_pipeline.py when node is installed)
import { test } from "node:test";
import assert from "node:assert/strict";
import { handle, approval } from "./worker.mjs";

// A small stand-in for D1 that understands exactly the statements the Worker uses.
function fakeDB() {
  const updates = new Map(), approvals = [];
  const run = (sql, a) => {
    if (sql.startsWith("INSERT OR IGNORE INTO updates")) {
      if (updates.has(a[0])) return 0;
      updates.set(a[0], { route: "seen", body: null });
      return 1;
    }
    if (sql.startsWith("DELETE FROM updates WHERE route <> 'mac'")) return 0;
    if (sql.startsWith("INSERT OR IGNORE INTO approvals")) {
      if (approvals.some((x) => x.key === a[0] && x.sha === a[1] && x.action === a[2])) return 0;
      approvals.push({ key: a[0], sha: a[1], action: a[2], update_id: a[3], status: "starting" });
      return 1;
    }
    if (sql.startsWith("UPDATE approvals")) { approvals.filter((x) => x.update_id === a[0]).forEach((x) => (x.status = "started")); return 1; }
    if (sql.startsWith("DELETE FROM approvals")) { const i = approvals.findIndex((x) => x.update_id === a[0]); if (i >= 0) approvals.splice(i, 1); return 1; }
    if (sql.startsWith("UPDATE updates SET route = 'mac'")) { updates.set(a[1], { route: "mac", body: a[0] }); return 1; }
    if (sql.startsWith("DELETE FROM updates WHERE route = 'mac'")) { for (const [k, v] of updates) if (v.route === "mac" && k < a[0]) updates.delete(k); return 1; }
    throw new Error("unexpected SQL: " + sql);
  };
  const stmt = (sql, a = []) => ({
    bind: (...b) => stmt(sql, b),
    run: async () => ({ meta: { changes: run(sql, a) } }),
    all: async () => ({ results: [...updates].filter(([, v]) => v.route === "mac" && v.body).sort((x, y) => x[0] - y[0]).map(([, v]) => ({ body: v.body })) }),
  });
  return { prepare: (sql) => stmt(sql), updates, approvals };
}

const OWNER = 42, HANDLE = "a1b2c3d4e5f6", SHA = "0123456789abcdef";
const env = (db) => ({ DB: db, WEBHOOK_SECRET: "s3cret", MAC_TOKEN: "mac-token", GITHUB_TOKEN: "gh", OWNER_CHAT_ID: String(OWNER), REPO: "o/r" });
const tap = (id, data, from = OWNER) => ({ update_id: id, callback_query: { id: "q" + id, data, from: { id: from }, message: { chat: { id: from, type: "private" } } } });
const post = (body, secret = "s3cret") => new Request("https://desk.test/telegram", {
  method: "POST", body: JSON.stringify(body), headers: { "X-Telegram-Bot-Api-Secret-Token": secret },
});
function github(status = 204) {
  const calls = [];
  const fn = async (url, init) => { calls.push({ url, body: JSON.parse(init.body), auth: init.headers.authorization }); return new Response(null, { status }); };
  fn.calls = calls;
  return fn;
}

test("a request without Telegram's secret header is refused and recorded nowhere", async () => {
  const db = fakeDB(), gh = github();
  for (const s of ["", "wrong", "s3cret-but-longer"]) assert.equal((await handle(post(tap(1, `no:${HANDLE}:${SHA}`), s), env(db), gh)).status, 403);
  assert.equal(db.updates.size, 0);
  assert.equal(gh.calls.length, 0);
});

test("the owner's Publish tap starts the cloud desk once; a double tap and a Telegram retry do nothing", async () => {
  const db = fakeDB(), gh = github();
  const r = await handle(post(tap(1, `no:${HANDLE}:${SHA}`)), env(db), gh);
  const body = await r.json();
  assert.equal(body.method, "answerCallbackQuery");
  assert.match(body.text, /Publishing from the cloud/);
  assert.deepEqual(gh.calls[0].body, { ref: "main", inputs: { action: "publish", key: HANDLE, sha: SHA } });
  assert.match(gh.calls[0].url, /repos\/o\/r\/actions\/workflows\/desk\.yml\/dispatches$/);
  await handle(post(tap(1, `no:${HANDLE}:${SHA}`)), env(db), gh);          // Telegram retried the same update
  const again = await (await handle(post(tap(2, `no:${HANDLE}:${SHA}`)), env(db), gh)).json();   // a second tap
  assert.match(again.text, /Already received/);
  assert.equal(gh.calls.length, 1);
  assert.equal(db.approvals[0].status, "started");
});

test("a tap from anyone but the owner, or outside the private chat, does nothing", async () => {
  const db = fakeDB(), gh = github();
  await handle(post(tap(1, `no:${HANDLE}:${SHA}`, 7)), env(db), gh);
  const group = tap(2, `no:${HANDLE}:${SHA}`);
  group.callback_query.message.chat.type = "group";
  await handle(post(group), env(db), gh);
  assert.equal(gh.calls.length, 0);
  assert.equal([...db.updates.values()].filter((v) => v.route === "mac").length, 0);
});

test("old buttons without a content hash, and LinkedIn taps, wait for the Mac in its queue", async () => {
  const db = fakeDB(), gh = github();
  const r = await (await handle(post(tap(5, `no:${HANDLE}`)), env(db), gh)).json();
  assert.match(r.text, /Mac acts on this/);
  await handle(post(tap(6, "p:20261229-1200-abc123")), env(db), gh);
  assert.equal(gh.calls.length, 0);
  const q = (offset, token = "mac-token") => handle(new Request(`https://desk.test/getUpdates?offset=${offset}`, { headers: { authorization: `Bearer ${token}` } }), env(db), gh);
  assert.equal((await q(0, "nope")).status, 403);
  assert.deepEqual((await (await q(0)).json()).result.map((u) => u.update_id), [5, 6]);
  assert.deepEqual((await (await q(6)).json()).result.map((u) => u.update_id), [6]);   // offset confirms what came before
});

test("if GitHub refuses, the tap goes to the Mac and a second tap can retry", async () => {
  const db = fakeDB();
  const r = await (await handle(post(tap(1, `no:${HANDLE}:${SHA}`)), env(db), github(401))).json();
  assert.match(r.text, /could not start \(HTTP 401\)/);
  assert.equal(db.approvals.length, 0);
  assert.equal(db.updates.get(1).route, "mac");
  const gh = github();
  await handle(post(tap(2, `no:${HANDLE}:${SHA}`)), env(db), gh);
  assert.equal(gh.calls.length, 1);
});

test('"publish" typed as a reply to a notice acts on that notice\'s draft and hash', () => {
  const msg = (text) => ({ update_id: 9, message: { text, chat: { id: OWNER, type: "private" }, from: { id: OWNER },
    reply_to_message: { reply_markup: { inline_keyboard: [[{ text: "Publish", callback_data: `no:${HANDLE}:${SHA}` }, { text: "Drop", callback_data: `nd:${HANDLE}:${SHA}` }]] } } } });
  assert.deepEqual(approval(msg("publish")), { action: "publish", key: HANDLE, sha: SHA });
  assert.deepEqual(approval(msg("drop")), { action: "drop", key: HANDLE, sha: SHA });
  assert.equal(approval(msg("what is this")), null);
  assert.equal(approval({ update_id: 1, message: { text: "publish", chat: { id: OWNER, type: "private" } } }), null);
});
