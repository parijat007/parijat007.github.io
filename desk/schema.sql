-- Watchfloor cloud desk (desk/worker.mjs). Applied by mac/desk_setup.sh; safe to apply again.
-- updates: one row per Telegram update, so a retry is handled once; route 'mac' rows (with body) wait for the Mac.
CREATE TABLE IF NOT EXISTS updates (
  update_id INTEGER PRIMARY KEY,
  received  TEXT NOT NULL DEFAULT (datetime('now')),
  route     TEXT NOT NULL DEFAULT 'seen',
  body      TEXT
);
-- approvals: one row per draft, content hash and action, so a double tap starts the cloud desk once.
CREATE TABLE IF NOT EXISTS approvals (
  id        INTEGER PRIMARY KEY AUTOINCREMENT,
  key       TEXT NOT NULL,
  sha       TEXT NOT NULL,
  action    TEXT NOT NULL,
  update_id INTEGER NOT NULL,
  status    TEXT NOT NULL,
  created   TEXT NOT NULL DEFAULT (datetime('now')),
  UNIQUE (key, sha, action)
);
