-- Watchfloor cloud desk (desk/worker.mjs). Applied by mac/desk_setup.sh; safe to apply again.

-- updates: one row per Telegram update, so a retry is handled once; route 'mac' rows (with body) wait for the Mac.
CREATE TABLE IF NOT EXISTS updates (
  update_id INTEGER PRIMARY KEY,
  received  TEXT NOT NULL DEFAULT (datetime('now')),
  route     TEXT NOT NULL DEFAULT 'seen',
  body      TEXT
);

-- approvals: the durable queue and the record of every decision on a note draft.
--   pending -> claimed -> done | refused | failed     (retry sends a claim back to pending, up to 3 attempts)
CREATE TABLE IF NOT EXISTS approvals (
  id        INTEGER PRIMARY KEY AUTOINCREMENT,
  key       TEXT NOT NULL,                                   -- the draft's 12-hex handle
  sha       TEXT NOT NULL,                                   -- full SHA-256 of the approved text ('' for the Mac)
  action    TEXT NOT NULL CHECK (action IN ('publish', 'drop')),
  update_id INTEGER NOT NULL,
  source    TEXT NOT NULL CHECK (source IN ('cloud', 'mac')),
  status    TEXT NOT NULL CHECK (status IN ('pending', 'claimed', 'done', 'refused', 'failed')),
  attempts  INTEGER NOT NULL DEFAULT 0,
  note      TEXT,
  created   TEXT NOT NULL DEFAULT (datetime('now')),
  updated   TEXT NOT NULL DEFAULT (datetime('now'))
);

-- One decision per draft: Publish and Drop, or the cloud and the Mac, can never both act on it. A refused or failed
-- attempt does not count, so the owner can decide again.
CREATE UNIQUE INDEX IF NOT EXISTS one_decision_per_draft ON approvals (key) WHERE status IN ('pending', 'claimed', 'done');
