-- Whether the internet reaches a site over IPv6 (ADR-0042): what a box said about its own
-- IPv6, when an outpost last knocked at it, and whether the knock arrived.
CREATE TABLE door6 (
  box_id     TEXT PRIMARY KEY REFERENCES boxes(id) ON DELETE CASCADE,
  address    TEXT NOT NULL,               -- its public IPv6 address, '' without one
  watching   INTEGER NOT NULL DEFAULT 0,
  reached_at TEXT,                        -- when the box last reached an outpost: its IPv6 leads out
  missed_at  TEXT,                        -- when it last tried and got no answer
  asked_at   TEXT,                        -- when an outpost last knocked at this address
  knocked_at TEXT,                        -- when the box last heard an outpost
  ports      TEXT NOT NULL DEFAULT '[]',  -- on which ports, then
  silent     INTEGER NOT NULL DEFAULT 0,  -- rounds in a row that did not arrive, though they could
  state      TEXT NOT NULL DEFAULT '',    -- open | shut | '' (nobody can tell yet)
  judged_at  TEXT
);
