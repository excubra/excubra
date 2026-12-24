-- The AI looks at an urgent signal at once (ADR-0035): a switch of its own per customer,
-- and what it said. A row is one look at one site. It begins to wait when the first
-- signal is seen; what it covers is bound to it when it starts.
ALTER TABLE tenants ADD COLUMN ai_live INTEGER NOT NULL DEFAULT 0;
CREATE TABLE ai_verdicts (
  id             TEXT PRIMARY KEY,
  tenant_id      TEXT NOT NULL,
  site_id        TEXT NOT NULL,
  state          TEXT NOT NULL,              -- waiting | running | done | failed | declined | capped
  seen_at        TEXT NOT NULL,              -- the first signal it is about was noticed
  retry_at       TEXT,                       -- not before, after an attempt that failed
  day            TEXT NOT NULL DEFAULT '',   -- the local day its attempts count for
  attempts       INTEGER NOT NULL DEFAULT 0, -- how often a model was asked; 0 where a provider turned the request away
  unusable       INTEGER NOT NULL DEFAULT 0, -- how many of the answers were no use
  at             TEXT,                       -- when it ended
  verdict        TEXT NOT NULL DEFAULT '',   -- attack | unclear | tool
  summary        TEXT NOT NULL DEFAULT '',
  body           TEXT NOT NULL DEFAULT '{}',
  error          TEXT NOT NULL DEFAULT '',
  provider       TEXT NOT NULL DEFAULT '',
  model          TEXT NOT NULL DEFAULT '',
  prompt_bytes   INTEGER NOT NULL DEFAULT 0,
  duration_ms    INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX ai_verdicts_site ON ai_verdicts(site_id, seen_at);
CREATE INDEX ai_verdicts_day ON ai_verdicts(day);
-- A finding keeps its id when the same thing begins again; since is when this time began.
CREATE TABLE ai_verdict_findings (
  verdict_id TEXT NOT NULL REFERENCES ai_verdicts(id) ON DELETE CASCADE,
  finding_id TEXT NOT NULL,
  since      TEXT NOT NULL,
  rule       TEXT NOT NULL,
  PRIMARY KEY (verdict_id, finding_id, since)
);
CREATE INDEX ai_verdict_findings_finding ON ai_verdict_findings(finding_id);
-- Whether a person typed a host's name. Watching a device takes over what it calls itself,
-- and that is no word of ours: a model must not read it as one.
ALTER TABLE hosts ADD COLUMN name_typed INTEGER NOT NULL DEFAULT 0;
