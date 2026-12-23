-- What an application says about itself beside its events (ADR-0023 §5, amended
-- 2026-12-23): its version, what it runs on, open updates. The last word per source;
-- the findings follow it.
CREATE TABLE source_status (
  device_id TEXT PRIMARY KEY REFERENCES devices(id) ON DELETE CASCADE,
  at        TEXT NOT NULL,
  body      TEXT NOT NULL
);
