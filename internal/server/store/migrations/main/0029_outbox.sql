-- Transitions that are decided and not yet published (ADR-0004, amendment of
-- 2026-12-22). A row is written together with the state it belongs to and goes
-- once the event is in its day file, so an outage is never "reported" in the
-- state and missing among the events.
CREATE TABLE outbox (
  seq INTEGER PRIMARY KEY AUTOINCREMENT,
  event_id TEXT NOT NULL UNIQUE,
  body TEXT NOT NULL,
  created_at TEXT NOT NULL
);
