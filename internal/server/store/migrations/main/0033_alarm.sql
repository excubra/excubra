-- Direct alarms (ADR-0029): who hears about an outage, which outages are there to
-- tell, and what became of telling them. Nothing is written here until somebody
-- adds a recipient in the console.
CREATE TABLE alarm_recipients (
  id            TEXT PRIMARY KEY,           -- rcp_…
  name          TEXT NOT NULL,
  channel       TEXT NOT NULL,              -- mail | ntfy
  address       TEXT NOT NULL,              -- a mail address, or the URL of an ntfy topic
  enabled       INTEGER NOT NULL DEFAULT 1,
  hours         TEXT NOT NULL DEFAULT '',   -- weekly timetable (package hours), '' = always
  created_at    TEXT NOT NULL,
  active_from   TEXT NOT NULL,              -- what was reported before is not theirs
  last_ok_at    TEXT,
  failing_since TEXT,                       -- the first failure since the last message that arrived
  last_error    TEXT NOT NULL DEFAULT '',
  last_error_at TEXT,
  gave_up_at    TEXT                        -- a message was not delivered within the hour
);
-- One row per reported problem, from the event that reported it.
CREATE TABLE alarm_problems (
  event_id    TEXT PRIMARY KEY,
  kind        TEXT NOT NULL,                -- box | host | security | source
  target_id   TEXT NOT NULL,                -- the box, the host, the device
  tenant_id   TEXT NOT NULL,
  site_id     TEXT NOT NULL DEFAULT '',
  finding_id  TEXT NOT NULL DEFAULT '',     -- security only
  since       TEXT NOT NULL,
  reported_at TEXT NOT NULL,
  wait_from   TEXT NOT NULL,                -- the delay counts from here
  held        INTEGER NOT NULL DEFAULT 0,   -- in maintenance or a quiet time since it was reported
  over_at     TEXT NOT NULL DEFAULT '',     -- '' while it lasts
  back        INTEGER NOT NULL DEFAULT 0    -- it ended because the thing is back
);
CREATE INDEX alarm_problems_open ON alarm_problems (over_at, kind, target_id);
CREATE TABLE alarm_messages (
  id              TEXT PRIMARY KEY,         -- alm_…
  recipient_id    TEXT NOT NULL REFERENCES alarm_recipients(id) ON DELETE CASCADE,
  kind            TEXT NOT NULL,            -- alarm | clear
  created_at      TEXT NOT NULL,
  state           TEXT NOT NULL,            -- pending | sent | failed
  attempts        INTEGER NOT NULL DEFAULT 0,
  next_attempt_at TEXT NOT NULL,
  sent_at         TEXT,
  last_error      TEXT NOT NULL DEFAULT ''
);
CREATE INDEX alarm_messages_state ON alarm_messages (state, next_attempt_at);
-- Who was told what, once: the key is what keeps a message from going out twice.
CREATE TABLE alarm_told (
  event_id     TEXT NOT NULL REFERENCES alarm_problems(event_id) ON DELETE CASCADE,
  recipient_id TEXT NOT NULL,
  kind         TEXT NOT NULL,
  msg_id       TEXT NOT NULL REFERENCES alarm_messages(id) ON DELETE CASCADE,
  PRIMARY KEY (event_id, recipient_id, kind)
);
CREATE INDEX alarm_told_msg ON alarm_told (msg_id);
