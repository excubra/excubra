-- The devices' logs (ADR-0030). The lines are not here: they lie in files of their
-- own beside the customer's day files, tenants/<tenant>/syslog-<day>.db.
ALTER TABLE sites ADD COLUMN syslog_enabled INTEGER NOT NULL DEFAULT 0;
-- When the switch went on last; what was collected before then is not taken.
ALTER TABLE sites ADD COLUMN syslog_since TEXT NOT NULL DEFAULT '';
-- How long a customer's lines are kept, and how much of them a day.
ALTER TABLE tenants ADD COLUMN syslog_keep_days INTEGER NOT NULL DEFAULT 14;
ALTER TABLE tenants ADD COLUMN syslog_cap_mb INTEGER NOT NULL DEFAULT 200;
-- The collector's last report as JSON; '' from an agent that has none.
ALTER TABLE boxes ADD COLUMN syslog TEXT NOT NULL DEFAULT '';
-- What did not make it, per site and day, by reason.
CREATE TABLE syslog_days (
  site_id TEXT NOT NULL,
  day     TEXT NOT NULL,
  limited INTEGER NOT NULL DEFAULT 0,
  lost    INTEGER NOT NULL DEFAULT 0,
  over    INTEGER NOT NULL DEFAULT 0,
  refused INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (site_id, day)
);
