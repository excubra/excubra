-- The monthly report goes out by mail (ADR-0038). Nobody gets one until a person adds an
-- address to a customer.
CREATE TABLE report_recipients (
  id         TEXT PRIMARY KEY,                  -- rrc_…
  tenant_id  TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  name       TEXT NOT NULL,
  mail       TEXT NOT NULL,                     -- in lower case
  created_at TEXT NOT NULL,                     -- months that were over by then are not sent by themselves
  created_by TEXT NOT NULL DEFAULT ''
);
CREATE UNIQUE INDEX report_recipients_mail ON report_recipients (tenant_id, mail);
-- What became of a month at one address: the key is what keeps it from going out twice.
CREATE TABLE report_mails (
  recipient_id    TEXT NOT NULL REFERENCES report_recipients(id) ON DELETE CASCADE,
  month           TEXT NOT NULL,                -- 2026-11
  state           TEXT NOT NULL,                -- pending | sent | failed | nothing: nothing was measured
  asked_at        TEXT NOT NULL,                -- when it became due, or somebody wanted it again
  attempts        INTEGER NOT NULL DEFAULT 0,
  next_attempt_at TEXT NOT NULL,
  sent_at         TEXT,
  last_error      TEXT NOT NULL DEFAULT '',
  PRIMARY KEY (recipient_id, month)
);
