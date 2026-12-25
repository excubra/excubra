-- Whether a webhook target takes what it is sent. It was in every event's own row, one file
-- per customer and day, where nobody looked: a ticket system that took nothing for a day was
-- a line in the journal.
ALTER TABLE webhook_targets ADD COLUMN last_ok_at TEXT;
ALTER TABLE webhook_targets ADD COLUMN failing_since TEXT;
ALTER TABLE webhook_targets ADD COLUMN last_error TEXT NOT NULL DEFAULT '';
