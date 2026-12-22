-- Since when a connector fails without a good reading in between. An
-- acknowledgement belongs to that span (ADR-0015 §7), not to one reading: with
-- the time of the last one it ended every five minutes. For a connector that
-- fails now, its last reading is the earliest that is known.
ALTER TABLE connectors ADD COLUMN failing_since TEXT;
UPDATE connectors SET failing_since = last_at WHERE last_ok = 0;
