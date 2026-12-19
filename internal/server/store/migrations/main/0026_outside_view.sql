-- The outside view (ADR-0018 §5) gets its own switch. Until now the outpost
-- looked only at sites with the service scan on, so a site that may not be
-- scanned inside had no outside view either, though a look at the public
-- address from outside is what an audit asks for (no remote desktop open to
-- the internet). Sites that exist keep what they had; a new site starts with
-- the outside view on.
ALTER TABLE sites ADD COLUMN outside_enabled INTEGER NOT NULL DEFAULT 1;
UPDATE sites SET outside_enabled = scan_enabled;
