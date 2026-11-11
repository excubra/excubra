-- ADR-0026: a box joins the NetBird stacks of the domains it was set up for,
-- and no other. It keeps that record itself; here is what it reports, so that
-- the console can show it and the server can say beforehand that a hand-over
-- would be refused.
ALTER TABLE boxes ADD COLUMN overlay_domains TEXT NOT NULL DEFAULT '[]';
