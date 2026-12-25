-- The root helper of a box (ADR-0043): what it said last, and the secret the PIN of the
-- box's screen is computed from, sealed with the server's key.
ALTER TABLE boxes ADD COLUMN care TEXT NOT NULL DEFAULT '';
ALTER TABLE boxes ADD COLUMN screen_secret TEXT NOT NULL DEFAULT '';
