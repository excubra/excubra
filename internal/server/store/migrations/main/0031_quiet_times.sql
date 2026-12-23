-- Quiet times (ADR-0004, amended 2026-12-23): times in which something may be
-- away without anybody being told. Both are weekly timetables as JSON (package
-- hours), '' for none.
-- A provider that renews the line every night cuts the site off: when that may be.
ALTER TABLE sites ADD COLUMN cut_hours TEXT NOT NULL DEFAULT '';
-- A machine that is switched off in the evening: when it is meant to run.
ALTER TABLE hosts ADD COLUMN hours TEXT NOT NULL DEFAULT '';
-- The box is silent and nobody was told yet.
ALTER TABLE box_state ADD COLUMN held INTEGER NOT NULL DEFAULT 0;
