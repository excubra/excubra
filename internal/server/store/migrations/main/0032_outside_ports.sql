-- What an outside round asked (ADR-0018 §5, amended 2026-12-21): the port list, or
-- every TCP port. The console says which, instead of leaving the reader to believe
-- that a short list was everything. blanket: the address accepts connections on
-- every port, so the round could not tell what is open behind it.
ALTER TABLE scan_rounds ADD COLUMN ports INTEGER NOT NULL DEFAULT 0;
ALTER TABLE scan_rounds ADD COLUMN blanket INTEGER NOT NULL DEFAULT 0;
