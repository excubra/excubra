-- One customer's device logs of one day (ADR-0030).
-- Who sent: a device the box knows (ref is its id), or an address nobody knows
-- (ref is the address).
CREATE TABLE sources (
  id        INTEGER PRIMARY KEY,
  site_id   TEXT NOT NULL,
  ref       TEXT NOT NULL,
  device_id TEXT NOT NULL,
  ip        TEXT NOT NULL,
  last_at   INTEGER NOT NULL,
  UNIQUE (site_id, ref)
);
CREATE TABLE lines (
  id        INTEGER PRIMARY KEY,
  source_id INTEGER NOT NULL,
  at        INTEGER NOT NULL, -- milliseconds since 1970
  severity  INTEGER NOT NULL,
  host      TEXT NOT NULL,
  app       TEXT NOT NULL,
  stamp     TEXT NOT NULL,
  text      TEXT NOT NULL
);
CREATE INDEX lines_source_at ON lines(source_id, at);
-- How much came when, in slots of five minutes: the bars, and the volume of the day.
CREATE TABLE slots (
  source_id INTEGER NOT NULL,
  slot      INTEGER NOT NULL,
  lines     INTEGER NOT NULL,
  bad       INTEGER NOT NULL, -- of them errors and worse
  bytes     INTEGER NOT NULL,
  PRIMARY KEY (source_id, slot)
) WITHOUT ROWID;
-- The batches that are in: one whose answer was lost comes again.
CREATE TABLE batches (
  box_id TEXT NOT NULL,
  epoch  TEXT NOT NULL,
  seq    INTEGER NOT NULL,
  PRIMARY KEY (box_id, epoch, seq)
) WITHOUT ROWID;
