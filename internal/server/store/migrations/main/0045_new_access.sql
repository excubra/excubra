-- What is normal at a device: since when the scan has asked it, and how often (ADR-0018 §9).
CREATE TABLE scan_known (
  device_id TEXT PRIMARY KEY REFERENCES devices(id) ON DELETE CASCADE,
  since     TEXT NOT NULL,                -- the first round of an unbroken row of them
  rounds    INTEGER NOT NULL DEFAULT 1,
  round     TEXT NOT NULL DEFAULT '',     -- the last one, which is counted once
  last      TEXT NOT NULL
);
-- Devices with a service have been asked since the first was seen, at the latest.
INSERT INTO scan_known (device_id, since, rounds, last)
  SELECT s.device_id, min(s.first_seen), 7, max(s.last_seen) FROM services s JOIN devices d ON d.id = s.device_id
  WHERE d.external = 0 GROUP BY s.device_id;
-- When a way in opened at a device that had been asked long enough to say it is new there.
ALTER TABLE services ADD COLUMN new_at TEXT;
