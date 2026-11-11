-- An enrollment that was cut off can be finished (ADR-0010, amendment of
-- 2026-11-11). The key remembers which public key it was used for: the box that
-- asks a second time with the same key and the same key pair is the box the
-- key made, and it is answered again until it has reported once.
ALTER TABLE enrollment_keys ADD COLUMN used_by_pub TEXT NOT NULL DEFAULT '';
