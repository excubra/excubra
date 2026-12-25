-- A device the service scan leaves alone (ADR-0018 §2): somebody said so, because it does
-- not bear being asked, or because the customer did not agree to it.
ALTER TABLE devices ADD COLUMN scan_skip INTEGER NOT NULL DEFAULT 0;
