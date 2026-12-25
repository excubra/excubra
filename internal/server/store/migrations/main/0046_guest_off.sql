-- A device can be known to two hypervisors: the machine that runs on one and its replica on
-- the other, or a host that is read by itself and through its vCenter. Which of them names
-- it depends on whether its guest is on (ADR-0041 §8).
ALTER TABLE devices ADD COLUMN guest_off INTEGER NOT NULL DEFAULT 0;
