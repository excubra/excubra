-- A device the box has seen can be a guest of a hypervisor that is read through
-- its API (ADR-0027 §6): the connector knows the name the administrator gave it
-- and the node it runs on. These columns say so about a device that exists.
-- They never make one: a guest the box has not seen is a line in the connector's
-- facts and nothing more (E27).
ALTER TABLE devices ADD COLUMN guest_connector TEXT NOT NULL DEFAULT '';
ALTER TABLE devices ADD COLUMN guest_ref TEXT NOT NULL DEFAULT '';  -- qemu/100@pve1
ALTER TABLE devices ADD COLUMN guest_name TEXT NOT NULL DEFAULT '';
CREATE INDEX devices_guest ON devices(guest_connector) WHERE guest_connector != '';
