-- An alarm for some customers only, and one for a device nobody knows (ADR-0029, amended).
-- Which customers a recipient hears about, as a JSON list of ids; '' for all of them.
ALTER TABLE alarm_recipients ADD COLUMN tenants TEXT NOT NULL DEFAULT '';
-- Whether a device that was never seen at the site before is an alarm. A guest network has
-- one every day, a workshop none in a year: somebody who knows the site says so.
ALTER TABLE sites ADD COLUMN new_device_alarm INTEGER NOT NULL DEFAULT 0;
-- Asked for every new device: when the site's first one was seen.
CREATE INDEX devices_site_first ON devices(site_id, first_seen);
