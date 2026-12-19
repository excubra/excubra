-- More networks per site in the technicians' overlay (ADR-0016, amended
-- 2026-12-19). remote_access keeps the LAN the box sits in; these are the
-- further networks or single hosts a person has added for the site, each one a
-- resource in the site's NetBird network, routed through the same box. A
-- customer may want the technicians to reach its server network, or two
-- servers in it, and nothing else besides the box's own LAN.
CREATE TABLE remote_nets (
  site_id     TEXT NOT NULL,
  cidr        TEXT NOT NULL,
  note        TEXT NOT NULL DEFAULT '',  -- what it is, as the technician's client shows it
  resource_id TEXT NOT NULL DEFAULT '',  -- '' until the resource exists in the stack
  added_by    TEXT NOT NULL,
  added_at    TEXT NOT NULL,
  PRIMARY KEY (site_id, cidr)
);
