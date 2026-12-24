-- A customer looks at an extract, on a server of its own (ADR-0037).
-- What the customer booked: the id of a package in the setting "packages", '' for none.
ALTER TABLE tenants ADD COLUMN package TEXT NOT NULL DEFAULT '';
-- Whether the customer is in the portal at all. Nobody is until somebody says so.
ALTER TABLE tenants ADD COLUMN portal INTEGER NOT NULL DEFAULT 0;
-- The people of a customer who may sign in there. Password and second factor exist on the
-- portal only; here is the invitation and what the portal said last.
CREATE TABLE portal_accounts (
  id           TEXT PRIMARY KEY,
  tenant_id    TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  name         TEXT NOT NULL,
  mail         TEXT NOT NULL,                    -- what the person signs in with, in lower case
  setup_hash   TEXT NOT NULL,                    -- SHA-256 of the code in the invitation
  setup_expires_at TEXT NOT NULL,
  invited_at   TEXT NOT NULL,
  invited_by   TEXT NOT NULL DEFAULT '',
  state        TEXT NOT NULL DEFAULT 'invited',  -- invited | active | lost: the portal knew them and does not any more
  last_seen_at TEXT
);
CREATE UNIQUE INDEX portal_accounts_mail ON portal_accounts(mail);
CREATE INDEX portal_accounts_tenant ON portal_accounts(tenant_id);
-- What the portal has got: one row per thing sent, with the hash of its content.
CREATE TABLE portal_sent (
  tenant_id TEXT NOT NULL,
  item      TEXT NOT NULL,                       -- now | 2026-11
  hash      TEXT NOT NULL,
  at        TEXT NOT NULL,
  PRIMARY KEY (tenant_id, item)
);
