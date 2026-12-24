-- What the portal knows (ADR-0037): the extract the server sent, and the accounts. There is
-- nothing here that was not sent, but passwords, second factors and who is signed in.
CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE customers (
  id   TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  body TEXT NOT NULL DEFAULT '',           -- portalwire.Customer, '' until it came
  at   TEXT                                -- when it came, by this machine's clock
);
CREATE TABLE reports (
  customer_id TEXT NOT NULL REFERENCES customers(id) ON DELETE CASCADE,
  month       TEXT NOT NULL,               -- 2026-11
  body        TEXT NOT NULL,               -- report.Monthly, cut down
  PRIMARY KEY (customer_id, month)
);
CREATE TABLE accounts (
  id           TEXT PRIMARY KEY,
  customer_id  TEXT NOT NULL REFERENCES customers(id) ON DELETE CASCADE,
  name         TEXT NOT NULL,
  mail         TEXT NOT NULL UNIQUE,
  invite       TEXT NOT NULL,              -- SHA-256 of the code in the invitation
  invite_until TEXT NOT NULL,
  invite_open  INTEGER NOT NULL,
  password     TEXT NOT NULL DEFAULT '',   -- a hash; '' until the invitation was taken up
  totp         TEXT NOT NULL DEFAULT '',   -- the second factor's secret, sealed when there is a key
  totp_counter INTEGER NOT NULL DEFAULT 0, -- of the last code that was used: none counts twice
  last_seen_at TEXT
);
CREATE TABLE sessions (
  hash       TEXT PRIMARY KEY,             -- SHA-256 of the cookie
  account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
  csrf       TEXT NOT NULL,
  created_at TEXT NOT NULL,
  seen_at    TEXT NOT NULL
);
CREATE INDEX sessions_account ON sessions(account_id);
-- Browsers in which somebody has signed in to this account before. The mark opens nothing;
-- it only counts tries by itself, so that nobody can lock a customer out from elsewhere.
CREATE TABLE browsers (
  hash       TEXT PRIMARY KEY,
  account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
  until      TEXT NOT NULL
);
CREATE INDEX browsers_account ON browsers(account_id);
