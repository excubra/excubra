-- Accounts for colleagues (ADR-0033). What an account may do; whoever is here
-- already could do everything and still can. The column's own default is the lesser
-- role: an account that comes in without one must not be an admin by accident.
ALTER TABLE users ADD COLUMN role TEXT NOT NULL DEFAULT 'techniker'; -- admin | techniker
UPDATE users SET role = 'admin';
-- The person behind the login, '' where nobody has said.
ALTER TABLE users ADD COLUMN person TEXT NOT NULL DEFAULT '';
-- A set-up link that waits: SHA-256 of its code, '' for none. An account without a
-- password (password_hash '') is one whose person has not set it up yet.
ALTER TABLE users ADD COLUMN setup_hash TEXT NOT NULL DEFAULT '';
ALTER TABLE users ADD COLUMN setup_expires_at TEXT;
CREATE UNIQUE INDEX users_setup ON users(setup_hash) WHERE setup_hash <> '';
ALTER TABLE users ADD COLUMN last_login_at TEXT;
UPDATE users SET last_login_at = (SELECT max(at) FROM audit_log WHERE action = 'login' AND target = users.id);
-- A deleted account keeps its row, its login and nothing else: the audit log goes on
-- naming the person, and nobody else ever signs in under that name.
ALTER TABLE users ADD COLUMN deleted_at TEXT;
