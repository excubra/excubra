-- Whose installation this is (ADR-0032). Until now two values stood in the
-- program: the company name in the console and the technicians' group on the
-- NetBird management server. They are settings now, and the program itself knows
-- no name. An installation that is in use keeps the two values it worked with —
-- the group exists on a management server outside, and policies hang on it. An
-- empty database gets nothing.
--
-- "In use" is read from what is in the database, not from when it was made: on a
-- new installation every migration runs before the first user, tenant, key or
-- box can exist, also when the first start was interrupted halfway.
-- What an operator set is never replaced; an empty group counted as "the default".
INSERT INTO settings (key, value)
SELECT was.key, was.value
FROM (SELECT 'operator.name' AS key, 'VIICO GmbH' AS value
      UNION ALL SELECT 'netbird.operator.tech_group', 'viico') AS was
WHERE EXISTS (SELECT 1 FROM users)
   OR EXISTS (SELECT 1 FROM tenants)
   OR EXISTS (SELECT 1 FROM enrollment_keys)
   OR EXISTS (SELECT 1 FROM boxes)
   OR EXISTS (SELECT 1 FROM settings WHERE key LIKE 'netbird.operator.%')
ON CONFLICT (key) DO UPDATE SET value = excluded.value WHERE settings.value = '';
