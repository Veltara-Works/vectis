-- Tooling convention only: migrations are forward-only and rollback is by
-- pg_dump snapshot restore.
DROP TABLE IF EXISTS webmail_purges;
