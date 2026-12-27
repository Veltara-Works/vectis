-- Tooling convention only: migrations are forward-only and rollback is by
-- pg_dump snapshot restore. The cleared values can't be told apart afterwards.
SELECT 1;
