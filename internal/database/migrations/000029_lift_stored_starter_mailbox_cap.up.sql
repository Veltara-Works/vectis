-- 000029_lift_stored_starter_mailbox_cap.up.sql
--
-- Until v0.1.70 the API stored max_mailboxes = 25 on every domain created on
-- Starter. The Starter limit is enforced by licence tier when a mailbox is
-- created, so the stored copy did nothing there, but it went on capping the
-- domain at 25 after an upgrade to Pro. NULL = unlimited.
--
-- A 25 somebody chose must stay. Two things in the audit log give it away:
--   * a later update that set max_mailboxes;
--   * no creation entry although the log reaches back that far: the domain was
--     added with `vectis domain add`, which isn't logged and never fills in a
--     limit by itself.
-- The log is pruned (after 90 days by default). A domain older than the log is
-- taken to have the automatic value: leaving a paying customer capped is worse
-- than an operator having to set a limit of exactly 25 again.

UPDATE domains d
SET max_mailboxes = NULL,
    updated_at = NOW()
WHERE d.max_mailboxes = 25
  AND NOT EXISTS (
      SELECT 1 FROM audit_log a
      WHERE a.resource_type = 'domain' AND a.resource_id = d.id
        AND a.action = 'domain.update' AND a.details ? 'max_mailboxes')
  AND (
      EXISTS (
          SELECT 1 FROM audit_log a
          WHERE a.resource_type = 'domain' AND a.resource_id = d.id
            AND a.action = 'domain.create')
      OR NOT EXISTS (
          SELECT 1 FROM audit_log a WHERE a.created_at < d.created_at)
  );
