-- 000029_lift_stored_starter_mailbox_cap.up.sql
--
-- Until v0.1.70 the API stored max_mailboxes = 25 on every domain created on
-- Starter. The Starter limit is enforced by licence tier when a mailbox is
-- created, so the stored copy did nothing there, but it went on capping the
-- domain at 25 after an upgrade to Pro. NULL = unlimited.
--
-- A 25 somebody chose stays when the audit log gives it away:
--   * a later update set max_mailboxes;
--   * there is no creation entry although the log reaches back that far: the
--     domain was added with `vectis domain add`, which isn't logged and never
--     fills in a limit by itself.
--
-- The log can't show every choice, and leaving a paying customer capped is worse
-- than having to set a limit of exactly 25 again. So these are cleared too:
--   * a 25 given when the domain was created through the API: the creation
--     entry only holds the name;
--   * a 25 on a domain older than the log, which is pruned after 90 days by
--     default.
-- Each domain changed here gets an audit entry without an admin.

WITH cleared AS (
    UPDATE domains d
    SET max_mailboxes = NULL,
        updated_at = NOW()
    WHERE d.max_mailboxes = 25
      AND NOT EXISTS (
          SELECT 1 FROM audit_log a
          WHERE a.resource_type = 'domain' AND a.resource_id = d.id
            AND a.action = 'domain.update' AND a.details ? 'max_mailboxes')
      AND (
          NOT EXISTS (
              SELECT 1 FROM audit_log a WHERE a.created_at < d.created_at)
          OR EXISTS (
              SELECT 1 FROM audit_log a
              WHERE a.resource_type = 'domain' AND a.resource_id = d.id
                AND a.action = 'domain.create')
      )
    RETURNING d.id
)
INSERT INTO audit_log (id, action, resource_type, resource_id, details)
SELECT gen_random_uuid(), 'domain.update', 'domain', id,
       '{"max_mailboxes": null, "migration": "000029"}'
FROM cleared;
