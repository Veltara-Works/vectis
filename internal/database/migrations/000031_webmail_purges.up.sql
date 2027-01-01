-- 000031_webmail_purges.up.sql
--
-- Addresses whose webmail data (contacts, signature, settings) still has to be
-- deleted. The webmail keeps it in its own database, which can't be reached while
-- the webmail is stopped or switched off. The api works the list off.
--
-- Expand only: a new table. The previous release's API doesn't know it.

CREATE TABLE IF NOT EXISTS webmail_purges (
    address      VARCHAR(320) PRIMARY KEY,
    requested_at TIMESTAMPTZ  NOT NULL DEFAULT clock_timestamp(),
    erasure      BOOLEAN      NOT NULL DEFAULT false
);

COMMENT ON TABLE webmail_purges IS
    'Addresses whose webmail contacts and settings are deleted as soon as the webmail can be reached.';
COMMENT ON COLUMN webmail_purges.erasure IS
    'Ordered by a data erasure: keeping the data for the next mailbox is no longer possible.';
