-- 000030_domain_dkim_next_key.up.sql
--
-- A domain's next DKIM key, while its DNS record isn't published yet. Mail stays
-- signed with dkim_selector / dkim_key_path until the admin switches over; then
-- both values move there and these two are NULL again.
--
-- Expand only: new nullable columns. The previous release's API never selects
-- them, so it keeps serving while an update applies.

ALTER TABLE domains
    ADD COLUMN IF NOT EXISTS dkim_next_selector VARCHAR(63) NULL,
    ADD COLUMN IF NOT EXISTS dkim_next_key_path VARCHAR(500) NULL;

COMMENT ON COLUMN domains.dkim_next_selector IS
    'Selector of the DKIM key that will replace the current one once its DNS record is published. NULL = no change under way.';
COMMENT ON COLUMN domains.dkim_next_key_path IS
    'Private key file that belongs to dkim_next_selector.';
