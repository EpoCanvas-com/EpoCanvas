-- PREVIEW — ALPHA-1-B02C-CLIENT-PREKEY-20261031 (Owner Confirmation 3 / Step H)
-- Allow requesting_party_hint on x3dh_prekey_pool_exhaustion_events to be NULL
-- so newly recorded exhaustion rows do not persist initiator device_id.
-- Migration 012-prekey-lifecycle.sql remains untouched; existing rows are left
-- as-is (purging historical rows requires a separate §14 authorization).

ALTER TABLE x3dh_prekey_pool_exhaustion_events
    ALTER COLUMN requesting_party_hint DROP NOT NULL;

CREATE OR REPLACE FUNCTION enforce_x3dh_prekey_pool_exhaustion_event()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    IF TG_OP = 'UPDATE' THEN
        RAISE EXCEPTION 'prekey pool exhaustion record is immutable'
            USING ERRCODE = '23514';
    END IF;
    IF NOT EXISTS (
        SELECT 1
        FROM x3dh_bundle_issues AS issue
        WHERE issue.bundle_id = NEW.bundle_id
          AND issue.opk_id IS NULL
          AND issue.responder_account_id = NEW.responder_account_id
          AND issue.responder_device_id = NEW.responder_device_id
          AND (
              NEW.requesting_party_hint IS NULL
              OR issue.initiator_device_id = NEW.requesting_party_hint
          )
    ) THEN
        RAISE EXCEPTION 'prekey pool exhaustion record must match an OPK-less bundle issue'
            USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END
$$;
