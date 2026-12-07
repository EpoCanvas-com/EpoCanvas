-- PREVIEW — ALPHA-1-B02-PREKEY-SERVER-20261024
-- §16.2 SPK lifecycle grace invariants and a service-owned, local
-- PREKEY_POOL_EXHAUSTED record. This table is NOT the shared
-- service_audit_outbox nor a chained AuditEvent sink (that wiring is B-05).

-- A superseded SPK never becomes current again, and its supersession
-- instant can only move earlier (shortening grace), never later.
CREATE OR REPLACE FUNCTION enforce_x3dh_signed_prekey_supersession()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    IF NOT OLD.is_current AND NEW.is_current THEN
        RAISE EXCEPTION 'superseded signed prekey cannot become current again'
            USING ERRCODE = '23514';
    END IF;
    IF OLD.superseded_at IS NOT NULL
       AND (NEW.superseded_at IS NULL OR NEW.superseded_at > OLD.superseded_at) THEN
        RAISE EXCEPTION 'signed prekey grace period cannot be extended'
            USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END
$$;

CREATE TRIGGER x3dh_signed_prekeys_supersession_monotonic
BEFORE UPDATE ON x3dh_signed_prekeys
FOR EACH ROW
EXECUTE FUNCTION enforce_x3dh_signed_prekey_supersession();

CREATE TABLE x3dh_prekey_pool_exhaustion_events (
    bundle_id UUID PRIMARY KEY
        REFERENCES x3dh_bundle_issues(bundle_id) ON DELETE CASCADE,
    event_type TEXT NOT NULL DEFAULT 'PREKEY_POOL_EXHAUSTED',
    responder_account_id TEXT NOT NULL,
    responder_device_id TEXT NOT NULL,
    requesting_party_hint TEXT NOT NULL,
    governance_profile TEXT NOT NULL,
    occurred_at_ms NUMERIC(20, 0) NOT NULL,
    CHECK (event_type = 'PREKEY_POOL_EXHAUSTED'),
    CHECK (governance_profile IN ('lightweight_batch', 'full_compliance')),
    CHECK (occurred_at_ms BETWEEN 0 AND 18446744073709551615)
);

CREATE INDEX x3dh_prekey_pool_exhaustion_events_responder
    ON x3dh_prekey_pool_exhaustion_events(responder_account_id, responder_device_id);

-- An exhaustion record must describe an allocation that really issued no
-- OPK, for the same responder, requested by the bundle's initiator device.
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
          AND issue.initiator_device_id = NEW.requesting_party_hint
    ) THEN
        RAISE EXCEPTION 'prekey pool exhaustion record must match an OPK-less bundle issue'
            USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END
$$;

CREATE TRIGGER x3dh_prekey_pool_exhaustion_events_guard
BEFORE INSERT OR UPDATE ON x3dh_prekey_pool_exhaustion_events
FOR EACH ROW
EXECUTE FUNCTION enforce_x3dh_prekey_pool_exhaustion_event();

COMMENT ON TABLE x3dh_prekey_pool_exhaustion_events IS
    'PREVIEW service-owned local PREKEY_POOL_EXHAUSTED record (non-zero_audit only); not the shared audit outbox.';
