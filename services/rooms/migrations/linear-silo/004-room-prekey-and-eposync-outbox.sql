CREATE TABLE room_verified_bundle_issues (
    bundle_id uuid PRIMARY KEY,
    initiator_account_id text NOT NULL,
    initiator_device_id text NOT NULL,
    responder_account_id text NOT NULL,
    responder_device_id text NOT NULL,
    dps_id bytea NOT NULL CHECK (octet_length(dps_id)=32),
    handshake_generation numeric(20,0) NOT NULL CHECK (handshake_generation BETWEEN 1 AND 18446744073709551615),
    identity_key_public bytea NOT NULL CHECK (octet_length(identity_key_public)=32),
    spk_id bigint NOT NULL CHECK (spk_id BETWEEN 0 AND 4294967295),
    opk_id bigint CHECK (opk_id BETWEEN 0 AND 4294967294),
    verified_grant_id uuid NOT NULL UNIQUE,
    verified_request_hash text CHECK (verified_request_hash IS NOT NULL AND length(verified_request_hash)=43),
    verified_at_ms bigint NOT NULL CHECK (verified_at_ms>=0)
);

-- The grant ledger and its payload are inserted after the operation, before COMMIT.
CREATE FUNCTION check_room_verified_issue() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NOT EXISTS (
        SELECT FROM authority_consumptions g
        JOIN authority_response_payloads p ON p.success_grant_id=g.grant_id
        JOIN sovereign_accept_prekey_consumptions c ON c.prekey_bundle_id=NEW.bundle_id
        JOIN sovereign_rooms r ON r.opaque_room_ref=c.opaque_room_ref
        WHERE g.grant_id=NEW.verified_grant_id AND g.success_grant_id=g.grant_id
          AND g.xmin=NEW.xmin AND c.xmin=NEW.xmin
          AND p.account_id=NEW.responder_account_id AND p.device_id=NEW.responder_device_id
          AND p.request_hash=NEW.verified_request_hash
          AND r.state='active' AND r.counterpart_prekey_bundle_id=NEW.bundle_id
          AND r.creator_account_id=NEW.initiator_account_id AND r.creator_device_id=NEW.initiator_device_id
          AND c.counterpart_account_id=NEW.responder_account_id AND c.counterpart_device_id=NEW.responder_device_id
    ) THEN RAISE EXCEPTION 'unconfirmed room bundle' USING ERRCODE='23514'; END IF;
    RETURN NULL;
END $$;
CREATE CONSTRAINT TRIGGER verified_issue_requires_accept AFTER INSERT ON room_verified_bundle_issues
    DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION check_room_verified_issue();

CREATE OR REPLACE FUNCTION enforce_sovereign_room_prekey_binding_immutable()
RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.selected_counterpart_device_id IS DISTINCT FROM OLD.selected_counterpart_device_id THEN
        RAISE EXCEPTION 'selected device is immutable' USING ERRCODE='23514';
    END IF;
    IF ROW(NEW.counterpart_prekey_bundle_id,NEW.creator_device_id,NEW.counterpart_device_id)
       IS DISTINCT FROM ROW(OLD.counterpart_prekey_bundle_id,OLD.creator_device_id,OLD.counterpart_device_id)
       AND (OLD.counterpart_prekey_bundle_id IS NOT NULL OR OLD.creator_device_id IS NOT NULL
         OR OLD.counterpart_device_id IS NOT NULL OR OLD.state<>'initializing' OR NEW.state<>'active') THEN
        RAISE EXCEPTION 'invalid room binding transition' USING ERRCODE='23514';
    END IF;
    IF OLD.state='initializing' AND NEW.state='active' AND NOT EXISTS (
        SELECT FROM room_verified_bundle_issues i JOIN sovereign_accept_prekey_consumptions c
          ON c.prekey_bundle_id=i.bundle_id AND c.opaque_room_ref=NEW.opaque_room_ref
        WHERE i.bundle_id=NEW.counterpart_prekey_bundle_id AND i.initiator_account_id=NEW.creator_account_id
          AND i.initiator_device_id=NEW.creator_device_id AND i.responder_account_id=NEW.counterpart_account_id
          AND i.responder_device_id=NEW.counterpart_device_id AND c.counterpart_device_id=i.responder_device_id
          AND (NEW.selected_counterpart_device_id IS NULL OR NEW.selected_counterpart_device_id=i.responder_device_id)
    ) THEN RAISE EXCEPTION 'verified device binding required' USING ERRCODE='23514'; END IF;
    RETURN NEW;
END $$;

-- The producer stores canonical event metadata. A removal is a separate event
-- with its own stable ID, ordered after the append for the same room sequence.
CREATE TABLE room_eposync_outbox (
    event_id text PRIMARY KEY,
    action text NOT NULL CHECK (action IN ('append','remove')),
    room_id text NOT NULL,
    room_sequence bigint NOT NULL CHECK (room_sequence>0),
    content_bytes bytea NOT NULL CHECK (octet_length(content_bytes) BETWEEN 2 AND 8192),
    content_sha256 bytea GENERATED ALWAYS AS (sha256(content_bytes)) STORED,
    status text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','leased','confirmed','failed')),
    attempts integer NOT NULL DEFAULT 0 CHECK (attempts BETWEEN 0 AND 65535),
    next_attempt_at timestamptz NOT NULL DEFAULT clock_timestamp() CHECK (isfinite(next_attempt_at)),
    lease_id uuid,
    leased_at timestamptz,
    lease_until timestamptz,
    CHECK ((status='leased' AND lease_id IS NOT NULL AND leased_at IS NOT NULL AND lease_until IS NOT NULL
          AND isfinite(leased_at) AND lease_until>leased_at AND lease_until<=leased_at+interval '60 seconds')
       OR (status<>'leased' AND lease_id IS NULL AND leased_at IS NULL AND lease_until IS NULL)),
    UNIQUE(room_id,room_sequence,action)
);
CREATE INDEX room_eposync_ready ON room_eposync_outbox(next_attempt_at,event_id) WHERE status='pending';
CREATE INDEX room_eposync_expired ON room_eposync_outbox(lease_until,event_id) WHERE status='leased';
