-- PREVIEW：回執業務欄位固定；原始 jti 使用另表封裝，僅雜湊參與防重放。
CREATE TABLE sovereign_x3dh_acceptance_receipts (
    receipt_id UUID PRIMARY KEY,
    receipt_seq BIGSERIAL UNIQUE NOT NULL,
    opaque_room_ref BYTEA NOT NULL REFERENCES sovereign_rooms,
    dps_id_32 BYTEA CHECK (octet_length(dps_id_32) = 32),
    handshake_generation NUMERIC(20,0) CHECK (handshake_generation BETWEEN 1 AND 18446744073709551615),
    handshake_id BYTEA CHECK (octet_length(handshake_id) = 32),
    initial_message_hash BYTEA CHECK (octet_length(initial_message_hash) = 32),
    outcome TEXT NOT NULL CHECK (outcome IN ('accepted','rejected')),
    errcode TEXT,
    responder_account_id TEXT NOT NULL,
    responder_device_id TEXT NOT NULL,
    initiator_account_id TEXT NOT NULL,
    initiator_device_id TEXT NOT NULL,
    decided_at_ms BIGINT NOT NULL CHECK (decided_at_ms >= 0),
    jti_hash BYTEA UNIQUE NOT NULL CHECK (octet_length(jti_hash) = 32),
    device_signature BYTEA NOT NULL CHECK (octet_length(device_signature) = 64),
    idempotency_key UUID NOT NULL,
    request_hash BYTEA NOT NULL CHECK (octet_length(request_hash) = 32),
    stored_at_ms BIGINT NOT NULL CHECK (stored_at_ms >= 0),
    purge_after_ms BIGINT NOT NULL CHECK (purge_after_ms BETWEEN 0 AND stored_at_ms + 2592000000),
    UNIQUE (responder_account_id, responder_device_id, idempotency_key),
    UNIQUE (opaque_room_ref, dps_id_32, handshake_generation, handshake_id),
    CHECK ((outcome = 'accepted' AND errcode IS NULL) OR (outcome = 'rejected' AND errcode IS NOT NULL AND errcode IN
        ('EC_X3DH_METADATA_MISSING','EC_X3DH_METADATA_MISMATCH','EC_X3DH_AEAD_AUTH_FAILED',
         'EC_X3DH_DPS_ALREADY_ESTABLISHED','EC_X3DH_INITIAL_MESSAGE_INVALID','EC_X3DH_ALL_ZERO_DH'))),
    CHECK ((dps_id_32 IS NOT NULL AND handshake_generation IS NOT NULL AND handshake_id IS NOT NULL)
        OR (errcode IS NOT DISTINCT FROM 'EC_X3DH_METADATA_MISSING'
            AND COALESCE(initial_message_hash, dps_id_32, handshake_id) IS NOT NULL)
        OR (errcode IS NOT DISTINCT FROM 'EC_X3DH_METADATA_MISSING' AND handshake_generation IS NOT NULL))
);
CREATE UNIQUE INDEX sovereign_receipt_winner ON sovereign_x3dh_acceptance_receipts (opaque_room_ref, dps_id_32)
    WHERE outcome = 'accepted';
CREATE UNIQUE INDEX sovereign_receipt_partial_attempt ON sovereign_x3dh_acceptance_receipts
    (opaque_room_ref, initial_message_hash, dps_id_32, handshake_generation, handshake_id) NULLS NOT DISTINCT
    WHERE dps_id_32 IS NULL OR handshake_generation IS NULL OR handshake_id IS NULL;
CREATE INDEX sovereign_receipt_expiry ON sovereign_x3dh_acceptance_receipts (purge_after_ms, opaque_room_ref);
CREATE INDEX sovereign_receipt_reader ON sovereign_x3dh_acceptance_receipts (opaque_room_ref, receipt_seq);
CREATE INDEX sovereign_receipt_initiator ON sovereign_x3dh_acceptance_receipts (initiator_account_id, initiator_device_id);

CREATE TABLE sovereign_x3dh_receipt_nonces (
    receipt_id UUID PRIMARY KEY REFERENCES sovereign_x3dh_acceptance_receipts ON DELETE CASCADE,
    wrap_kid TEXT NOT NULL,
    wrap BYTEA NOT NULL CHECK (octet_length(wrap) = 60)
);
CREATE TRIGGER sovereign_receipt_nonce_immutable BEFORE UPDATE ON sovereign_x3dh_receipt_nonces
    FOR EACH ROW EXECUTE FUNCTION enforce_route_token_wrap_immutable();

CREATE FUNCTION sovereign_guard_x3dh_receipt() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        IF OLD.purge_after_ms > floor(extract(epoch FROM clock_timestamp()) * 1000) THEN
            RAISE EXCEPTION 'receipt retention active' USING ERRCODE='23514';
        END IF;
        RETURN OLD;
    END IF;
    IF NEW.purge_after_ms > OLD.purge_after_ms OR
       (to_jsonb(NEW) - 'purge_after_ms') IS DISTINCT FROM (to_jsonb(OLD) - 'purge_after_ms') THEN
        RAISE EXCEPTION 'receipt immutable' USING ERRCODE='23514';
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER sovereign_receipt_immutable BEFORE UPDATE OR DELETE ON sovereign_x3dh_acceptance_receipts
    FOR EACH ROW EXECUTE FUNCTION sovereign_guard_x3dh_receipt();

CREATE FUNCTION sovereign_shorten_x3dh_receipts() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE deadline BIGINT;
BEGIN
    IF TG_TABLE_NAME = 'sovereign_rooms' THEN
        deadline := COALESCE(NEW.tombstoned_at_ms, floor(extract(epoch FROM clock_timestamp()) * 1000)::bigint) + 86400000;
        UPDATE sovereign_x3dh_acceptance_receipts SET purge_after_ms = deadline
            WHERE opaque_room_ref = NEW.opaque_room_ref AND purge_after_ms > deadline;
    ELSE
        deadline := floor(extract(epoch FROM COALESCE(NEW.revoked_at, clock_timestamp())) * 1000)::bigint + 86400000;
        UPDATE sovereign_x3dh_acceptance_receipts SET purge_after_ms = deadline
            WHERE ((initiator_account_id, initiator_device_id) = (NEW.account_id, NEW.device_id)
                OR (responder_account_id, responder_device_id) = (NEW.account_id, NEW.device_id))
              AND purge_after_ms > deadline;
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER sovereign_receipt_room_end AFTER UPDATE OF state ON sovereign_rooms
    FOR EACH ROW WHEN (NEW.state IN ('tombstoned','purged') AND OLD.state <> NEW.state)
    EXECUTE FUNCTION sovereign_shorten_x3dh_receipts();
CREATE TRIGGER sovereign_receipt_device_end AFTER UPDATE OF state ON device_registrations
    FOR EACH ROW WHEN (NEW.state='revoked' AND OLD.state <> NEW.state)
    EXECUTE FUNCTION sovereign_shorten_x3dh_receipts();
