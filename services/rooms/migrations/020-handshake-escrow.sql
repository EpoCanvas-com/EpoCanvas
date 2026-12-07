-- PREVIEW HS-1：只寄存公開 metadata 與 initial 密文；不存私鑰或明文。
CREATE TABLE sovereign_handshake_escrows (
    opaque_room_ref BYTEA NOT NULL REFERENCES sovereign_rooms(opaque_room_ref),
    creator_account_id TEXT NOT NULL,
    creator_device_id TEXT NOT NULL,
    counterpart_account_id TEXT NOT NULL,
    counterpart_device_id TEXT NOT NULL,
    handshake_generation NUMERIC(20,0) NOT NULL CHECK (handshake_generation BETWEEN 1 AND 18446744073709551615),
    prekey_bundle_id UUID NOT NULL REFERENCES x3dh_bundle_issues(bundle_id),
    message_id TEXT NOT NULL,
    initial_message BYTEA NOT NULL CHECK (octet_length(initial_message) BETWEEN 1 AND 65536),
    dps_id BYTEA NOT NULL CHECK (octet_length(dps_id)=32),
    handshake_id BYTEA NOT NULL CHECK (octet_length(handshake_id)=32),
    created_at_ms BIGINT NOT NULL,
    expires_at_ms BIGINT NOT NULL CHECK (expires_at_ms > created_at_ms),
    enqueued_at_ms BIGINT,
    PRIMARY KEY (opaque_room_ref, handshake_generation),
    FOREIGN KEY (creator_account_id, creator_device_id) REFERENCES device_registrations(account_id, device_id),
    FOREIGN KEY (counterpart_account_id, counterpart_device_id) REFERENCES device_registrations(account_id, device_id)
);
CREATE FUNCTION enforce_handshake_escrow_immutable() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN RAISE EXCEPTION 'handshake escrow deletion forbidden'; END IF;
    IF (to_jsonb(NEW) - 'enqueued_at_ms') IS DISTINCT FROM (to_jsonb(OLD) - 'enqueued_at_ms')
       OR OLD.enqueued_at_ms IS NOT NULL OR NEW.enqueued_at_ms IS NULL THEN
        RAISE EXCEPTION 'handshake escrow binding immutable';
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER handshake_escrow_immutable BEFORE UPDATE OR DELETE ON sovereign_handshake_escrows
FOR EACH ROW EXECUTE FUNCTION enforce_handshake_escrow_immutable();
