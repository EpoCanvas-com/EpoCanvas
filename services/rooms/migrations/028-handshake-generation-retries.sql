-- PREVIEW X6：只追加確定性拒絕與新代授權；020/024/025 的原始歷史與守衛保持原樣。
CREATE TABLE sovereign_handshake_rejections (
    opaque_room_ref BYTEA NOT NULL,
    handshake_generation NUMERIC(20,0) NOT NULL,
    request_hash BYTEA NOT NULL CHECK (octet_length(request_hash)=32),
    idempotency_key UUID NOT NULL,
    created_at_ms BIGINT NOT NULL,
    PRIMARY KEY (opaque_room_ref, handshake_generation),
    FOREIGN KEY (opaque_room_ref, handshake_generation)
        REFERENCES sovereign_handshake_escrows(opaque_room_ref, handshake_generation)
);
CREATE TABLE sovereign_handshake_retry_bindings (
    opaque_room_ref BYTEA NOT NULL,
    handshake_generation NUMERIC(20,0) NOT NULL,
    previous_generation NUMERIC(20,0) NOT NULL,
    prekey_bundle_id UUID NOT NULL UNIQUE REFERENCES x3dh_bundle_issues(bundle_id),
    counterpart_identity_key BYTEA NOT NULL CHECK (octet_length(counterpart_identity_key)=32),
    created_at_ms BIGINT NOT NULL,
    PRIMARY KEY (opaque_room_ref, handshake_generation),
    UNIQUE (opaque_room_ref, previous_generation),
    CHECK (handshake_generation=previous_generation+1 AND handshake_generation<=18446744073709551615),
    FOREIGN KEY (opaque_room_ref, previous_generation)
        REFERENCES sovereign_handshake_rejections(opaque_room_ref, handshake_generation),
    FOREIGN KEY (opaque_room_ref, handshake_generation)
        REFERENCES sovereign_handshake_escrows(opaque_room_ref, handshake_generation)
        DEFERRABLE INITIALLY DEFERRED
);
CREATE FUNCTION enforce_handshake_retry_history_immutable() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'handshake retry history immutable' USING ERRCODE='23514';
END $$;
CREATE TRIGGER handshake_rejection_immutable BEFORE UPDATE OR DELETE ON sovereign_handshake_rejections
FOR EACH ROW EXECUTE FUNCTION enforce_handshake_retry_history_immutable();
CREATE TRIGGER handshake_retry_binding_immutable BEFORE UPDATE OR DELETE ON sovereign_handshake_retry_bindings
FOR EACH ROW EXECUTE FUNCTION enforce_handshake_retry_history_immutable();
