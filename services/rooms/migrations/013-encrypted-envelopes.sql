ALTER TABLE sovereign_rooms
    ADD COLUMN IF NOT EXISTS envelope_sequence BIGINT NOT NULL DEFAULT 0
        CHECK (envelope_sequence >= 0);

CREATE TABLE IF NOT EXISTS sovereign_device_routes (
    route_token_hash BYTEA PRIMARY KEY
        CHECK (octet_length(route_token_hash) = 32),
    opaque_room_ref BYTEA NOT NULL
        REFERENCES sovereign_rooms(opaque_room_ref) ON DELETE RESTRICT,
    account_id TEXT NOT NULL
        REFERENCES ecas_accounts(account_id) ON DELETE RESTRICT,
    device_id TEXT NOT NULL,
    route_state TEXT NOT NULL CHECK (route_state IN ('active', 'revoked')),
    created_at_ms BIGINT NOT NULL CHECK (created_at_ms >= 0),
    revoked_at_ms BIGINT,
    UNIQUE (opaque_room_ref, account_id, device_id),
    FOREIGN KEY (account_id, device_id)
        REFERENCES device_registrations(account_id, device_id) ON DELETE RESTRICT,
    CHECK ((route_state = 'active' AND revoked_at_ms IS NULL)
        OR (route_state = 'revoked' AND revoked_at_ms IS NOT NULL))
);

CREATE TABLE IF NOT EXISTS sovereign_envelopes (
    envelope_id UUID PRIMARY KEY,
    opaque_room_ref BYTEA NOT NULL
        REFERENCES sovereign_rooms(opaque_room_ref) ON DELETE RESTRICT,
    recipient_route_hash BYTEA NOT NULL
        REFERENCES sovereign_device_routes(route_token_hash) ON DELETE RESTRICT,
    sender_account_id TEXT NOT NULL
        REFERENCES ecas_accounts(account_id) ON DELETE RESTRICT,
    sender_device_id TEXT NOT NULL,
    idempotency_key UUID NOT NULL,
    request_hash BYTEA NOT NULL CHECK (octet_length(request_hash) = 32),
    message_id TEXT NOT NULL CHECK (octet_length(message_id) BETWEEN 1 AND 255),
    header_bytes BYTEA NOT NULL CHECK (octet_length(header_bytes) = 41),
    ciphertext_bytes BYTEA NOT NULL CHECK (octet_length(ciphertext_bytes) BETWEEN 1 AND 1048576),
    tag_bytes BYTEA NOT NULL CHECK (octet_length(tag_bytes) = 16),
    sequence BIGINT NOT NULL CHECK (sequence >= 1),
    created_at_ms BIGINT NOT NULL CHECK (created_at_ms >= 0),
    UNIQUE (opaque_room_ref, sequence),
    UNIQUE (sender_account_id, idempotency_key),
    FOREIGN KEY (sender_account_id, sender_device_id)
        REFERENCES device_registrations(account_id, device_id) ON DELETE RESTRICT
);

CREATE INDEX IF NOT EXISTS sovereign_device_routes_room_state_idx
    ON sovereign_device_routes(opaque_room_ref, route_state);
CREATE INDEX IF NOT EXISTS sovereign_envelopes_route_sequence_idx
    ON sovereign_envelopes(recipient_route_hash, sequence);
