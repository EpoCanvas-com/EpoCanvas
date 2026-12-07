CREATE TABLE sovereign_room_device_pins (
    opaque_room_ref bytea NOT NULL REFERENCES sovereign_rooms(opaque_room_ref) ON DELETE CASCADE,
    signer_account_id text NOT NULL,
    signer_device_id text NOT NULL,
    subject_account_id text NOT NULL,
    subject_device_id text NOT NULL,
    statement jsonb NOT NULL,
    PRIMARY KEY (opaque_room_ref, signer_account_id, signer_device_id, subject_account_id, subject_device_id),
    CHECK (signer_account_id <> subject_account_id)
);
