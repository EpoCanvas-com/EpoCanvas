-- Receipts and remove tombstones survive event deletion and coordinated restore.
CREATE TABLE eposync_operations (
    event_id uuid NOT NULL,
    action text NOT NULL CHECK (action IN ('append','remove')),
    room_id text NOT NULL,
    room_sequence bigint NOT NULL CHECK (room_sequence > 0),
    content_sha256 bytea NOT NULL CHECK (octet_length(content_sha256) = 32),
    PRIMARY KEY (event_id,action),
    UNIQUE (room_id,room_sequence,action)
);
