CREATE TABLE IF NOT EXISTS ecas_accounts (
    account_id TEXT PRIMARY KEY,
    account_state TEXT NOT NULL CHECK (account_state IN ('active', 'terminal')),
    token_version BIGINT NOT NULL DEFAULT 1 CHECK (token_version >= 1)
);

CREATE TABLE IF NOT EXISTS ecas_devices (
    account_id TEXT NOT NULL,
    device_id TEXT NOT NULL,
    device_state TEXT NOT NULL CHECK (device_state IN ('active', 'revoked')),
    PRIMARY KEY (account_id, device_id),
    FOREIGN KEY (account_id) REFERENCES ecas_accounts(account_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS ecas_device_revocations (
    account_id TEXT NOT NULL,
    device_id TEXT NOT NULL,
    token_version BIGINT NOT NULL CHECK (token_version >= 1),
    revoked_at_ms BIGINT NOT NULL,
    PRIMARY KEY (account_id, device_id),
    FOREIGN KEY (account_id, device_id) REFERENCES ecas_devices(account_id, device_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS ecas_revocation_requests (
    request_id TEXT PRIMARY KEY,
    account_id TEXT NOT NULL,
    initiator_device_id TEXT NOT NULL,
    target_device_id TEXT NOT NULL,
    token_version BIGINT NOT NULL CHECK (token_version >= 1),
    token_version_retry_count INTEGER NOT NULL DEFAULT 0
        CHECK (token_version_retry_count BETWEEN 0 AND 3),
    committed_at_ms BIGINT NOT NULL,
    FOREIGN KEY (account_id) REFERENCES ecas_accounts(account_id) ON DELETE CASCADE,
    FOREIGN KEY (account_id, initiator_device_id) REFERENCES ecas_devices(account_id, device_id) ON DELETE CASCADE,
    FOREIGN KEY (account_id, target_device_id) REFERENCES ecas_devices(account_id, device_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS eposync_events (
    event_id TEXT PRIMARY KEY,
    room_id TEXT NOT NULL,
    sequence BIGINT NOT NULL CHECK (sequence >= 1),
    payload_json TEXT NOT NULL,
    UNIQUE (room_id, sequence)
);

CREATE TABLE IF NOT EXISTS eposync_room_members (
    room_id TEXT NOT NULL,
    account_id TEXT NOT NULL,
    PRIMARY KEY (room_id, account_id),
    FOREIGN KEY (account_id) REFERENCES ecas_accounts(account_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS eposync_cursor_issuances (
    cursor TEXT PRIMARY KEY,
    room_id TEXT NOT NULL,
    sequence BIGINT NOT NULL,
    issued_at_ms BIGINT NOT NULL
);
