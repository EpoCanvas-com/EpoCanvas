CREATE TABLE IF NOT EXISTS ecas_access_sessions (
    session_id TEXT PRIMARY KEY,
    account_id TEXT NOT NULL,
    device_id TEXT NOT NULL,
    state TEXT NOT NULL CHECK (state IN ('active', 'revoked')),
    token_version BIGINT NOT NULL CHECK (token_version BETWEEN 1 AND 9223372036854775807),
    revoked_at TIMESTAMPTZ,
    FOREIGN KEY (account_id, device_id)
        REFERENCES device_registrations(account_id, device_id)
        ON DELETE CASCADE,
    CHECK ((state = 'active' AND revoked_at IS NULL) OR (state = 'revoked' AND revoked_at IS NOT NULL))
);

CREATE INDEX IF NOT EXISTS ecas_access_sessions_device_state_idx
    ON ecas_access_sessions(account_id, device_id, state);
