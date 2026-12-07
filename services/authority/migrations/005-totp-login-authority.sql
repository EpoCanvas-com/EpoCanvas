CREATE TABLE IF NOT EXISTS ecas_totp_credentials (
    account_id TEXT PRIMARY KEY,
    secret BYTEA NOT NULL CHECK (octet_length(secret) = 20),
    FOREIGN KEY (account_id) REFERENCES ecas_accounts(account_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS ecas_password_step_attempts (
    login_attempt_id TEXT PRIMARY KEY,
    account_id TEXT NOT NULL,
    device_id TEXT NOT NULL,
    token_version BIGINT NOT NULL CHECK (token_version BETWEEN 1 AND 9223372036854775807),
    created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    consumed_at TIMESTAMPTZ,
    FOREIGN KEY (account_id, device_id)
        REFERENCES device_registrations(account_id, device_id)
        ON DELETE CASCADE
);
