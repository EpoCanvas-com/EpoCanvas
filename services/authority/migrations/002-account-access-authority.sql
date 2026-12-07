ALTER TABLE ecas_accounts
    ADD COLUMN IF NOT EXISTS device_idle_timeout_days SMALLINT NOT NULL DEFAULT 30,
    ADD COLUMN IF NOT EXISTS totp_failure_count SMALLINT NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS totp_locked_until_ms BIGINT,
    ADD COLUMN IF NOT EXISTS totp_last_accepted_step BIGINT;

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'ecas_accounts_idle_timeout_range'
          AND conrelid = 'ecas_accounts'::regclass
    ) THEN
        ALTER TABLE ecas_accounts
            ADD CONSTRAINT ecas_accounts_idle_timeout_range
            CHECK (device_idle_timeout_days BETWEEN 1 AND 30);
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'ecas_accounts_totp_failure_count_range'
          AND conrelid = 'ecas_accounts'::regclass
    ) THEN
        ALTER TABLE ecas_accounts
            ADD CONSTRAINT ecas_accounts_totp_failure_count_range
            CHECK (totp_failure_count BETWEEN 0 AND 4);
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'ecas_accounts_totp_locked_until_ms_nonnegative'
          AND conrelid = 'ecas_accounts'::regclass
    ) THEN
        ALTER TABLE ecas_accounts
            ADD CONSTRAINT ecas_accounts_totp_locked_until_ms_nonnegative
            CHECK (totp_locked_until_ms IS NULL OR totp_locked_until_ms >= 0);
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'ecas_accounts_totp_last_step_nonnegative'
          AND conrelid = 'ecas_accounts'::regclass
    ) THEN
        ALTER TABLE ecas_accounts
            ADD CONSTRAINT ecas_accounts_totp_last_step_nonnegative
            CHECK (totp_last_accepted_step IS NULL OR totp_last_accepted_step >= 0);
    END IF;
END
$$;

CREATE TABLE IF NOT EXISTS device_registrations (
    account_id TEXT NOT NULL,
    device_id TEXT NOT NULL,
    device_encryption_key_public BYTEA NOT NULL,
    key_version BIGINT NOT NULL DEFAULT 1,
    state TEXT NOT NULL CHECK (state IN ('active', 'revoked')),
    registered_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    last_authenticated_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    revoked_at TIMESTAMPTZ,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (account_id, device_id),
    FOREIGN KEY (account_id) REFERENCES ecas_accounts(account_id) ON DELETE CASCADE,
    CONSTRAINT device_registrations_key_length
        CHECK (octet_length(device_encryption_key_public) = 32),
    CONSTRAINT device_registrations_key_version_positive
        CHECK (key_version >= 1),
    CHECK ((state = 'active' AND revoked_at IS NULL) OR (state = 'revoked' AND revoked_at IS NOT NULL))
);

CREATE UNIQUE INDEX IF NOT EXISTS device_registrations_key_unique
    ON device_registrations(device_encryption_key_public);

CREATE TABLE IF NOT EXISTS account_access_issuances (
    account_id TEXT NOT NULL,
    login_attempt_id TEXT NOT NULL,
    token_version BIGINT NOT NULL CHECK (token_version BETWEEN 1 AND 9223372036854775807),
    created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    materialized_at TIMESTAMPTZ,
    PRIMARY KEY (account_id, login_attempt_id, token_version),
    FOREIGN KEY (account_id) REFERENCES ecas_accounts(account_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS account_access_issuances_pending_idx
    ON account_access_issuances(account_id, token_version)
    WHERE materialized_at IS NULL;
