ALTER TABLE ecas_totp_credentials
    ADD COLUMN IF NOT EXISTS enrollment_failure_count SMALLINT NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS enrollment_locked_until TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS enrollment_created_at TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS enrollment_expires_at TIMESTAMPTZ;

UPDATE ecas_totp_credentials
SET enrollment_created_at = COALESCE(enrollment_created_at, statement_timestamp()),
    enrollment_expires_at = COALESCE(
        enrollment_expires_at,
        statement_timestamp() + INTERVAL '15 minutes'
    )
WHERE enrollment_state = 'pending';

ALTER TABLE ecas_totp_credentials
    DROP CONSTRAINT IF EXISTS ecas_totp_credentials_enrollment_lifecycle;

ALTER TABLE ecas_totp_credentials
    ADD CONSTRAINT ecas_totp_credentials_enrollment_lifecycle
    CHECK (
        (
            enrollment_state = 'pending'
            AND enrollment_id IS NOT NULL
            AND enrollment_device_id IS NOT NULL
            AND confirmed_at IS NULL
            AND enrollment_created_at IS NOT NULL
            AND enrollment_expires_at > enrollment_created_at
            AND (
                (
                    enrollment_failure_count BETWEEN 0 AND 4
                    AND enrollment_locked_until IS NULL
                )
                OR (
                    enrollment_failure_count = 5
                    AND enrollment_locked_until IS NOT NULL
                )
            )
        )
        OR (
            enrollment_state = 'active'
            AND enrollment_id IS NULL
            AND enrollment_device_id IS NULL
            AND enrollment_failure_count = 0
            AND enrollment_locked_until IS NULL
            AND enrollment_created_at IS NULL
            AND enrollment_expires_at IS NULL
        )
    );
