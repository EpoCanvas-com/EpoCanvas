ALTER TABLE ecas_totp_credentials
    ADD COLUMN IF NOT EXISTS enrollment_state TEXT NOT NULL DEFAULT 'active',
    ADD COLUMN IF NOT EXISTS enrollment_id TEXT,
    ADD COLUMN IF NOT EXISTS enrollment_device_id TEXT,
    ADD COLUMN IF NOT EXISTS confirmed_at TIMESTAMPTZ;

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'ecas_totp_credentials_enrollment_lifecycle'
          AND conrelid = 'ecas_totp_credentials'::regclass
    ) THEN
        ALTER TABLE ecas_totp_credentials
            ADD CONSTRAINT ecas_totp_credentials_enrollment_lifecycle
            CHECK (
                (
                    enrollment_state = 'pending'
                    AND enrollment_id IS NOT NULL
                    AND enrollment_device_id IS NOT NULL
                    AND confirmed_at IS NULL
                )
                OR (
                    enrollment_state = 'active'
                    AND enrollment_id IS NULL
                    AND enrollment_device_id IS NULL
                )
            );
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'ecas_totp_credentials_enrollment_device_fk'
          AND conrelid = 'ecas_totp_credentials'::regclass
    ) THEN
        ALTER TABLE ecas_totp_credentials
            ADD CONSTRAINT ecas_totp_credentials_enrollment_device_fk
            FOREIGN KEY (account_id, enrollment_device_id)
            REFERENCES device_registrations(account_id, device_id);
    END IF;
END
$$;

CREATE UNIQUE INDEX IF NOT EXISTS ecas_totp_credentials_enrollment_id_unique
    ON ecas_totp_credentials(enrollment_id)
    WHERE enrollment_id IS NOT NULL;
