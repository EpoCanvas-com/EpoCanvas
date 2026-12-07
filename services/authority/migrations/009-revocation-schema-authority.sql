ALTER TABLE device_registrations
    ADD COLUMN IF NOT EXISTS revocation_epoch BIGINT NOT NULL DEFAULT 0;

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1
        FROM pg_constraint
        WHERE conname = 'device_registrations_revocation_epoch_nonnegative'
          AND conrelid = 'device_registrations'::regclass
    ) THEN
        ALTER TABLE device_registrations
            ADD CONSTRAINT device_registrations_revocation_epoch_nonnegative
            CHECK (revocation_epoch >= 0);
    END IF;
END
$$;

ALTER TABLE ecas_device_revocations
    DROP CONSTRAINT IF EXISTS ecas_device_revocations_account_id_device_id_fkey;

ALTER TABLE ecas_device_revocations
    ADD CONSTRAINT ecas_device_revocations_device_registration_fkey
    FOREIGN KEY (account_id, device_id)
    REFERENCES device_registrations(account_id, device_id)
    ON DELETE CASCADE;

ALTER TABLE ecas_revocation_requests
    DROP CONSTRAINT IF EXISTS ecas_revocation_requests_account_id_initiator_device_id_fkey,
    DROP CONSTRAINT IF EXISTS ecas_revocation_requests_account_id_target_device_id_fkey;

ALTER TABLE ecas_revocation_requests
    ADD CONSTRAINT ecas_revocation_requests_initiator_device_registration_fkey
    FOREIGN KEY (account_id, initiator_device_id)
    REFERENCES device_registrations(account_id, device_id)
    ON DELETE CASCADE,
    ADD CONSTRAINT ecas_revocation_requests_target_device_registration_fkey
    FOREIGN KEY (account_id, target_device_id)
    REFERENCES device_registrations(account_id, device_id)
    ON DELETE CASCADE;

ALTER TABLE ecas_revocation_requests
    ADD COLUMN IF NOT EXISTS committed_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp();

ALTER TABLE ecas_revocation_requests
    ALTER COLUMN committed_at SET DEFAULT clock_timestamp(),
    ALTER COLUMN committed_at SET NOT NULL;

COMMENT ON COLUMN device_registrations.revocation_epoch IS
    'Monotonic per-device revocation epoch; increment atomically when this registration is revoked.';

COMMENT ON COLUMN ecas_device_revocations.revoked_at_ms IS
    'Legacy millisecond compatibility receipt; authoritative revocation time is device_registrations.revoked_at.';

COMMENT ON COLUMN ecas_revocation_requests.committed_at_ms IS
    'Legacy millisecond compatibility receipt; database-time receipt is committed_at.';
