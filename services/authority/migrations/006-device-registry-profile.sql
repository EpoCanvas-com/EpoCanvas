DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM device_registrations)
       AND NOT EXISTS (
           SELECT 1
           FROM information_schema.columns
           WHERE table_schema = current_schema()
             AND table_name = 'device_registrations'
             AND column_name = 'device_encryption_key_public'
       ) THEN
        RAISE EXCEPTION
            'device registrations require authoritative key re-registration before schema upgrade';
    END IF;
END
$$;

ALTER TABLE device_registrations
    ADD COLUMN IF NOT EXISTS device_encryption_key_public BYTEA NOT NULL,
    ADD COLUMN IF NOT EXISTS key_version BIGINT NOT NULL DEFAULT 1,
    ADD COLUMN IF NOT EXISTS registered_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    ADD COLUMN IF NOT EXISTS updated_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp();

ALTER TABLE device_registrations
    ALTER COLUMN device_encryption_key_public SET NOT NULL,
    ALTER COLUMN key_version SET DEFAULT 1,
    ALTER COLUMN key_version SET NOT NULL,
    ALTER COLUMN registered_at SET DEFAULT clock_timestamp(),
    ALTER COLUMN registered_at SET NOT NULL,
    ALTER COLUMN updated_at SET DEFAULT clock_timestamp(),
    ALTER COLUMN updated_at SET NOT NULL;

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'device_registrations_key_length'
          AND conrelid = 'device_registrations'::regclass
    ) THEN
        ALTER TABLE device_registrations
            ADD CONSTRAINT device_registrations_key_length
            CHECK (octet_length(device_encryption_key_public) = 32);
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'device_registrations_key_version_positive'
          AND conrelid = 'device_registrations'::regclass
    ) THEN
        ALTER TABLE device_registrations
            ADD CONSTRAINT device_registrations_key_version_positive
            CHECK (key_version >= 1);
    END IF;
END
$$;

CREATE UNIQUE INDEX IF NOT EXISTS device_registrations_key_unique
    ON device_registrations(device_encryption_key_public);

CREATE OR REPLACE FUNCTION enforce_device_registration_immutability()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    IF NEW.device_encryption_key_public IS DISTINCT FROM OLD.device_encryption_key_public
       OR NEW.key_version IS DISTINCT FROM OLD.key_version THEN
        RAISE EXCEPTION 'device registration key and version are immutable'
            USING ERRCODE = '23514';
    END IF;
    NEW.updated_at = GREATEST(OLD.updated_at, clock_timestamp());
    RETURN NEW;
END
$$;

DROP TRIGGER IF EXISTS device_registrations_immutable_key ON device_registrations;
CREATE TRIGGER device_registrations_immutable_key
BEFORE UPDATE ON device_registrations
FOR EACH ROW
EXECUTE FUNCTION enforce_device_registration_immutability();
