CREATE TABLE x3dh_device_identities (
    account_id TEXT NOT NULL,
    device_id TEXT NOT NULL,
    identity_key_public BYTEA NOT NULL,
    registered_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (account_id, device_id),
    FOREIGN KEY (account_id, device_id)
        REFERENCES device_registrations(account_id, device_id)
        ON DELETE CASCADE,
    CHECK (octet_length(identity_key_public) = 32)
);

CREATE UNIQUE INDEX x3dh_device_identities_key_unique
    ON x3dh_device_identities(identity_key_public);

CREATE OR REPLACE FUNCTION enforce_x3dh_identity_key_immutability()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    IF NEW.identity_key_public IS DISTINCT FROM OLD.identity_key_public THEN
        RAISE EXCEPTION 'device identity key is immutable'
            USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END
$$;

CREATE TRIGGER x3dh_device_identities_immutable_key
BEFORE UPDATE ON x3dh_device_identities
FOR EACH ROW
EXECUTE FUNCTION enforce_x3dh_identity_key_immutability();

CREATE TABLE x3dh_signed_prekeys (
    account_id TEXT NOT NULL,
    device_id TEXT NOT NULL,
    descriptor_version SMALLINT NOT NULL,
    spk_id BIGINT NOT NULL,
    spk_public BYTEA NOT NULL,
    spk_signature BYTEA NOT NULL,
    not_before_ms NUMERIC(20, 0) NOT NULL,
    not_after_ms NUMERIC(20, 0) NOT NULL,
    is_current BOOLEAN NOT NULL DEFAULT TRUE,
    uploaded_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    superseded_at TIMESTAMPTZ,
    PRIMARY KEY (account_id, device_id, spk_id),
    FOREIGN KEY (account_id, device_id)
        REFERENCES x3dh_device_identities(account_id, device_id)
        ON DELETE CASCADE,
    CHECK (descriptor_version = 1),
    CHECK (spk_id BETWEEN 0 AND 4294967295),
    CHECK (octet_length(spk_public) = 32),
    CHECK (octet_length(spk_signature) = 64),
    CHECK (not_before_ms BETWEEN 0 AND 18446744073709551615),
    CHECK (not_after_ms BETWEEN 0 AND 18446744073709551615),
    CHECK (not_after_ms > not_before_ms),
    CHECK (
        (is_current AND superseded_at IS NULL)
        OR (NOT is_current AND superseded_at IS NOT NULL)
    )
);

CREATE UNIQUE INDEX x3dh_signed_prekeys_one_current
    ON x3dh_signed_prekeys(account_id, device_id)
    WHERE is_current;

CREATE TABLE x3dh_opks (
    account_id TEXT NOT NULL,
    device_id TEXT NOT NULL,
    opk_id BIGINT NOT NULL,
    opk_public BYTEA NOT NULL,
    state TEXT NOT NULL DEFAULT 'available',
    issued_bundle_id UUID,
    issued_at_ms NUMERIC(20, 0),
    uploaded_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (account_id, device_id, opk_id),
    FOREIGN KEY (account_id, device_id)
        REFERENCES x3dh_device_identities(account_id, device_id)
        ON DELETE CASCADE,
    CHECK (opk_id BETWEEN 0 AND 4294967294),
    CHECK (octet_length(opk_public) = 32),
    CHECK (state IN ('available', 'issued')),
    CHECK (issued_at_ms IS NULL OR issued_at_ms BETWEEN 0 AND 18446744073709551615),
    CHECK (
        (state = 'available' AND issued_bundle_id IS NULL AND issued_at_ms IS NULL)
        OR (state = 'issued' AND issued_bundle_id IS NOT NULL AND issued_at_ms IS NOT NULL)
    )
);

CREATE INDEX x3dh_opks_available_by_device
    ON x3dh_opks(account_id, device_id, opk_id)
    WHERE state = 'available';

CREATE OR REPLACE FUNCTION enforce_x3dh_opk_terminal_state()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    IF OLD.state = 'issued'
       AND (
           NEW.state IS DISTINCT FROM OLD.state
           OR NEW.issued_bundle_id IS DISTINCT FROM OLD.issued_bundle_id
           OR NEW.issued_at_ms IS DISTINCT FROM OLD.issued_at_ms
       ) THEN
        RAISE EXCEPTION 'issued one-time prekey state is terminal'
            USING ERRCODE = '23514';
    END IF;
    IF NEW.opk_public IS DISTINCT FROM OLD.opk_public THEN
        RAISE EXCEPTION 'one-time prekey public key is immutable'
            USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END
$$;

CREATE TRIGGER x3dh_opks_terminal_state
BEFORE UPDATE ON x3dh_opks
FOR EACH ROW
EXECUTE FUNCTION enforce_x3dh_opk_terminal_state();

COMMENT ON TABLE x3dh_device_identities IS
    'Independent native Ed25519 device identity authority; never the Device Encryption X25519 key.';
COMMENT ON TABLE x3dh_signed_prekeys IS
    'Verified ECCP-SPK-v1 descriptors; superseded rows are retained for the descriptor grace period.';
COMMENT ON TABLE x3dh_opks IS
    'X25519 one-time prekeys with the terminal available-to-issued state machine.';
