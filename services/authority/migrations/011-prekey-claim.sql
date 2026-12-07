CREATE TABLE x3dh_bundle_issues (
    bundle_id UUID PRIMARY KEY,
    initiator_account_id TEXT NOT NULL,
    initiator_device_id TEXT NOT NULL,
    responder_account_id TEXT NOT NULL,
    responder_device_id TEXT NOT NULL,
    dps_id BYTEA NOT NULL,
    handshake_generation NUMERIC(20, 0) NOT NULL,
    descriptor_version SMALLINT NOT NULL,
    identity_key_public BYTEA NOT NULL,
    spk_id BIGINT NOT NULL,
    spk_public BYTEA NOT NULL,
    spk_signature BYTEA NOT NULL,
    not_before_ms NUMERIC(20, 0) NOT NULL,
    not_after_ms NUMERIC(20, 0) NOT NULL,
    opk_id BIGINT,
    opk_public BYTEA,
    bundle_json TEXT NOT NULL,
    result_http_status SMALLINT,
    result_errcode TEXT,
    result_violation TEXT,
    issued_at_ms NUMERIC(20, 0) NOT NULL,
    UNIQUE (initiator_device_id, responder_device_id, dps_id, handshake_generation),
    FOREIGN KEY (initiator_account_id, initiator_device_id)
        REFERENCES device_registrations(account_id, device_id)
        ON DELETE CASCADE,
    FOREIGN KEY (responder_account_id, responder_device_id)
        REFERENCES x3dh_device_identities(account_id, device_id)
        ON DELETE CASCADE,
    CHECK (octet_length(dps_id) = 32),
    CHECK (handshake_generation BETWEEN 1 AND 18446744073709551615),
    CHECK (descriptor_version = 1),
    CHECK (octet_length(identity_key_public) = 32),
    CHECK (spk_id BETWEEN 0 AND 4294967295),
    CHECK (octet_length(spk_public) = 32),
    CHECK (octet_length(spk_signature) = 64),
    CHECK (not_before_ms BETWEEN 0 AND 18446744073709551615),
    CHECK (not_after_ms BETWEEN 0 AND 18446744073709551615),
    CHECK (not_after_ms > not_before_ms),
    CHECK (opk_id IS NULL OR opk_id BETWEEN 0 AND 4294967294),
    CHECK ((opk_id IS NULL) = (opk_public IS NULL)),
    CHECK (opk_public IS NULL OR octet_length(opk_public) = 32),
    CHECK (issued_at_ms BETWEEN 0 AND 18446744073709551615),
    CHECK (
        (result_http_status IS NULL AND result_errcode IS NULL AND result_violation IS NULL)
        OR (result_http_status = 200 AND result_errcode IS NULL AND result_violation IS NULL)
        OR (result_http_status = 400 AND result_errcode IS NOT NULL AND result_violation IS NOT NULL)
    )
);

CREATE INDEX x3dh_bundle_issues_responder
    ON x3dh_bundle_issues(responder_device_id, issued_at_ms);

COMMENT ON TABLE x3dh_bundle_issues IS
    'Immutable X3DH bundle allocation with exact-key replay and at most one terminally issued OPK.';
