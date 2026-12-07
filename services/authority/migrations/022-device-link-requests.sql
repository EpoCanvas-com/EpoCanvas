-- PREVIEW DEVICE-ADD-1（ALPHA-1-DEVICE-ADD-1-20261107）：§16 Path A／§16.1 場景 A 新增設備請求。
-- 新設備在核准與金鑰確認完成之前只存在本表，不寫 device_registrations（§23.4.9 state 只允許 active／revoked）；
-- 完成時才於同一交易插入 active 設備列、身分、SPK 與 OPK。ETV1 封套只在 approved 期間保存，終局即清除。
-- 到期以資料庫時間比對 expires_at（不另寫 expired 狀態）。不構成任何 Phase／批次完成證據；未簽發；無 secure 宣稱。
CREATE TABLE ecas_device_link_requests (
    link_id TEXT PRIMARY KEY,
    account_id TEXT NOT NULL REFERENCES ecas_accounts(account_id) ON DELETE CASCADE,
    new_device_id TEXT NOT NULL,
    token_version BIGINT NOT NULL CHECK (token_version BETWEEN 1 AND 9223372036854775807),
    state TEXT NOT NULL CHECK (state IN (
        'password_verified', 'pending', 'claimed', 'approved', 'completed', 'rejected', 'aborted'
    )),
    transfer_request_id UUID UNIQUE,
    link_secret_hash BYTEA CHECK (link_secret_hash IS NULL OR octet_length(link_secret_hash) = 32),
    new_device_encryption_key_public BYTEA UNIQUE
        CHECK (new_device_encryption_key_public IS NULL OR octet_length(new_device_encryption_key_public) = 32),
    new_identity_key_public BYTEA UNIQUE
        CHECK (new_identity_key_public IS NULL OR octet_length(new_identity_key_public) = 32),
    prekey_upload JSONB,
    approver_device_id TEXT,
    approver_device_encryption_key_public BYTEA
        CHECK (approver_device_encryption_key_public IS NULL OR octet_length(approver_device_encryption_key_public) = 32),
    approver_identity_key_public BYTEA
        CHECK (approver_identity_key_public IS NULL OR octet_length(approver_identity_key_public) = 32),
    etv1 BYTEA,
    etv1_sha256 BYTEA CHECK (etv1_sha256 IS NULL OR octet_length(etv1_sha256) = 32),
    confirmation_commitment BYTEA CHECK (confirmation_commitment IS NULL OR octet_length(confirmation_commitment) = 32),
    approval_signature BYTEA CHECK (approval_signature IS NULL OR octet_length(approval_signature) = 64),
    approved_at_ms BIGINT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    expires_at TIMESTAMPTZ NOT NULL,
    claimed_at TIMESTAMPTZ,
    approved_at TIMESTAMPTZ,
    ended_at TIMESTAMPTZ,
    UNIQUE (account_id, new_device_id),
    FOREIGN KEY (account_id, approver_device_id)
        REFERENCES device_registrations(account_id, device_id)
        ON DELETE CASCADE,
    CHECK ((state = 'password_verified') = (transfer_request_id IS NULL)),
    CHECK (state = 'password_verified' OR (
        link_secret_hash IS NOT NULL
        AND new_device_encryption_key_public IS NOT NULL
        AND new_identity_key_public IS NOT NULL
        AND prekey_upload IS NOT NULL
    )),
    CHECK (state NOT IN ('claimed', 'approved', 'completed') OR (
        approver_device_id IS NOT NULL
        AND approver_device_encryption_key_public IS NOT NULL
        AND approver_identity_key_public IS NOT NULL
        AND claimed_at IS NOT NULL
    )),
    CHECK ((state = 'approved') = (etv1 IS NOT NULL)),
    CHECK (state NOT IN ('approved', 'completed') OR (
        etv1_sha256 IS NOT NULL
        AND confirmation_commitment IS NOT NULL
        AND approval_signature IS NOT NULL
        AND approved_at_ms IS NOT NULL
        AND approved_at IS NOT NULL
    )),
    CHECK ((state IN ('completed', 'rejected', 'aborted')) = (ended_at IS NOT NULL))
);

CREATE INDEX ecas_device_link_requests_account_idx
    ON ecas_device_link_requests(account_id, created_at);

-- 只允許前進：password_verified→pending→claimed→approved→completed；未完成者可→rejected／aborted；終局不可再變。
-- 綁定欄位（帳號、新設備 id、帳號版本、transfer_request_id、雙方公鑰、核准內容）一經寫入不可改。
CREATE OR REPLACE FUNCTION enforce_device_link_request_transition()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    IF NEW.link_id IS DISTINCT FROM OLD.link_id
       OR NEW.account_id IS DISTINCT FROM OLD.account_id
       OR NEW.new_device_id IS DISTINCT FROM OLD.new_device_id
       OR NEW.token_version IS DISTINCT FROM OLD.token_version
       OR (OLD.transfer_request_id IS NOT NULL AND NEW.transfer_request_id IS DISTINCT FROM OLD.transfer_request_id)
       OR (OLD.new_device_encryption_key_public IS NOT NULL
           AND NEW.new_device_encryption_key_public IS DISTINCT FROM OLD.new_device_encryption_key_public)
       OR (OLD.new_identity_key_public IS NOT NULL AND NEW.new_identity_key_public IS DISTINCT FROM OLD.new_identity_key_public)
       OR (OLD.approver_device_id IS NOT NULL AND NEW.approver_device_id IS DISTINCT FROM OLD.approver_device_id)
       OR (OLD.etv1_sha256 IS NOT NULL AND NEW.etv1_sha256 IS DISTINCT FROM OLD.etv1_sha256)
       OR (OLD.approval_signature IS NOT NULL AND NEW.approval_signature IS DISTINCT FROM OLD.approval_signature) THEN
        RAISE EXCEPTION 'device link request binding is immutable' USING ERRCODE = '23514';
    END IF;
    IF NEW.state IS DISTINCT FROM OLD.state AND NOT (
        (OLD.state = 'password_verified' AND NEW.state = 'pending')
        OR (OLD.state = 'pending' AND NEW.state IN ('claimed', 'rejected', 'aborted'))
        OR (OLD.state = 'claimed' AND NEW.state IN ('approved', 'rejected', 'aborted'))
        OR (OLD.state = 'approved' AND NEW.state IN ('completed', 'rejected', 'aborted'))
    ) THEN
        RAISE EXCEPTION 'invalid device link request state transition' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END
$$;

CREATE TRIGGER ecas_device_link_requests_transition
BEFORE UPDATE ON ecas_device_link_requests
FOR EACH ROW
EXECUTE FUNCTION enforce_device_link_request_transition();

COMMENT ON TABLE ecas_device_link_requests IS
    'PREVIEW DEVICE-ADD-1: pending second-device registrations (section 16 Path A); devices become device_registrations rows only on completion.';
