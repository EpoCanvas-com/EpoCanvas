-- PREVIEW：ALPHA-1-B04C-ACCEPT-AUTHZ-20261102 — /accept 授權邊界的資料庫部分。
-- 依據：V7.4 §23.4.4 :17554（prekey 所有權與一次性消耗、未用 jti、同一 SERIALIZABLE 交易）、
--       §23.4.11 :18083-18118（linear_silo_audit_outbox 邏輯結構，逐欄照錄）。
-- 只增不改：不修改 012-017 既有物件。

-- 一個 X3DH bundle 至多被一次 /accept 消耗；一個 accept jti 只能使用一次；一個房間只會有一次接受。
CREATE TABLE IF NOT EXISTS sovereign_accept_prekey_consumptions (
    prekey_bundle_id UUID PRIMARY KEY
        REFERENCES x3dh_bundle_issues(bundle_id) ON DELETE RESTRICT,
    opaque_room_ref BYTEA NOT NULL UNIQUE
        REFERENCES sovereign_rooms(opaque_room_ref) ON DELETE RESTRICT,
    counterpart_account_id TEXT NOT NULL,
    counterpart_device_id TEXT NOT NULL,
    accept_jti BYTEA NOT NULL UNIQUE CHECK (octet_length(accept_jti) = 32),
    x3dh_initial_message_hash BYTEA NOT NULL CHECK (octet_length(x3dh_initial_message_hash) = 32),
    device_signature BYTEA NOT NULL CHECK (octet_length(device_signature) = 64),
    accepted_at_ms BIGINT NOT NULL CHECK (accepted_at_ms >= 0),
    consumed_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    FOREIGN KEY (counterpart_account_id, counterpart_device_id)
        REFERENCES device_registrations(account_id, device_id) ON DELETE RESTRICT
);

CREATE OR REPLACE FUNCTION enforce_sovereign_accept_consumption_immutable()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    RAISE EXCEPTION 'sovereign accept prekey consumption is immutable' USING ERRCODE = '23514';
END
$$;

DROP TRIGGER IF EXISTS sovereign_accept_prekey_consumptions_immutable ON sovereign_accept_prekey_consumptions;
CREATE TRIGGER sovereign_accept_prekey_consumptions_immutable
BEFORE UPDATE OR DELETE ON sovereign_accept_prekey_consumptions
FOR EACH ROW EXECUTE FUNCTION enforce_sovereign_accept_consumption_immutable();

-- PREVIEW：建房／接受回應中的 route token 以伺服器 AES-256-GCM 包裝後存放（nonce 12 + 密文 32 + tag 16），
-- 讓精確重放回傳原 token，而資料庫不保存明文 token（§23.4.5 :17627-17632 只存 HMAC）。RTK1（§23.4.13）延後。
ALTER TABLE sovereign_operation_replays
    ADD COLUMN IF NOT EXISTS route_token_wrap BYTEA
        CHECK (route_token_wrap IS NULL OR octet_length(route_token_wrap) = 60);

CREATE TABLE IF NOT EXISTS linear_silo_audit_outbox (
    outbox_id          UUID        PRIMARY KEY,
    event_type         TEXT        NOT NULL,
    actor              TEXT        NOT NULL,
    subject            TEXT        NOT NULL,
    metadata           JSONB       NOT NULL,
    occurred_at        TIMESTAMPTZ NOT NULL,

    status             TEXT        NOT NULL DEFAULT 'pending',
    attempt_count      INTEGER     NOT NULL DEFAULT 0,
    next_attempt_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    lease_owner        TEXT,
    lease_until        TIMESTAMPTZ,
    last_error_code    TEXT,
    last_error_detail  TEXT,
    forwarded_at       TIMESTAMPTZ,
    created_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at         TIMESTAMPTZ NOT NULL DEFAULT now(),

    CHECK (status IN ('pending', 'forwarded', 'failed')),
    CHECK (attempt_count >= 0),
    CHECK (
        (status = 'forwarded' AND forwarded_at IS NOT NULL)
        OR
        (status <> 'forwarded' AND forwarded_at IS NULL)
    )
);

CREATE INDEX IF NOT EXISTS linear_silo_audit_outbox_ready
    ON linear_silo_audit_outbox(next_attempt_at, created_at)
    WHERE status = 'pending';

CREATE INDEX IF NOT EXISTS linear_silo_audit_outbox_failed
    ON linear_silo_audit_outbox(created_at)
    WHERE status = 'failed';
