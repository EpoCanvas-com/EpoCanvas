-- PREVIEW B-04 [ALPHA-1-B04-INVITE-ROOM-20261102]
-- Sovereign 房間邀請（ECCP §11.1 :9548-9569）、單次原子兌換與收據狀態機（§11.2 :9571-9644）、
-- 建房綁定（§23.4.4 :17555：accept 同交易標收據 consumed）、盲路由與邀請配額計數（§23.1 :17012-17049）。
-- 邀請 token 只存 SHA-256 雜湊；只新增，不修改既有表。

CREATE TABLE IF NOT EXISTS sovereign_invites (
    jti UUID PRIMARY KEY,
    token_hash BYTEA NOT NULL UNIQUE
        CHECK (octet_length(token_hash) = 32),
    opaque_room_ref BYTEA NOT NULL
        REFERENCES sovereign_rooms(opaque_room_ref) ON DELETE RESTRICT,
    issuer_account_id TEXT NOT NULL
        REFERENCES ecas_accounts(account_id) ON DELETE RESTRICT,
    issuer_device_id TEXT NOT NULL,
    invitee_account_id TEXT NOT NULL
        REFERENCES ecas_accounts(account_id) ON DELETE RESTRICT,
    max_uses SMALLINT NOT NULL DEFAULT 1 CHECK (max_uses = 1),
    uses_remaining SMALLINT NOT NULL CHECK (uses_remaining IN (0, 1)),
    status TEXT NOT NULL CHECK (status IN ('issued', 'redeemed', 'revoked')),
    issued_at_ms BIGINT NOT NULL CHECK (issued_at_ms >= 0),
    expires_at_ms BIGINT NOT NULL,
    redeemed_at_ms BIGINT,
    revoked_at_ms BIGINT,
    CHECK (issuer_account_id <> invitee_account_id),
    CHECK (expires_at_ms - issued_at_ms BETWEEN 3600000 AND 604800000),
    CHECK (
        (status = 'issued' AND uses_remaining = 1 AND redeemed_at_ms IS NULL AND revoked_at_ms IS NULL)
        OR (status = 'redeemed' AND uses_remaining = 0 AND redeemed_at_ms IS NOT NULL AND revoked_at_ms IS NULL)
        OR (status = 'revoked' AND uses_remaining = 1 AND redeemed_at_ms IS NULL AND revoked_at_ms IS NOT NULL)
    )
);

-- 每間房同時至多一張未兌換邀請（1:1 房只有一個 counterpart 槽，§13.2 :11171）。
CREATE UNIQUE INDEX IF NOT EXISTS sovereign_invites_one_live_per_room
    ON sovereign_invites(opaque_room_ref) WHERE status = 'issued';
CREATE INDEX IF NOT EXISTS sovereign_invites_room_idx
    ON sovereign_invites(opaque_room_ref);

-- §11.2 步驟 3／兌換交易「Add jti to consumed-nonce table」。
CREATE TABLE IF NOT EXISTS sovereign_invite_consumed_nonces (
    jti UUID PRIMARY KEY
        REFERENCES sovereign_invites(jti) ON DELETE RESTRICT,
    consumed_at_ms BIGINT NOT NULL CHECK (consumed_at_ms >= 0)
);

-- §11.2 收據：綁定 (jti, opaque_room_ref, invitee_account_id)；狀態 :9627-9628。
CREATE TABLE IF NOT EXISTS sovereign_invite_redemptions (
    jti UUID PRIMARY KEY
        REFERENCES sovereign_invite_consumed_nonces(jti) ON DELETE RESTRICT,
    opaque_room_ref BYTEA NOT NULL
        REFERENCES sovereign_rooms(opaque_room_ref) ON DELETE RESTRICT,
    invitee_account_id TEXT NOT NULL
        REFERENCES ecas_accounts(account_id) ON DELETE RESTRICT,
    redeem_idempotency_key UUID NOT NULL,
    request_hash BYTEA NOT NULL CHECK (octet_length(request_hash) = 32),
    status TEXT NOT NULL CHECK (status IN ('authorized_pending', 'consumed', 'expired_pending')),
    redeemed_at_ms BIGINT NOT NULL CHECK (redeemed_at_ms >= 0),
    expires_at_ms BIGINT NOT NULL,
    consumed_at_ms BIGINT,
    accept_idempotency_key UUID,
    UNIQUE (invitee_account_id, redeem_idempotency_key),
    CHECK (expires_at_ms > redeemed_at_ms),
    CHECK ((status = 'consumed') = (consumed_at_ms IS NOT NULL AND accept_idempotency_key IS NOT NULL))
);

CREATE INDEX IF NOT EXISTS sovereign_invite_redemptions_room_status_idx
    ON sovereign_invite_redemptions(opaque_room_ref, status);

CREATE OR REPLACE FUNCTION enforce_sovereign_invite_transition()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    IF NEW.jti IS DISTINCT FROM OLD.jti
       OR NEW.token_hash IS DISTINCT FROM OLD.token_hash
       OR NEW.opaque_room_ref IS DISTINCT FROM OLD.opaque_room_ref
       OR NEW.issuer_account_id IS DISTINCT FROM OLD.issuer_account_id
       OR NEW.invitee_account_id IS DISTINCT FROM OLD.invitee_account_id
       OR NEW.issued_at_ms IS DISTINCT FROM OLD.issued_at_ms
       OR NEW.expires_at_ms IS DISTINCT FROM OLD.expires_at_ms THEN
        RAISE EXCEPTION 'sovereign invite binding is immutable' USING ERRCODE = '23514';
    END IF;
    IF NEW.status IS DISTINCT FROM OLD.status THEN
        IF NOT (OLD.status = 'issued' AND NEW.status IN ('redeemed', 'revoked')) THEN
            RAISE EXCEPTION 'invalid sovereign invite transition' USING ERRCODE = '23514';
        END IF;
    ELSIF OLD.status <> 'issued' AND ROW(NEW.*) IS DISTINCT FROM ROW(OLD.*) THEN
        RAISE EXCEPTION 'terminal sovereign invite is immutable' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END
$$;

DROP TRIGGER IF EXISTS sovereign_invites_transition ON sovereign_invites;
CREATE TRIGGER sovereign_invites_transition
BEFORE UPDATE ON sovereign_invites
FOR EACH ROW EXECUTE FUNCTION enforce_sovereign_invite_transition();

-- 收據狀態機（:9631-9644）：只允許 authorized_pending → consumed | expired_pending；終態不可變。
CREATE OR REPLACE FUNCTION enforce_sovereign_invite_redemption_transition()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    IF NEW.jti IS DISTINCT FROM OLD.jti
       OR NEW.opaque_room_ref IS DISTINCT FROM OLD.opaque_room_ref
       OR NEW.invitee_account_id IS DISTINCT FROM OLD.invitee_account_id
       OR NEW.redeem_idempotency_key IS DISTINCT FROM OLD.redeem_idempotency_key
       OR NEW.request_hash IS DISTINCT FROM OLD.request_hash
       OR NEW.redeemed_at_ms IS DISTINCT FROM OLD.redeemed_at_ms
       OR NEW.expires_at_ms IS DISTINCT FROM OLD.expires_at_ms THEN
        RAISE EXCEPTION 'sovereign invite receipt binding is immutable' USING ERRCODE = '23514';
    END IF;
    IF NEW.status IS DISTINCT FROM OLD.status THEN
        IF NOT (OLD.status = 'authorized_pending' AND NEW.status IN ('consumed', 'expired_pending')) THEN
            RAISE EXCEPTION 'invalid sovereign invite receipt transition' USING ERRCODE = '23514';
        END IF;
    ELSIF OLD.status <> 'authorized_pending' AND ROW(NEW.*) IS DISTINCT FROM ROW(OLD.*) THEN
        RAISE EXCEPTION 'terminal sovereign invite receipt is immutable' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END
$$;

DROP TRIGGER IF EXISTS sovereign_invite_redemptions_transition ON sovereign_invite_redemptions;
CREATE TRIGGER sovereign_invite_redemptions_transition
BEFORE UPDATE ON sovereign_invite_redemptions
FOR EACH ROW EXECUTE FUNCTION enforce_sovereign_invite_redemption_transition();

-- 建房綁定（PREVIEW 保守讀法）：initializing → active 必須已有該房、該 counterpart 的 consumed 收據。
CREATE OR REPLACE FUNCTION enforce_sovereign_room_invite_binding()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    IF OLD.state = 'initializing' AND NEW.state = 'active' THEN
        IF NOT EXISTS (
            SELECT 1
            FROM sovereign_invite_redemptions AS receipt
            WHERE receipt.opaque_room_ref = NEW.opaque_room_ref
              AND receipt.invitee_account_id = NEW.counterpart_account_id
              AND receipt.status = 'consumed'
        ) THEN
            RAISE EXCEPTION 'sovereign room activation requires a consumed invite receipt'
                USING ERRCODE = '23514';
        END IF;
    END IF;
    RETURN NEW;
END
$$;

DROP TRIGGER IF EXISTS sovereign_room_invite_binding ON sovereign_rooms;
CREATE TRIGGER sovereign_room_invite_binding
BEFORE UPDATE ON sovereign_rooms
FOR EACH ROW EXECUTE FUNCTION enforce_sovereign_room_invite_binding();

-- §23.1 每收件設備每 UTC 日入站位元組（blind_inbound_bytes）與每建房帳號每 UTC 日邀請簽發數（invite_issue）。
CREATE TABLE IF NOT EXISTS sovereign_quota_counters (
    quota_kind TEXT NOT NULL CHECK (quota_kind IN ('invite_issue', 'blind_inbound_bytes')),
    account_id TEXT NOT NULL,
    device_id TEXT NOT NULL DEFAULT '',
    utc_day INTEGER NOT NULL CHECK (utc_day >= 0),
    used BIGINT NOT NULL CHECK (used >= 0),
    PRIMARY KEY (quota_kind, account_id, device_id, utc_day)
);
