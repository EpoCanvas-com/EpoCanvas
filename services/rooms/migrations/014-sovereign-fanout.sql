-- PREVIEW：ALPHA-1-B03A-FANOUT-SERVER-20261027
-- Sovereign 房間多設備 fan-out 與 sender self-sync 伺服器端持久化（ECCP §16.2）。
-- 只新增表、約束與觸發器；不改動任何既有資料或既有表。
-- 信封內容（header/ciphertext/tag）一律為不透明位元組，伺服器不解密、不解析。
-- FANOUT_DEVICE_EXCLUDED 只寫服務自有本地紀錄；共用稽核 outbox 接線屬 B-05，本遷移不涉及。

CREATE TABLE IF NOT EXISTS sovereign_fanout_sends (
    send_id UUID PRIMARY KEY,
    opaque_room_ref BYTEA NOT NULL
        REFERENCES sovereign_rooms(opaque_room_ref) ON DELETE RESTRICT,
    sender_account_id TEXT NOT NULL
        REFERENCES ecas_accounts(account_id) ON DELETE RESTRICT,
    sender_device_id TEXT NOT NULL,
    counterpart_account_id TEXT NOT NULL
        REFERENCES ecas_accounts(account_id) ON DELETE RESTRICT,
    idempotency_key UUID NOT NULL,
    request_hash BYTEA NOT NULL CHECK (octet_length(request_hash) = 32),
    message_id TEXT NOT NULL CHECK (octet_length(message_id) BETWEEN 1 AND 255),
    sequence BIGINT NOT NULL CHECK (sequence >= 1),
    cap_value INTEGER NOT NULL CHECK (cap_value BETWEEN 1 AND 16),
    -- 最壞情況 Roster(R)=cap 加 Roster(S)\{S}=cap-1（預設 6+5=11，ECCP :14458）。
    target_count INTEGER NOT NULL CHECK (target_count >= 1 AND target_count <= 2 * cap_value - 1),
    created_at_ms BIGINT NOT NULL CHECK (created_at_ms >= 0),
    committed_at_ms BIGINT NOT NULL CHECK (committed_at_ms >= 0),
    CHECK (counterpart_account_id <> sender_account_id),
    UNIQUE (sender_account_id, idempotency_key),
    UNIQUE (opaque_room_ref, sender_account_id, message_id),
    UNIQUE (opaque_room_ref, sequence),
    -- 供信封以複合外鍵強制與所屬 send 列一致。
    UNIQUE (send_id, opaque_room_ref, sender_account_id, sender_device_id, message_id, sequence),
    FOREIGN KEY (sender_account_id, sender_device_id)
        REFERENCES device_registrations(account_id, device_id) ON DELETE RESTRICT
);

CREATE TABLE IF NOT EXISTS sovereign_fanout_envelopes (
    envelope_id UUID PRIMARY KEY,
    send_id UUID NOT NULL,
    opaque_room_ref BYTEA NOT NULL,
    sender_account_id TEXT NOT NULL,
    sender_device_id TEXT NOT NULL,
    target_account_id TEXT NOT NULL,
    target_device_id TEXT NOT NULL,
    target_role TEXT NOT NULL CHECK (target_role IN ('counterpart', 'self_sync')),
    message_id TEXT NOT NULL CHECK (octet_length(message_id) BETWEEN 1 AND 255),
    header_bytes BYTEA NOT NULL CHECK (octet_length(header_bytes) = 41),
    ciphertext_bytes BYTEA NOT NULL CHECK (octet_length(ciphertext_bytes) BETWEEN 1 AND 1048576),
    tag_bytes BYTEA NOT NULL CHECK (octet_length(tag_bytes) = 16),
    sequence BIGINT NOT NULL CHECK (sequence >= 1),
    created_at_ms BIGINT NOT NULL CHECK (created_at_ms >= 0),
    -- 發送設備本身永不為目標（RecipientDeviceSet 排除 S，ECCP :13744-13747）。
    CHECK (NOT (target_account_id = sender_account_id AND target_device_id = sender_device_id)),
    CHECK ((target_role = 'self_sync') = (target_account_id = sender_account_id)),
    UNIQUE (send_id, target_account_id, target_device_id),
    UNIQUE (opaque_room_ref, sender_account_id, message_id, target_account_id, target_device_id),
    FOREIGN KEY (send_id, opaque_room_ref, sender_account_id, sender_device_id, message_id, sequence)
        REFERENCES sovereign_fanout_sends(send_id, opaque_room_ref, sender_account_id, sender_device_id, message_id, sequence)
        ON DELETE RESTRICT,
    FOREIGN KEY (target_account_id, target_device_id)
        REFERENCES device_registrations(account_id, device_id) ON DELETE RESTRICT
);

CREATE INDEX IF NOT EXISTS sovereign_fanout_envelopes_target_sequence_idx
    ON sovereign_fanout_envelopes(opaque_room_ref, target_account_id, target_device_id, sequence);

CREATE TABLE IF NOT EXISTS sovereign_fanout_device_exclusions (
    exclusion_id UUID PRIMARY KEY,
    send_id UUID NOT NULL
        REFERENCES sovereign_fanout_sends(send_id) ON DELETE RESTRICT,
    event_type TEXT NOT NULL DEFAULT 'FANOUT_DEVICE_EXCLUDED'
        CHECK (event_type = 'FANOUT_DEVICE_EXCLUDED'),
    account_id TEXT NOT NULL,
    excluded_device_id TEXT NOT NULL,
    active_device_count INTEGER NOT NULL,
    cap_value INTEGER NOT NULL CHECK (cap_value BETWEEN 1 AND 16),
    recorded_at_ms BIGINT NOT NULL CHECK (recorded_at_ms >= 0),
    CHECK (active_device_count > cap_value),
    UNIQUE (send_id, account_id, excluded_device_id),
    FOREIGN KEY (account_id, excluded_device_id)
        REFERENCES device_registrations(account_id, device_id) ON DELETE RESTRICT
);

-- 信封插入：目標帳號只能是發送者或其唯一對端（1:1 Sovereign Room，ECCP :11177），
-- 且不得與同一 send 的排除紀錄重疊。
CREATE OR REPLACE FUNCTION sovereign_fanout_envelope_guard()
RETURNS trigger
LANGUAGE plpgsql
AS $$
DECLARE
    send_row sovereign_fanout_sends%ROWTYPE;
BEGIN
    IF TG_OP = 'UPDATE' THEN
        RAISE EXCEPTION 'sovereign fan-out envelopes are immutable'
            USING ERRCODE = 'check_violation';
    END IF;
    SELECT * INTO send_row FROM sovereign_fanout_sends WHERE send_id = NEW.send_id;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'fan-out envelope references unknown send'
            USING ERRCODE = 'foreign_key_violation';
    END IF;
    IF NEW.target_account_id <> send_row.sender_account_id
        AND NEW.target_account_id <> send_row.counterpart_account_id THEN
        RAISE EXCEPTION 'fan-out target account is neither sender nor counterpart'
            USING ERRCODE = 'check_violation';
    END IF;
    IF EXISTS (
        SELECT 1 FROM sovereign_fanout_device_exclusions
        WHERE send_id = NEW.send_id
          AND account_id = NEW.target_account_id
          AND excluded_device_id = NEW.target_device_id
    ) THEN
        RAISE EXCEPTION 'fan-out target device was excluded by cap for this send'
            USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS sovereign_fanout_envelope_guard_trigger ON sovereign_fanout_envelopes;
CREATE TRIGGER sovereign_fanout_envelope_guard_trigger
    BEFORE INSERT OR UPDATE ON sovereign_fanout_envelopes
    FOR EACH ROW EXECUTE FUNCTION sovereign_fanout_envelope_guard();

CREATE OR REPLACE FUNCTION sovereign_fanout_exclusion_guard()
RETURNS trigger
LANGUAGE plpgsql
AS $$
DECLARE
    send_row sovereign_fanout_sends%ROWTYPE;
BEGIN
    IF TG_OP = 'UPDATE' THEN
        RAISE EXCEPTION 'fan-out exclusion records are immutable'
            USING ERRCODE = 'check_violation';
    END IF;
    SELECT * INTO send_row FROM sovereign_fanout_sends WHERE send_id = NEW.send_id;
    IF NOT FOUND
        OR NEW.cap_value <> send_row.cap_value
        OR (NEW.account_id <> send_row.sender_account_id
            AND NEW.account_id <> send_row.counterpart_account_id) THEN
        RAISE EXCEPTION 'fan-out exclusion inconsistent with its send'
            USING ERRCODE = 'check_violation';
    END IF;
    IF EXISTS (
        SELECT 1 FROM sovereign_fanout_envelopes
        WHERE send_id = NEW.send_id
          AND target_account_id = NEW.account_id
          AND target_device_id = NEW.excluded_device_id
    ) THEN
        RAISE EXCEPTION 'excluded device already holds an envelope for this send'
            USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS sovereign_fanout_exclusion_guard_trigger ON sovereign_fanout_device_exclusions;
CREATE TRIGGER sovereign_fanout_exclusion_guard_trigger
    BEFORE INSERT OR UPDATE ON sovereign_fanout_device_exclusions
    FOR EACH ROW EXECUTE FUNCTION sovereign_fanout_exclusion_guard();

-- 全有或全無（任務 F3）：COMMIT 時每個 send 的信封數必須恰等於 target_count。
CREATE OR REPLACE FUNCTION sovereign_fanout_count_guard()
RETURNS trigger
LANGUAGE plpgsql
AS $$
DECLARE
    expected INTEGER;
    actual INTEGER;
BEGIN
    SELECT target_count INTO expected FROM sovereign_fanout_sends WHERE send_id = NEW.send_id;
    IF NOT FOUND THEN
        RETURN NULL;
    END IF;
    SELECT count(*) INTO actual FROM sovereign_fanout_envelopes WHERE send_id = NEW.send_id;
    IF actual <> expected THEN
        RAISE EXCEPTION 'fan-out send % has % envelopes, expected %', NEW.send_id, actual, expected
            USING ERRCODE = 'check_violation';
    END IF;
    RETURN NULL;
END;
$$;

DROP TRIGGER IF EXISTS sovereign_fanout_send_count_trigger ON sovereign_fanout_sends;
CREATE CONSTRAINT TRIGGER sovereign_fanout_send_count_trigger
    AFTER INSERT ON sovereign_fanout_sends
    DEFERRABLE INITIALLY DEFERRED
    FOR EACH ROW EXECUTE FUNCTION sovereign_fanout_count_guard();

DROP TRIGGER IF EXISTS sovereign_fanout_envelope_count_trigger ON sovereign_fanout_envelopes;
CREATE CONSTRAINT TRIGGER sovereign_fanout_envelope_count_trigger
    AFTER INSERT ON sovereign_fanout_envelopes
    DEFERRABLE INITIALLY DEFERRED
    FOR EACH ROW EXECUTE FUNCTION sovereign_fanout_count_guard();

DROP TRIGGER IF EXISTS sovereign_fanout_sends_immutable_trigger ON sovereign_fanout_sends;
CREATE OR REPLACE FUNCTION sovereign_fanout_send_immutable()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    RAISE EXCEPTION 'sovereign fan-out sends are immutable'
        USING ERRCODE = 'check_violation';
END;
$$;
CREATE TRIGGER sovereign_fanout_sends_immutable_trigger
    BEFORE UPDATE ON sovereign_fanout_sends
    FOR EACH ROW EXECUTE FUNCTION sovereign_fanout_send_immutable();
