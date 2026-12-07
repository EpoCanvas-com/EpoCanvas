-- PREVIEW：ALPHA-1-MSG-HISTORY-ACK-20261103（MSG-1；B-07 信封 ACK／lease／清理的最小可用子集）
-- §23.4.6 V7.4:17801-17852：envelope_ack 簽章 ACK、delivered → acked 轉換、acked_at_ms 取資料庫時間、
-- purge_after_ms = acked_at_ms + 24h、exact retry 回原時間戳。只涵蓋 fan-out 信封（Exine 現行收發路徑）。
-- 不做：lease、expires_at 過期分支（EC_ENVELOPE_ACK_EXPIRED）、purge 執行、撤銷級聯（皆登記 BACKLOG）。
-- 只新增欄位、表、約束與觸發器；不改動既有資料。信封內容欄位仍不可變。

ALTER TABLE sovereign_fanout_envelopes
    ADD COLUMN IF NOT EXISTS acked_at_ms BIGINT,
    ADD COLUMN IF NOT EXISTS purge_after_ms BIGINT;

-- 讀法（登記）：規格的 purge_after_ms 於建立時即有值、ACK 時取代；本實作尚無 expires_at／lease，ACK 前為 NULL。
ALTER TABLE sovereign_fanout_envelopes
    ADD CONSTRAINT sovereign_fanout_envelopes_ack_deadline_check CHECK (
        (acked_at_ms IS NULL AND purge_after_ms IS NULL)
        OR (acked_at_ms >= 0 AND purge_after_ms = acked_at_ms + 86400000)
    );

CREATE TABLE IF NOT EXISTS sovereign_fanout_envelope_acks (
    ack_id UUID PRIMARY KEY,
    envelope_id UUID NOT NULL UNIQUE
        REFERENCES sovereign_fanout_envelopes(envelope_id) ON DELETE RESTRICT,
    recipient_account_id TEXT NOT NULL,
    recipient_device_id TEXT NOT NULL,
    -- jti 只存 SHA-256；全域一次性（L17841 第 6 步）。
    jti_hash BYTEA NOT NULL UNIQUE CHECK (octet_length(jti_hash) = 32),
    ciphertext_hash BYTEA NOT NULL CHECK (octet_length(ciphertext_hash) = 32),
    received_at_ms BIGINT NOT NULL CHECK (received_at_ms >= 0),
    device_signature BYTEA NOT NULL CHECK (octet_length(device_signature) = 64),
    acked_at_ms BIGINT NOT NULL CHECK (acked_at_ms >= 0),
    purge_after_ms BIGINT NOT NULL CHECK (purge_after_ms = acked_at_ms + 86400000),
    FOREIGN KEY (recipient_account_id, recipient_device_id)
        REFERENCES device_registrations(account_id, device_id) ON DELETE RESTRICT
);

-- 信封守衛改版：INSERT 規則與 014 完全相同；UPDATE 只允許 ACK 欄位一次性由 NULL 設定，其餘欄位不得變更。
CREATE OR REPLACE FUNCTION sovereign_fanout_envelope_guard()
RETURNS trigger
LANGUAGE plpgsql
AS $$
DECLARE
    send_row sovereign_fanout_sends%ROWTYPE;
BEGIN
    IF TG_OP = 'UPDATE' THEN
        IF OLD.acked_at_ms IS NULL
            AND NEW.acked_at_ms IS NOT NULL
            AND (to_jsonb(NEW) - 'acked_at_ms' - 'purge_after_ms') = (to_jsonb(OLD) - 'acked_at_ms' - 'purge_after_ms')
            AND EXISTS (
                SELECT 1 FROM sovereign_fanout_envelope_acks AS ack
                WHERE ack.envelope_id = NEW.envelope_id
                  AND ack.acked_at_ms = NEW.acked_at_ms
                  AND ack.purge_after_ms = NEW.purge_after_ms
                  AND ack.recipient_account_id = NEW.target_account_id
                  AND ack.recipient_device_id = NEW.target_device_id
            ) THEN
            RETURN NEW;
        END IF;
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

CREATE OR REPLACE FUNCTION sovereign_fanout_envelope_ack_immutable()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    RAISE EXCEPTION 'sovereign fan-out envelope acknowledgements are immutable'
        USING ERRCODE = 'check_violation';
END;
$$;

DROP TRIGGER IF EXISTS sovereign_fanout_envelope_ack_immutable_trigger ON sovereign_fanout_envelope_acks;
CREATE TRIGGER sovereign_fanout_envelope_ack_immutable_trigger
    BEFORE UPDATE ON sovereign_fanout_envelope_acks
    FOR EACH ROW EXECUTE FUNCTION sovereign_fanout_envelope_ack_immutable();

CREATE INDEX IF NOT EXISTS sovereign_fanout_envelopes_unacked_idx
    ON sovereign_fanout_envelopes(opaque_room_ref, target_account_id, target_device_id, sequence)
    WHERE acked_at_ms IS NULL;
