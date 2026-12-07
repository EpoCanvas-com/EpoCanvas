-- PREVIEW：ALPHA-1-B03C-HANDSHAKE-TRANSPORT-20261102 — fan-out 信封承載 X3DH initial_message_v2。
-- ECCP_V7_4_COMPLETE_ARCHITECTURE.md §23.4.3 :17258-17287（X3DH metadata 可空、全有或全無）、
-- §23.4.5 :17636-17708（enqueue 欄位）、§23.4.6 :17884-17893（投遞 metadata）、§16.2 :13561-13567
-- （initial 容器即 Linear Silo ciphertext，邊界由外層長度提供）、§23.1 :17050-17056（每則載荷上限）。
-- 只新增欄位與約束，不改既有資料：既有列三欄皆為 NULL 且 header/tag 非 NULL，新增 CHECK 對既有列成立。
-- 伺服器仍只保存不透明位元組，不解析容器內容。

ALTER TABLE sovereign_fanout_envelopes
    ADD COLUMN IF NOT EXISTS dps_id_32 BYTEA
        CHECK (dps_id_32 IS NULL OR octet_length(dps_id_32) = 32),
    ADD COLUMN IF NOT EXISTS handshake_generation NUMERIC(20, 0)
        CHECK (handshake_generation IS NULL
            OR handshake_generation BETWEEN 1 AND 18446744073709551615),
    ADD COLUMN IF NOT EXISTS handshake_id BYTEA
        CHECK (handshake_id IS NULL OR octet_length(handshake_id) = 32),
    ALTER COLUMN header_bytes DROP NOT NULL,
    ALTER COLUMN tag_bytes DROP NOT NULL;

-- 一般信封：三欄皆 NULL，header 41／tag 16 必填（沿用 014 的長度 CHECK）。
-- initial 信封：三欄皆非 NULL，header/tag 為 NULL，整個容器在 ciphertext_bytes，且不超過 64000 位元組。
ALTER TABLE sovereign_fanout_envelopes
    ADD CONSTRAINT sovereign_fanout_envelopes_x3dh_shape CHECK (
        (dps_id_32 IS NULL AND handshake_generation IS NULL AND handshake_id IS NULL
            AND header_bytes IS NOT NULL AND tag_bytes IS NOT NULL)
        OR
        (dps_id_32 IS NOT NULL AND handshake_generation IS NOT NULL AND handshake_id IS NOT NULL
            AND header_bytes IS NULL AND tag_bytes IS NULL
            AND octet_length(ciphertext_bytes) <= 64000)
    );

-- 同一目標設備不得再次入列同一 handshake_id（重放；讀法 B，待所有者確認）。
CREATE UNIQUE INDEX IF NOT EXISTS sovereign_fanout_envelopes_handshake_once_idx
    ON sovereign_fanout_envelopes(target_account_id, target_device_id, handshake_id)
    WHERE handshake_id IS NOT NULL;
