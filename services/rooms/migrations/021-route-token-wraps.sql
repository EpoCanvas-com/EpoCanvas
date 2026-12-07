-- PREVIEW ROUTE-1（ALPHA-1-ROUTE-1-20261105）：每台設備路由權杖的可恢復封裝紀錄（對應審計 F-01）。
-- 資料庫仍只存 HMAC hash（§23.4.5 :17627-17632）；封裝以獨立路由封裝金鑰 AES-256-GCM（nonce 12 + 密文 32 + tag 16），
-- 記錄 key id 以支援 active＋previous 輪替；AAD 綁定操作種類、帳號、設備與房間。RTK1（§23.4.13）延後，屆時替換本表。
CREATE TABLE sovereign_route_token_wraps (
    route_token_hash BYTEA PRIMARY KEY
        REFERENCES sovereign_device_routes(route_token_hash) ON DELETE RESTRICT,
    opaque_room_ref BYTEA NOT NULL,
    account_id TEXT NOT NULL,
    device_id TEXT NOT NULL,
    wrap_kid TEXT NOT NULL CHECK (wrap_kid ~ '^[A-Za-z0-9._-]{1,128}$'),
    wrap BYTEA NOT NULL CHECK (octet_length(wrap) = 60),
    created_at_ms BIGINT NOT NULL CHECK (created_at_ms >= 0),
    UNIQUE (opaque_room_ref, account_id, device_id),
    FOREIGN KEY (opaque_room_ref, account_id, device_id)
        REFERENCES sovereign_device_routes(opaque_room_ref, account_id, device_id) ON DELETE RESTRICT
);

-- 封裝寫入後不可改寫或刪除：輪替只新增 active 金鑰並保留 previous，不重新封裝。
CREATE FUNCTION enforce_route_token_wrap_immutable() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'route token wrap immutable';
END $$;
CREATE TRIGGER route_token_wrap_immutable BEFORE UPDATE OR DELETE ON sovereign_route_token_wraps
    FOR EACH ROW EXECUTE FUNCTION enforce_route_token_wrap_immutable();

-- 建房／接受精確重放的封裝也記錄 key id；NULL 表示升級前以舊派生金鑰封裝，重放時受控失敗。
ALTER TABLE sovereign_operation_replays
    ADD COLUMN route_token_wrap_kid TEXT
        CHECK (route_token_wrap_kid IS NULL OR route_token_wrap_kid ~ '^[A-Za-z0-9._-]{1,128}$');
