-- PREVIEW BUNDLE-1：持久保存 §23.4.2 指名的已發行 bundle 與其設備；不是設備探索協定。
-- 既有未綁定 PREVIEW 房間維持三欄 NULL，不追認歷史占位值，也不回填猜測設備。
ALTER TABLE sovereign_rooms
    ADD COLUMN counterpart_prekey_bundle_id UUID REFERENCES x3dh_bundle_issues(bundle_id) ON DELETE RESTRICT,
    ADD COLUMN creator_device_id TEXT,
    ADD COLUMN counterpart_device_id TEXT,
    ADD CONSTRAINT sovereign_rooms_prekey_binding_complete CHECK (
        (counterpart_prekey_bundle_id IS NULL AND creator_device_id IS NULL AND counterpart_device_id IS NULL)
        OR (counterpart_prekey_bundle_id IS NOT NULL AND creator_device_id IS NOT NULL AND counterpart_device_id IS NOT NULL
            AND octet_length(creator_device_id) BETWEEN 1 AND 1024 AND octet_length(counterpart_device_id) BETWEEN 1 AND 1024)
    );
CREATE UNIQUE INDEX sovereign_rooms_prekey_bundle_unique ON sovereign_rooms(counterpart_prekey_bundle_id)
    WHERE counterpart_prekey_bundle_id IS NOT NULL;

CREATE FUNCTION enforce_sovereign_room_prekey_binding_immutable()
RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.counterpart_prekey_bundle_id IS DISTINCT FROM OLD.counterpart_prekey_bundle_id
       OR NEW.creator_device_id IS DISTINCT FROM OLD.creator_device_id
       OR NEW.counterpart_device_id IS DISTINCT FROM OLD.counterpart_device_id THEN
        RAISE EXCEPTION 'room creation prekey binding is immutable' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END
$$;
CREATE TRIGGER sovereign_room_prekey_binding_immutable
BEFORE UPDATE ON sovereign_rooms FOR EACH ROW EXECUTE FUNCTION enforce_sovereign_room_prekey_binding_immutable();
