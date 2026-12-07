-- PREVIEW：帶外指名的首台設備在建房時固定，真實束在接受交易中單次鎖定。
ALTER TABLE sovereign_rooms ADD COLUMN selected_counterpart_device_id TEXT;

CREATE OR REPLACE FUNCTION enforce_sovereign_room_prekey_binding_immutable()
RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.selected_counterpart_device_id IS DISTINCT FROM OLD.selected_counterpart_device_id THEN
        RAISE EXCEPTION 'selected device is immutable' USING ERRCODE = '23514';
    END IF;
    IF ROW(NEW.counterpart_prekey_bundle_id, NEW.creator_device_id, NEW.counterpart_device_id)
       IS DISTINCT FROM ROW(OLD.counterpart_prekey_bundle_id, OLD.creator_device_id, OLD.counterpart_device_id) THEN
        IF OLD.counterpart_prekey_bundle_id IS NOT NULL OR OLD.state <> 'initializing' OR NEW.state <> 'active'
           OR NOT EXISTS (
               SELECT 1 FROM sovereign_accept_prekey_consumptions c
               JOIN x3dh_bundle_issues i ON i.bundle_id = c.prekey_bundle_id
               WHERE c.opaque_room_ref = OLD.opaque_room_ref AND c.prekey_bundle_id = NEW.counterpart_prekey_bundle_id
                 AND c.counterpart_device_id = NEW.counterpart_device_id AND i.initiator_device_id = NEW.creator_device_id
           ) THEN
            RAISE EXCEPTION 'invalid room prekey binding transition' USING ERRCODE = '23514';
        END IF;
    END IF;
    RETURN NEW;
END
$$;
