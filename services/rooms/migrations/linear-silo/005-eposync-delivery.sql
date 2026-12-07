-- Preserve the digest assigned at issue even after clearing the append payload.
ALTER TABLE room_eposync_outbox ALTER COLUMN content_sha256 DROP EXPRESSION;
ALTER TABLE room_eposync_outbox ALTER COLUMN content_sha256 SET NOT NULL;
ALTER TABLE room_eposync_outbox ALTER COLUMN content_bytes DROP NOT NULL;
ALTER TABLE room_eposync_outbox DROP CONSTRAINT room_eposync_outbox_status_check;
ALTER TABLE room_eposync_outbox ADD CHECK (status IN ('pending','leased','confirmed','failed','superseded'));
ALTER TABLE room_eposync_outbox ADD CHECK (content_bytes IS NOT NULL OR
    (action='append' AND status IN ('confirmed','superseded')));
ALTER TABLE room_eposync_outbox ADD COLUMN last_failure text
    CHECK (last_failure IN ('unconfirmed','identity_conflict'));

CREATE FUNCTION preserve_eposync_operation() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP='INSERT' THEN
        NEW.content_sha256 := sha256(NEW.content_bytes);
    ELSIF ROW(NEW.event_id,NEW.action,NEW.room_id,NEW.room_sequence,NEW.content_sha256)
        IS DISTINCT FROM ROW(OLD.event_id,OLD.action,OLD.room_id,OLD.room_sequence,OLD.content_sha256) THEN
        RAISE EXCEPTION 'immutable operation identity' USING ERRCODE='23514';
    ELSIF NEW.content_bytes IS DISTINCT FROM OLD.content_bytes AND
        (NEW.content_bytes IS NOT NULL OR NOT EXISTS (SELECT FROM room_eposync_outbox
            WHERE event_id='remove:'||NEW.event_id AND room_id=NEW.room_id
            AND room_sequence=NEW.room_sequence AND action='remove')) THEN
        RAISE EXCEPTION 'durable removal required' USING ERRCODE='23514';
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER immutable_eposync_operation BEFORE INSERT OR UPDATE ON room_eposync_outbox
    FOR EACH ROW EXECUTE FUNCTION preserve_eposync_operation();
CREATE INDEX room_eposync_outstanding ON room_eposync_outbox(room_id,room_sequence,action)
    WHERE status NOT IN ('confirmed','superseded');
