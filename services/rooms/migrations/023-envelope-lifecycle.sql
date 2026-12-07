-- PREVIEW LIFECYCLE-1：新增生命週期、原子撤銷級聯；既有遷移不改寫。
-- §23.4.6／§23.4.7：資料庫時間、固定退避、24h 實際清除；§9.1 撤銷最高優先。
ALTER TABLE sovereign_fanout_envelopes DROP CONSTRAINT sovereign_fanout_envelopes_ack_deadline_check;
DROP TRIGGER sovereign_fanout_envelope_guard_trigger ON sovereign_fanout_envelopes;
CREATE TRIGGER sovereign_fanout_envelope_insert_guard
    BEFORE INSERT ON sovereign_fanout_envelopes FOR EACH ROW EXECUTE FUNCTION sovereign_fanout_envelope_guard();

ALTER TABLE sovereign_envelopes ADD COLUMN acked_at_ms BIGINT, ADD COLUMN purge_after_ms BIGINT;
DO $$
DECLARE t TEXT;
BEGIN
    FOREACH t IN ARRAY ARRAY['sovereign_envelopes','sovereign_fanout_envelopes'] LOOP
        EXECUTE format('ALTER TABLE %I
            ADD COLUMN state TEXT NOT NULL DEFAULT ''queued'',
            ADD COLUMN expires_at_ms BIGINT,
            ADD COLUMN leased_at_ms BIGINT,
            ADD COLUMN lease_until_ms BIGINT,
            ADD COLUMN next_eligible_at_ms BIGINT,
            ADD COLUMN delivered_at_ms BIGINT,
            ADD COLUMN last_failed_at_ms BIGINT,
            ADD COLUMN terminal_failed_at_ms BIGINT,
            ADD COLUMN revoked_at_ms BIGINT,
            ADD COLUMN delivery_attempts INTEGER NOT NULL DEFAULT 0,
            ADD COLUMN row_version BIGINT NOT NULL DEFAULT 0', t);
        EXECUTE format('UPDATE %I SET state=CASE WHEN acked_at_ms IS NULL THEN ''queued'' ELSE ''acked'' END,
            expires_at_ms=created_at_ms+2592000000,
            purge_after_ms=COALESCE(acked_at_ms+86400000,created_at_ms+2678400000)',t);
        EXECUTE format('ALTER TABLE %I ALTER COLUMN expires_at_ms SET NOT NULL,
            ALTER COLUMN purge_after_ms SET NOT NULL,
            ADD CHECK (state IN (''queued'',''leased'',''delivered'',''acked'',''expired'',''delivery_failed_terminal'',''expired_revoked_device'',''purged'')),
            ADD CHECK (expires_at_ms BETWEEN created_at_ms+3600000 AND created_at_ms+2592000000),
            ADD CHECK (delivery_attempts BETWEEN 0 AND 20),
            ADD CHECK ((state=''delivery_failed_terminal'')=(terminal_failed_at_ms IS NOT NULL)),
            ADD CHECK (state<>''delivery_failed_terminal'' OR delivery_attempts=20),
            ADD CHECK (state<>''acked'' OR (acked_at_ms IS NOT NULL AND purge_after_ms=acked_at_ms+86400000)),
            ADD CHECK (state<>''expired'' OR purge_after_ms=expires_at_ms+86400000),
            ADD CHECK (state<>''expired_revoked_device'' OR (revoked_at_ms IS NOT NULL AND purge_after_ms=revoked_at_ms+86400000))',t);
        EXECUTE format('CREATE INDEX %I ON %I(opaque_room_ref,state,next_eligible_at_ms,lease_until_ms)',t||'_lifecycle_idx',t);
        EXECUTE format('CREATE INDEX %I ON %I(purge_after_ms) WHERE state IN (''acked'',''expired'',''expired_revoked_device'')',t||'_purge_idx',t);
    END LOOP;
END $$;

CREATE TABLE sovereign_envelope_acks (
    LIKE sovereign_fanout_envelope_acks INCLUDING DEFAULTS INCLUDING CONSTRAINTS INCLUDING INDEXES,
    FOREIGN KEY (envelope_id) REFERENCES sovereign_envelopes(envelope_id) ON DELETE RESTRICT
);
CREATE TRIGGER sovereign_envelope_ack_immutable_trigger BEFORE UPDATE ON sovereign_envelope_acks
    FOR EACH ROW EXECUTE FUNCTION sovereign_fanout_envelope_ack_immutable();

CREATE FUNCTION sovereign_envelope_lifecycle_guard() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
    ts BIGINT := floor(extract(epoch FROM clock_timestamp())*1000)::bigint;
    mutable TEXT[] := ARRAY['state','leased_at_ms','lease_until_ms','next_eligible_at_ms','delivered_at_ms',
        'last_failed_at_ms','terminal_failed_at_ms','revoked_at_ms','delivery_attempts','acked_at_ms','purge_after_ms','row_version'];
    ack_table TEXT;
    valid_ack BOOLEAN;
BEGIN
    IF TG_OP='INSERT' THEN
        NEW.expires_at_ms := COALESCE(NEW.expires_at_ms,NEW.created_at_ms+2592000000);
        NEW.purge_after_ms := NEW.expires_at_ms+86400000;
        IF NEW.state<>'queued' OR NEW.delivery_attempts<>0 OR NEW.acked_at_ms IS NOT NULL THEN
            RAISE EXCEPTION 'invalid initial envelope state' USING ERRCODE='check_violation';
        END IF;
        RETURN NEW;
    END IF;
    IF TG_OP='DELETE' THEN
        IF OLD.state<>'purged' THEN RAISE EXCEPTION 'envelope must enter purged before deletion' USING ERRCODE='check_violation'; END IF;
        RETURN OLD;
    END IF;
    IF (to_jsonb(NEW)-mutable)<>(to_jsonb(OLD)-mutable) THEN
        RAISE EXCEPTION 'envelope content is immutable' USING ERRCODE='check_violation';
    END IF;
    IF NOT (
        (OLD.state='queued' AND NEW.state='leased' AND NEW.expires_at_ms>ts AND
            (OLD.next_eligible_at_ms IS NULL OR OLD.next_eligible_at_ms<=ts) AND NEW.lease_until_ms=NEW.leased_at_ms+30000)
        OR (OLD.state='leased' AND NEW.state='delivered' AND NEW.lease_until_ms>ts)
        OR (OLD.state IN ('leased','delivered') AND OLD.lease_until_ms<=ts AND
            NEW.delivery_attempts=OLD.delivery_attempts+1 AND NEW.last_failed_at_ms IS NOT NULL AND
            ((NEW.state='queued' AND NEW.delivery_attempts<20 AND
                NEW.next_eligible_at_ms=NEW.last_failed_at_ms+LEAST(5000::bigint*power(2::numeric,NEW.delivery_attempts-1)::bigint,3600000))
             OR (NEW.state='delivery_failed_terminal' AND NEW.delivery_attempts=20)))
        OR (OLD.state='delivered' AND NEW.state='acked' AND ts<OLD.expires_at_ms+5000)
        OR (OLD.state IN ('queued','leased','delivered','delivery_failed_terminal') AND NEW.state='expired' AND ts>=OLD.expires_at_ms)
        OR (OLD.state IN ('queued','leased','delivered','delivery_failed_terminal') AND NEW.state='expired_revoked_device')
        OR (OLD.state IN ('acked','expired','expired_revoked_device') AND NEW.state='purged' AND ts>=OLD.purge_after_ms)
    ) THEN RAISE EXCEPTION 'invalid envelope lifecycle transition' USING ERRCODE='check_violation'; END IF;
    IF NEW.state='acked' THEN
        ack_table := CASE WHEN TG_TABLE_NAME='sovereign_envelopes' THEN 'sovereign_envelope_acks' ELSE 'sovereign_fanout_envelope_acks' END;
        EXECUTE format('SELECT EXISTS(SELECT 1 FROM %I WHERE envelope_id=$1 AND acked_at_ms=$2 AND purge_after_ms=$3)',ack_table)
            INTO valid_ack USING NEW.envelope_id,NEW.acked_at_ms,NEW.purge_after_ms;
        IF NOT valid_ack THEN RAISE EXCEPTION 'signed acknowledgement required' USING ERRCODE='check_violation'; END IF;
    END IF;
    NEW.row_version := OLD.row_version+1;
    RETURN NEW;
END $$;
CREATE TRIGGER sovereign_envelopes_lifecycle BEFORE INSERT OR UPDATE OR DELETE ON sovereign_envelopes
    FOR EACH ROW EXECUTE FUNCTION sovereign_envelope_lifecycle_guard();
CREATE TRIGGER sovereign_fanout_lifecycle BEFORE INSERT OR UPDATE OR DELETE ON sovereign_fanout_envelopes
    FOR EACH ROW EXECUTE FUNCTION sovereign_envelope_lifecycle_guard();

-- 防止兩次惰性清除在 100ms 內接連提交；此列只含維護時刻，不含密文或路由材料。
CREATE TABLE sovereign_envelope_maintenance (
    opaque_room_ref BYTEA PRIMARY KEY REFERENCES sovereign_rooms(opaque_room_ref),
    last_purge_at_ms BIGINT NOT NULL
);
CREATE TABLE sovereign_depart_replays (
    account_id TEXT NOT NULL, idempotency_key UUID NOT NULL,
    request_hash BYTEA NOT NULL, response_body JSONB NOT NULL,
    PRIMARY KEY(account_id,idempotency_key)
);

CREATE FUNCTION sovereign_route_revocation_cascade() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF OLD.route_state='revoked' AND NEW.route_state<>'revoked' THEN
        RAISE EXCEPTION 'revoked route cannot reopen' USING ERRCODE='check_violation';
    END IF;
    IF OLD.route_state='active' AND NEW.route_state='revoked' THEN
        UPDATE sovereign_envelopes SET state='expired_revoked_device',revoked_at_ms=NEW.revoked_at_ms,
            purge_after_ms=NEW.revoked_at_ms+86400000,lease_until_ms=NULL,next_eligible_at_ms=NULL,terminal_failed_at_ms=NULL
            WHERE recipient_route_hash=NEW.route_token_hash AND state IN ('queued','leased','delivered','delivery_failed_terminal');
        UPDATE sovereign_fanout_envelopes SET state='expired_revoked_device',revoked_at_ms=NEW.revoked_at_ms,
            purge_after_ms=NEW.revoked_at_ms+86400000,lease_until_ms=NULL,next_eligible_at_ms=NULL,terminal_failed_at_ms=NULL
            WHERE opaque_room_ref=NEW.opaque_room_ref AND target_account_id=NEW.account_id AND target_device_id=NEW.device_id
            AND state IN ('queued','leased','delivered','delivery_failed_terminal');
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER sovereign_route_revocation AFTER UPDATE ON sovereign_device_routes
    FOR EACH ROW EXECUTE FUNCTION sovereign_route_revocation_cascade();

CREATE FUNCTION sovereign_member_end_cascade() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF OLD.membership_state='joined' AND NEW.membership_state IN ('departed','revoked') THEN
        UPDATE sovereign_device_routes SET route_state='revoked',revoked_at_ms=NEW.ended_at_ms
            WHERE opaque_room_ref=NEW.opaque_room_ref AND account_id=NEW.account_id AND route_state='active';
        UPDATE sovereign_rooms SET state='suspended',version=version+1
            WHERE opaque_room_ref=NEW.opaque_room_ref AND state='active';
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER sovereign_member_end AFTER UPDATE ON sovereign_room_members
    FOR EACH ROW EXECUTE FUNCTION sovereign_member_end_cascade();

CREATE FUNCTION sovereign_device_end_cascade() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE ts BIGINT; room_ref BYTEA;
BEGIN
    IF OLD.state='active' AND NEW.state='revoked' THEN
        ts:=floor(extract(epoch FROM NEW.revoked_at)*1000)::bigint;
        FOR room_ref IN SELECT opaque_room_ref FROM sovereign_device_routes
            WHERE account_id=NEW.account_id AND device_id=NEW.device_id AND route_state='active' ORDER BY opaque_room_ref LOOP
            PERFORM 1 FROM sovereign_rooms WHERE opaque_room_ref=room_ref FOR UPDATE;
            UPDATE sovereign_device_routes SET route_state='revoked',revoked_at_ms=ts
                WHERE opaque_room_ref=room_ref AND account_id=NEW.account_id AND device_id=NEW.device_id AND route_state='active';
            IF NOT EXISTS (SELECT 1 FROM sovereign_device_routes WHERE opaque_room_ref=room_ref AND account_id=NEW.account_id AND route_state='active') THEN
                UPDATE sovereign_room_members SET membership_state='revoked',ended_at_ms=ts
                    WHERE opaque_room_ref=room_ref AND account_id=NEW.account_id AND membership_state='joined';
            END IF;
        END LOOP;
        UPDATE sovereign_fanout_envelopes SET state='expired_revoked_device',revoked_at_ms=ts,purge_after_ms=ts+86400000,
            lease_until_ms=NULL,next_eligible_at_ms=NULL,terminal_failed_at_ms=NULL
            WHERE target_account_id=NEW.account_id AND target_device_id=NEW.device_id
            AND state IN ('queued','leased','delivered','delivery_failed_terminal');
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER sovereign_device_end AFTER UPDATE OF state ON device_registrations
    FOR EACH ROW EXECUTE FUNCTION sovereign_device_end_cascade();

CREATE FUNCTION sovereign_account_end_cascade() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE ts BIGINT:=floor(extract(epoch FROM clock_timestamp())*1000)::bigint; room_ref BYTEA;
BEGIN
    IF OLD.account_state<>NEW.account_state AND NEW.account_state='terminal' THEN
        FOR room_ref IN SELECT opaque_room_ref FROM sovereign_room_members
            WHERE account_id=NEW.account_id AND membership_state='joined' ORDER BY opaque_room_ref LOOP
            PERFORM 1 FROM sovereign_rooms WHERE opaque_room_ref=room_ref FOR UPDATE;
            UPDATE sovereign_room_members SET membership_state='revoked',ended_at_ms=ts
                WHERE opaque_room_ref=room_ref AND account_id=NEW.account_id AND membership_state='joined';
        END LOOP;
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER sovereign_account_end AFTER UPDATE OF account_state ON ecas_accounts
    FOR EACH ROW EXECUTE FUNCTION sovereign_account_end_cascade();
