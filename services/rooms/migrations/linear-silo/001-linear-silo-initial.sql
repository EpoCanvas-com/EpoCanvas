-- H_FP2B room-owned objects, exported from PostgreSQL 16 after applying the original migrations.
-- Apply as one transaction with the room migration owner.
CREATE TABLE public.sovereign_fanout_sends (
    send_id uuid NOT NULL,
    opaque_room_ref bytea NOT NULL,
    sender_account_id text NOT NULL,
    sender_device_id text NOT NULL,
    counterpart_account_id text NOT NULL,
    idempotency_key uuid NOT NULL,
    request_hash bytea NOT NULL,
    message_id text NOT NULL,
    sequence bigint NOT NULL,
    cap_value integer NOT NULL,
    target_count integer NOT NULL,
    created_at_ms bigint NOT NULL,
    committed_at_ms bigint NOT NULL,
    CONSTRAINT sovereign_fanout_sends_cap_value_check CHECK (((cap_value >= 1) AND (cap_value <= 16))),
    CONSTRAINT sovereign_fanout_sends_check CHECK (((target_count >= 1) AND (target_count <= ((2 * cap_value) - 1)))),
    CONSTRAINT sovereign_fanout_sends_check1 CHECK ((counterpart_account_id <> sender_account_id)),
    CONSTRAINT sovereign_fanout_sends_committed_at_ms_check CHECK ((committed_at_ms >= 0)),
    CONSTRAINT sovereign_fanout_sends_created_at_ms_check CHECK ((created_at_ms >= 0)),
    CONSTRAINT sovereign_fanout_sends_message_id_check CHECK (((octet_length(message_id) >= 1) AND (octet_length(message_id) <= 255))),
    CONSTRAINT sovereign_fanout_sends_request_hash_check CHECK ((octet_length(request_hash) = 32)),
    CONSTRAINT sovereign_fanout_sends_sequence_check CHECK ((sequence >= 1))
);

CREATE OR REPLACE FUNCTION public.enforce_handshake_escrow_immutable()
 RETURNS trigger
 LANGUAGE plpgsql
AS $function$
BEGIN
    IF TG_OP = 'DELETE' THEN RAISE EXCEPTION 'handshake escrow deletion forbidden'; END IF;
    IF (to_jsonb(NEW) - 'enqueued_at_ms') IS DISTINCT FROM (to_jsonb(OLD) - 'enqueued_at_ms')
       OR OLD.enqueued_at_ms IS NOT NULL OR NEW.enqueued_at_ms IS NULL THEN
        RAISE EXCEPTION 'handshake escrow binding immutable';
    END IF;
    RETURN NEW;
END $function$
;
CREATE OR REPLACE FUNCTION public.enforce_handshake_retry_history_immutable()
 RETURNS trigger
 LANGUAGE plpgsql
AS $function$
BEGIN
    RAISE EXCEPTION 'handshake retry history immutable' USING ERRCODE='23514';
END $function$
;
CREATE OR REPLACE FUNCTION public.enforce_route_token_wrap_immutable()
 RETURNS trigger
 LANGUAGE plpgsql
AS $function$
BEGIN
    RAISE EXCEPTION 'route token wrap immutable';
END $function$
;
CREATE OR REPLACE FUNCTION public.enforce_sovereign_accept_consumption_immutable()
 RETURNS trigger
 LANGUAGE plpgsql
AS $function$
BEGIN
    RAISE EXCEPTION 'sovereign accept prekey consumption is immutable' USING ERRCODE = '23514';
END
$function$
;
CREATE OR REPLACE FUNCTION public.enforce_sovereign_invite_redemption_transition()
 RETURNS trigger
 LANGUAGE plpgsql
AS $function$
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
$function$
;
CREATE OR REPLACE FUNCTION public.enforce_sovereign_invite_transition()
 RETURNS trigger
 LANGUAGE plpgsql
AS $function$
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
$function$
;
CREATE OR REPLACE FUNCTION public.enforce_sovereign_room_invite_binding()
 RETURNS trigger
 LANGUAGE plpgsql
AS $function$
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
$function$
;
CREATE OR REPLACE FUNCTION public.enforce_sovereign_room_member_invariant()
 RETURNS trigger
 LANGUAGE plpgsql
AS $function$
DECLARE
    existing_count INTEGER;
    room_state TEXT;
    previous_state TEXT;
BEGIN
    SELECT state INTO room_state
    FROM sovereign_rooms
    WHERE opaque_room_ref = COALESCE(NEW.opaque_room_ref, OLD.opaque_room_ref)
    FOR UPDATE;
    IF TG_OP = 'INSERT' THEN
        SELECT count(*) INTO existing_count
        FROM sovereign_room_members
        WHERE opaque_room_ref = NEW.opaque_room_ref;
        IF existing_count >= 2 THEN
            RAISE EXCEPTION 'EC_SOVEREIGN_MEMBER_LIMIT' USING ERRCODE = '23514';
        END IF;
        RETURN NEW;
    ELSIF TG_OP = 'UPDATE' THEN
        IF NEW.account_id IS DISTINCT FROM OLD.account_id
           OR NEW.role IS DISTINCT FROM OLD.role
           OR NEW.opaque_room_ref IS DISTINCT FROM OLD.opaque_room_ref THEN
            RAISE EXCEPTION 'sovereign membership identity is immutable' USING ERRCODE = '23514';
        END IF;
        previous_state := OLD.membership_state;
        IF NOT (
            (previous_state = 'pending' AND NEW.membership_state = 'joined')
            OR (previous_state = 'joined' AND NEW.membership_state IN ('departed', 'revoked'))
            OR (NEW.membership_state = previous_state)
        ) THEN
            RAISE EXCEPTION 'invalid sovereign membership transition' USING ERRCODE = '23514';
        END IF;
        IF NEW.membership_state IN ('departed', 'revoked') AND NEW.ended_at_ms IS NULL THEN
            RAISE EXCEPTION 'terminal sovereign membership requires ended_at_ms' USING ERRCODE = '23514';
        END IF;
        RETURN NEW;
    END IF;
    IF room_state NOT IN ('tombstoned', 'purged') THEN
        RAISE EXCEPTION 'sovereign membership delete requires terminal room' USING ERRCODE = '23514';
    END IF;
    RETURN OLD;
END
$function$
;
CREATE OR REPLACE FUNCTION public.enforce_sovereign_room_state_transition()
 RETURNS trigger
 LANGUAGE plpgsql
AS $function$
DECLARE
    member_count INTEGER;
    joined_count INTEGER;
BEGIN
    IF NEW.state IS DISTINCT FROM OLD.state THEN
        IF NOT (
            (OLD.state = 'initializing' AND NEW.state IN ('active', 'tombstoned'))
            OR (OLD.state = 'active' AND NEW.state = 'suspended')
            OR (OLD.state = 'suspended' AND NEW.state = 'tombstoned')
            OR (OLD.state = 'tombstoned' AND NEW.state = 'purged')
        ) THEN
            RAISE EXCEPTION 'invalid sovereign room state transition' USING ERRCODE = '23514';
        END IF;
        IF OLD.state = 'initializing' AND NEW.state = 'active' THEN
            SELECT count(*), count(*) FILTER (WHERE membership_state = 'joined')
              INTO member_count, joined_count
            FROM sovereign_room_members
            WHERE opaque_room_ref = OLD.opaque_room_ref;
            IF member_count <> 2 OR joined_count <> 2 THEN
                RAISE EXCEPTION 'sovereign room activation requires two joined members'
                    USING ERRCODE = '23514';
            END IF;
        END IF;
    END IF;
    RETURN NEW;
END
$function$
;
CREATE OR REPLACE FUNCTION public.sovereign_envelope_lifecycle_guard()
 RETURNS trigger
 LANGUAGE plpgsql
AS $function$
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
END $function$
;
CREATE OR REPLACE FUNCTION public.sovereign_fanout_count_guard()
 RETURNS trigger
 LANGUAGE plpgsql
AS $function$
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
$function$
;
CREATE OR REPLACE FUNCTION public.sovereign_fanout_envelope_ack_immutable()
 RETURNS trigger
 LANGUAGE plpgsql
AS $function$
BEGIN
    RAISE EXCEPTION 'sovereign fan-out envelope acknowledgements are immutable'
        USING ERRCODE = 'check_violation';
END;
$function$
;
CREATE OR REPLACE FUNCTION public.sovereign_fanout_envelope_guard()
 RETURNS trigger
 LANGUAGE plpgsql
AS $function$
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
$function$
;
CREATE OR REPLACE FUNCTION public.sovereign_fanout_exclusion_guard()
 RETURNS trigger
 LANGUAGE plpgsql
AS $function$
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
$function$
;
CREATE OR REPLACE FUNCTION public.sovereign_fanout_send_immutable()
 RETURNS trigger
 LANGUAGE plpgsql
AS $function$
BEGIN
    RAISE EXCEPTION 'sovereign fan-out sends are immutable'
        USING ERRCODE = 'check_violation';
END;
$function$
;
CREATE OR REPLACE FUNCTION public.sovereign_guard_x3dh_receipt()
 RETURNS trigger
 LANGUAGE plpgsql
AS $function$
BEGIN
    IF TG_OP = 'DELETE' THEN
        IF OLD.purge_after_ms > floor(extract(epoch FROM clock_timestamp()) * 1000) THEN
            RAISE EXCEPTION 'receipt retention active' USING ERRCODE='23514';
        END IF;
        RETURN OLD;
    END IF;
    IF NEW.purge_after_ms > OLD.purge_after_ms OR
       (to_jsonb(NEW) - 'purge_after_ms') IS DISTINCT FROM (to_jsonb(OLD) - 'purge_after_ms') THEN
        RAISE EXCEPTION 'receipt immutable' USING ERRCODE='23514';
    END IF;
    RETURN NEW;
END $function$
;
CREATE OR REPLACE FUNCTION public.sovereign_member_end_cascade()
 RETURNS trigger
 LANGUAGE plpgsql
AS $function$
BEGIN
    IF OLD.membership_state='joined' AND NEW.membership_state IN ('departed','revoked') THEN
        UPDATE sovereign_device_routes SET route_state='revoked',revoked_at_ms=NEW.ended_at_ms
            WHERE opaque_room_ref=NEW.opaque_room_ref AND account_id=NEW.account_id AND route_state='active';
        UPDATE sovereign_rooms SET state='suspended',version=version+1
            WHERE opaque_room_ref=NEW.opaque_room_ref AND state='active';
    END IF;
    RETURN NEW;
END $function$
;
CREATE OR REPLACE FUNCTION public.sovereign_route_revocation_cascade()
 RETURNS trigger
 LANGUAGE plpgsql
AS $function$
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
END $function$
;
CREATE OR REPLACE FUNCTION public.sovereign_shorten_x3dh_receipts()
 RETURNS trigger
 LANGUAGE plpgsql
AS $function$
DECLARE deadline BIGINT;
BEGIN
    IF TG_TABLE_NAME = 'sovereign_rooms' THEN
        deadline := COALESCE(NEW.tombstoned_at_ms, floor(extract(epoch FROM clock_timestamp()) * 1000)::bigint) + 86400000;
        UPDATE sovereign_x3dh_acceptance_receipts SET purge_after_ms = deadline
            WHERE opaque_room_ref = NEW.opaque_room_ref AND purge_after_ms > deadline;
    ELSE
        deadline := floor(extract(epoch FROM COALESCE(NEW.revoked_at, clock_timestamp())) * 1000)::bigint + 86400000;
        UPDATE sovereign_x3dh_acceptance_receipts SET purge_after_ms = deadline
            WHERE ((initiator_account_id, initiator_device_id) = (NEW.account_id, NEW.device_id)
                OR (responder_account_id, responder_device_id) = (NEW.account_id, NEW.device_id))
              AND purge_after_ms > deadline;
    END IF;
    RETURN NEW;
END $function$
;
-- An unverified remote bundle cannot authorize a new binding.
CREATE FUNCTION public.enforce_sovereign_room_prekey_binding_immutable()
RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF ROW(NEW.selected_counterpart_device_id, NEW.counterpart_prekey_bundle_id,
           NEW.creator_device_id, NEW.counterpart_device_id)
       IS DISTINCT FROM ROW(OLD.selected_counterpart_device_id, OLD.counterpart_prekey_bundle_id,
           OLD.creator_device_id, OLD.counterpart_device_id) THEN
        RAISE EXCEPTION 'authenticated bundle binding required' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END
$$;
CREATE TABLE public.linear_silo_audit_outbox (
    outbox_id uuid NOT NULL,
    event_type text NOT NULL,
    actor text NOT NULL,
    subject text NOT NULL,
    metadata jsonb NOT NULL,
    occurred_at timestamp with time zone NOT NULL,
    status text DEFAULT 'pending'::text NOT NULL,
    attempt_count integer DEFAULT 0 NOT NULL,
    next_attempt_at timestamp with time zone DEFAULT now() NOT NULL,
    lease_owner text,
    lease_until timestamp with time zone,
    last_error_code text,
    last_error_detail text,
    forwarded_at timestamp with time zone,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT linear_silo_audit_outbox_attempt_count_check CHECK ((attempt_count >= 0)),
    CONSTRAINT linear_silo_audit_outbox_check CHECK ((((status = 'forwarded'::text) AND (forwarded_at IS NOT NULL)) OR ((status <> 'forwarded'::text) AND (forwarded_at IS NULL)))),
    CONSTRAINT linear_silo_audit_outbox_status_check CHECK ((status = ANY (ARRAY['pending'::text, 'forwarded'::text, 'failed'::text])))
);

CREATE TABLE public.sovereign_accept_prekey_consumptions (
    prekey_bundle_id uuid NOT NULL,
    opaque_room_ref bytea NOT NULL,
    counterpart_account_id text NOT NULL,
    counterpart_device_id text NOT NULL,
    accept_jti bytea NOT NULL,
    x3dh_initial_message_hash bytea NOT NULL,
    device_signature bytea NOT NULL,
    accepted_at_ms bigint NOT NULL,
    consumed_at timestamp with time zone DEFAULT clock_timestamp() NOT NULL,
    CONSTRAINT sovereign_accept_prekey_consump_x3dh_initial_message_hash_check CHECK ((octet_length(x3dh_initial_message_hash) = 32)),
    CONSTRAINT sovereign_accept_prekey_consumptions_accept_jti_check CHECK ((octet_length(accept_jti) = 32)),
    CONSTRAINT sovereign_accept_prekey_consumptions_accepted_at_ms_check CHECK ((accepted_at_ms >= 0)),
    CONSTRAINT sovereign_accept_prekey_consumptions_device_signature_check CHECK ((octet_length(device_signature) = 64))
);

CREATE TABLE public.sovereign_depart_replays (
    account_id text NOT NULL,
    idempotency_key uuid NOT NULL,
    request_hash bytea NOT NULL,
    response_body jsonb NOT NULL
);

CREATE TABLE public.sovereign_device_routes (
    route_token_hash bytea NOT NULL,
    opaque_room_ref bytea NOT NULL,
    account_id text NOT NULL,
    device_id text NOT NULL,
    route_state text NOT NULL,
    created_at_ms bigint NOT NULL,
    revoked_at_ms bigint,
    CONSTRAINT sovereign_device_routes_check CHECK ((((route_state = 'active'::text) AND (revoked_at_ms IS NULL)) OR ((route_state = 'revoked'::text) AND (revoked_at_ms IS NOT NULL)))),
    CONSTRAINT sovereign_device_routes_created_at_ms_check CHECK ((created_at_ms >= 0)),
    CONSTRAINT sovereign_device_routes_route_state_check CHECK ((route_state = ANY (ARRAY['active'::text, 'revoked'::text]))),
    CONSTRAINT sovereign_device_routes_route_token_hash_check CHECK ((octet_length(route_token_hash) = 32))
);

CREATE TABLE public.sovereign_envelope_acks (
    ack_id uuid NOT NULL,
    envelope_id uuid NOT NULL,
    recipient_account_id text NOT NULL,
    recipient_device_id text NOT NULL,
    jti_hash bytea NOT NULL,
    ciphertext_hash bytea NOT NULL,
    received_at_ms bigint NOT NULL,
    device_signature bytea NOT NULL,
    acked_at_ms bigint NOT NULL,
    purge_after_ms bigint NOT NULL,
    CONSTRAINT sovereign_fanout_envelope_acks_acked_at_ms_check CHECK ((acked_at_ms >= 0)),
    CONSTRAINT sovereign_fanout_envelope_acks_check CHECK ((purge_after_ms = (acked_at_ms + 86400000))),
    CONSTRAINT sovereign_fanout_envelope_acks_ciphertext_hash_check CHECK ((octet_length(ciphertext_hash) = 32)),
    CONSTRAINT sovereign_fanout_envelope_acks_device_signature_check CHECK ((octet_length(device_signature) = 64)),
    CONSTRAINT sovereign_fanout_envelope_acks_jti_hash_check CHECK ((octet_length(jti_hash) = 32)),
    CONSTRAINT sovereign_fanout_envelope_acks_received_at_ms_check CHECK ((received_at_ms >= 0))
);

CREATE TABLE public.sovereign_envelope_maintenance (
    opaque_room_ref bytea NOT NULL,
    last_purge_at_ms bigint NOT NULL
);

CREATE TABLE public.sovereign_envelopes (
    envelope_id uuid NOT NULL,
    opaque_room_ref bytea NOT NULL,
    recipient_route_hash bytea NOT NULL,
    sender_account_id text NOT NULL,
    sender_device_id text NOT NULL,
    idempotency_key uuid NOT NULL,
    request_hash bytea NOT NULL,
    message_id text NOT NULL,
    header_bytes bytea NOT NULL,
    ciphertext_bytes bytea NOT NULL,
    tag_bytes bytea NOT NULL,
    sequence bigint NOT NULL,
    created_at_ms bigint NOT NULL,
    acked_at_ms bigint,
    purge_after_ms bigint NOT NULL,
    state text DEFAULT 'queued'::text NOT NULL,
    expires_at_ms bigint NOT NULL,
    leased_at_ms bigint,
    lease_until_ms bigint,
    next_eligible_at_ms bigint,
    delivered_at_ms bigint,
    last_failed_at_ms bigint,
    terminal_failed_at_ms bigint,
    revoked_at_ms bigint,
    delivery_attempts integer DEFAULT 0 NOT NULL,
    row_version bigint DEFAULT 0 NOT NULL,
    CONSTRAINT sovereign_envelopes_check CHECK (((expires_at_ms >= (created_at_ms + 3600000)) AND (expires_at_ms <= (created_at_ms + '2592000000'::bigint)))),
    CONSTRAINT sovereign_envelopes_check1 CHECK (((state = 'delivery_failed_terminal'::text) = (terminal_failed_at_ms IS NOT NULL))),
    CONSTRAINT sovereign_envelopes_check2 CHECK (((state <> 'delivery_failed_terminal'::text) OR (delivery_attempts = 20))),
    CONSTRAINT sovereign_envelopes_check3 CHECK (((state <> 'acked'::text) OR ((acked_at_ms IS NOT NULL) AND (purge_after_ms = (acked_at_ms + 86400000))))),
    CONSTRAINT sovereign_envelopes_check4 CHECK (((state <> 'expired'::text) OR (purge_after_ms = (expires_at_ms + 86400000)))),
    CONSTRAINT sovereign_envelopes_check5 CHECK (((state <> 'expired_revoked_device'::text) OR ((revoked_at_ms IS NOT NULL) AND (purge_after_ms = (revoked_at_ms + 86400000))))),
    CONSTRAINT sovereign_envelopes_ciphertext_bytes_check CHECK (((octet_length(ciphertext_bytes) >= 1) AND (octet_length(ciphertext_bytes) <= 1048576))),
    CONSTRAINT sovereign_envelopes_created_at_ms_check CHECK ((created_at_ms >= 0)),
    CONSTRAINT sovereign_envelopes_delivery_attempts_check CHECK (((delivery_attempts >= 0) AND (delivery_attempts <= 20))),
    CONSTRAINT sovereign_envelopes_header_bytes_check CHECK ((octet_length(header_bytes) = 41)),
    CONSTRAINT sovereign_envelopes_message_id_check CHECK (((octet_length(message_id) >= 1) AND (octet_length(message_id) <= 255))),
    CONSTRAINT sovereign_envelopes_request_hash_check CHECK ((octet_length(request_hash) = 32)),
    CONSTRAINT sovereign_envelopes_sequence_check CHECK ((sequence >= 1)),
    CONSTRAINT sovereign_envelopes_state_check CHECK ((state = ANY (ARRAY['queued'::text, 'leased'::text, 'delivered'::text, 'acked'::text, 'expired'::text, 'delivery_failed_terminal'::text, 'expired_revoked_device'::text, 'purged'::text]))),
    CONSTRAINT sovereign_envelopes_tag_bytes_check CHECK ((octet_length(tag_bytes) = 16))
);

CREATE TABLE public.sovereign_fanout_device_exclusions (
    exclusion_id uuid NOT NULL,
    send_id uuid NOT NULL,
    event_type text DEFAULT 'FANOUT_DEVICE_EXCLUDED'::text NOT NULL,
    account_id text NOT NULL,
    excluded_device_id text NOT NULL,
    active_device_count integer NOT NULL,
    cap_value integer NOT NULL,
    recorded_at_ms bigint NOT NULL,
    CONSTRAINT sovereign_fanout_device_exclusions_cap_value_check CHECK (((cap_value >= 1) AND (cap_value <= 16))),
    CONSTRAINT sovereign_fanout_device_exclusions_check CHECK ((active_device_count > cap_value)),
    CONSTRAINT sovereign_fanout_device_exclusions_event_type_check CHECK ((event_type = 'FANOUT_DEVICE_EXCLUDED'::text)),
    CONSTRAINT sovereign_fanout_device_exclusions_recorded_at_ms_check CHECK ((recorded_at_ms >= 0))
);

CREATE TABLE public.sovereign_fanout_envelope_acks (
    ack_id uuid NOT NULL,
    envelope_id uuid NOT NULL,
    recipient_account_id text NOT NULL,
    recipient_device_id text NOT NULL,
    jti_hash bytea NOT NULL,
    ciphertext_hash bytea NOT NULL,
    received_at_ms bigint NOT NULL,
    device_signature bytea NOT NULL,
    acked_at_ms bigint NOT NULL,
    purge_after_ms bigint NOT NULL,
    CONSTRAINT sovereign_fanout_envelope_acks_acked_at_ms_check CHECK ((acked_at_ms >= 0)),
    CONSTRAINT sovereign_fanout_envelope_acks_check CHECK ((purge_after_ms = (acked_at_ms + 86400000))),
    CONSTRAINT sovereign_fanout_envelope_acks_ciphertext_hash_check CHECK ((octet_length(ciphertext_hash) = 32)),
    CONSTRAINT sovereign_fanout_envelope_acks_device_signature_check CHECK ((octet_length(device_signature) = 64)),
    CONSTRAINT sovereign_fanout_envelope_acks_jti_hash_check CHECK ((octet_length(jti_hash) = 32)),
    CONSTRAINT sovereign_fanout_envelope_acks_received_at_ms_check CHECK ((received_at_ms >= 0))
);

CREATE TABLE public.sovereign_fanout_envelopes (
    envelope_id uuid NOT NULL,
    send_id uuid NOT NULL,
    opaque_room_ref bytea NOT NULL,
    sender_account_id text NOT NULL,
    sender_device_id text NOT NULL,
    target_account_id text NOT NULL,
    target_device_id text NOT NULL,
    target_role text NOT NULL,
    message_id text NOT NULL,
    header_bytes bytea,
    ciphertext_bytes bytea NOT NULL,
    tag_bytes bytea,
    sequence bigint NOT NULL,
    created_at_ms bigint NOT NULL,
    dps_id_32 bytea,
    handshake_generation numeric(20,0),
    handshake_id bytea,
    acked_at_ms bigint,
    purge_after_ms bigint NOT NULL,
    state text DEFAULT 'queued'::text NOT NULL,
    expires_at_ms bigint NOT NULL,
    leased_at_ms bigint,
    lease_until_ms bigint,
    next_eligible_at_ms bigint,
    delivered_at_ms bigint,
    last_failed_at_ms bigint,
    terminal_failed_at_ms bigint,
    revoked_at_ms bigint,
    delivery_attempts integer DEFAULT 0 NOT NULL,
    row_version bigint DEFAULT 0 NOT NULL,
    CONSTRAINT sovereign_fanout_envelopes_check CHECK ((NOT ((target_account_id = sender_account_id) AND (target_device_id = sender_device_id)))),
    CONSTRAINT sovereign_fanout_envelopes_check1 CHECK (((target_role = 'self_sync'::text) = (target_account_id = sender_account_id))),
    CONSTRAINT sovereign_fanout_envelopes_check2 CHECK (((expires_at_ms >= (created_at_ms + 3600000)) AND (expires_at_ms <= (created_at_ms + '2592000000'::bigint)))),
    CONSTRAINT sovereign_fanout_envelopes_check3 CHECK (((state = 'delivery_failed_terminal'::text) = (terminal_failed_at_ms IS NOT NULL))),
    CONSTRAINT sovereign_fanout_envelopes_check4 CHECK (((state <> 'delivery_failed_terminal'::text) OR (delivery_attempts = 20))),
    CONSTRAINT sovereign_fanout_envelopes_check5 CHECK (((state <> 'acked'::text) OR ((acked_at_ms IS NOT NULL) AND (purge_after_ms = (acked_at_ms + 86400000))))),
    CONSTRAINT sovereign_fanout_envelopes_check6 CHECK (((state <> 'expired'::text) OR (purge_after_ms = (expires_at_ms + 86400000)))),
    CONSTRAINT sovereign_fanout_envelopes_check7 CHECK (((state <> 'expired_revoked_device'::text) OR ((revoked_at_ms IS NOT NULL) AND (purge_after_ms = (revoked_at_ms + 86400000))))),
    CONSTRAINT sovereign_fanout_envelopes_ciphertext_bytes_check CHECK (((octet_length(ciphertext_bytes) >= 1) AND (octet_length(ciphertext_bytes) <= 1048576))),
    CONSTRAINT sovereign_fanout_envelopes_created_at_ms_check CHECK ((created_at_ms >= 0)),
    CONSTRAINT sovereign_fanout_envelopes_delivery_attempts_check CHECK (((delivery_attempts >= 0) AND (delivery_attempts <= 20))),
    CONSTRAINT sovereign_fanout_envelopes_dps_id_32_check CHECK (((dps_id_32 IS NULL) OR (octet_length(dps_id_32) = 32))),
    CONSTRAINT sovereign_fanout_envelopes_handshake_generation_check CHECK (((handshake_generation IS NULL) OR ((handshake_generation >= (1)::numeric) AND (handshake_generation <= '18446744073709551615'::numeric)))),
    CONSTRAINT sovereign_fanout_envelopes_handshake_id_check CHECK (((handshake_id IS NULL) OR (octet_length(handshake_id) = 32))),
    CONSTRAINT sovereign_fanout_envelopes_header_bytes_check CHECK ((octet_length(header_bytes) = 41)),
    CONSTRAINT sovereign_fanout_envelopes_message_id_check CHECK (((octet_length(message_id) >= 1) AND (octet_length(message_id) <= 255))),
    CONSTRAINT sovereign_fanout_envelopes_sequence_check CHECK ((sequence >= 1)),
    CONSTRAINT sovereign_fanout_envelopes_state_check CHECK ((state = ANY (ARRAY['queued'::text, 'leased'::text, 'delivered'::text, 'acked'::text, 'expired'::text, 'delivery_failed_terminal'::text, 'expired_revoked_device'::text, 'purged'::text]))),
    CONSTRAINT sovereign_fanout_envelopes_tag_bytes_check CHECK ((octet_length(tag_bytes) = 16)),
    CONSTRAINT sovereign_fanout_envelopes_target_role_check CHECK ((target_role = ANY (ARRAY['counterpart'::text, 'self_sync'::text]))),
    CONSTRAINT sovereign_fanout_envelopes_x3dh_shape CHECK ((((dps_id_32 IS NULL) AND (handshake_generation IS NULL) AND (handshake_id IS NULL) AND (header_bytes IS NOT NULL) AND (tag_bytes IS NOT NULL)) OR ((dps_id_32 IS NOT NULL) AND (handshake_generation IS NOT NULL) AND (handshake_id IS NOT NULL) AND (header_bytes IS NULL) AND (tag_bytes IS NULL) AND (octet_length(ciphertext_bytes) <= 64000))))
);

CREATE TABLE public.sovereign_handshake_escrows (
    opaque_room_ref bytea NOT NULL,
    creator_account_id text NOT NULL,
    creator_device_id text NOT NULL,
    counterpart_account_id text NOT NULL,
    counterpart_device_id text NOT NULL,
    handshake_generation numeric(20,0) NOT NULL,
    prekey_bundle_id uuid NOT NULL,
    message_id text NOT NULL,
    initial_message bytea NOT NULL,
    dps_id bytea NOT NULL,
    handshake_id bytea NOT NULL,
    created_at_ms bigint NOT NULL,
    expires_at_ms bigint NOT NULL,
    enqueued_at_ms bigint,
    CONSTRAINT sovereign_handshake_escrows_check CHECK ((expires_at_ms > created_at_ms)),
    CONSTRAINT sovereign_handshake_escrows_dps_id_check CHECK ((octet_length(dps_id) = 32)),
    CONSTRAINT sovereign_handshake_escrows_handshake_generation_check CHECK (((handshake_generation >= (1)::numeric) AND (handshake_generation <= '18446744073709551615'::numeric))),
    CONSTRAINT sovereign_handshake_escrows_handshake_id_check CHECK ((octet_length(handshake_id) = 32)),
    CONSTRAINT sovereign_handshake_escrows_initial_message_check CHECK (((octet_length(initial_message) >= 1) AND (octet_length(initial_message) <= 65536)))
);

CREATE TABLE public.sovereign_handshake_rejections (
    opaque_room_ref bytea NOT NULL,
    handshake_generation numeric(20,0) NOT NULL,
    request_hash bytea NOT NULL,
    idempotency_key uuid NOT NULL,
    created_at_ms bigint NOT NULL,
    CONSTRAINT sovereign_handshake_rejections_request_hash_check CHECK ((octet_length(request_hash) = 32))
);

CREATE TABLE public.sovereign_handshake_retry_bindings (
    opaque_room_ref bytea NOT NULL,
    handshake_generation numeric(20,0) NOT NULL,
    previous_generation numeric(20,0) NOT NULL,
    prekey_bundle_id uuid NOT NULL,
    counterpart_identity_key bytea NOT NULL,
    created_at_ms bigint NOT NULL,
    CONSTRAINT sovereign_handshake_retry_bindin_counterpart_identity_key_check CHECK ((octet_length(counterpart_identity_key) = 32)),
    CONSTRAINT sovereign_handshake_retry_bindings_check CHECK (((handshake_generation = (previous_generation + (1)::numeric)) AND (handshake_generation <= '18446744073709551615'::numeric)))
);

CREATE TABLE public.sovereign_invite_consumed_nonces (
    jti uuid NOT NULL,
    consumed_at_ms bigint NOT NULL,
    CONSTRAINT sovereign_invite_consumed_nonces_consumed_at_ms_check CHECK ((consumed_at_ms >= 0))
);

CREATE TABLE public.sovereign_invite_redemptions (
    jti uuid NOT NULL,
    opaque_room_ref bytea NOT NULL,
    invitee_account_id text NOT NULL,
    redeem_idempotency_key uuid NOT NULL,
    request_hash bytea NOT NULL,
    status text NOT NULL,
    redeemed_at_ms bigint NOT NULL,
    expires_at_ms bigint NOT NULL,
    consumed_at_ms bigint,
    accept_idempotency_key uuid,
    CONSTRAINT sovereign_invite_redemptions_check CHECK ((expires_at_ms > redeemed_at_ms)),
    CONSTRAINT sovereign_invite_redemptions_check1 CHECK (((status = 'consumed'::text) = ((consumed_at_ms IS NOT NULL) AND (accept_idempotency_key IS NOT NULL)))),
    CONSTRAINT sovereign_invite_redemptions_redeemed_at_ms_check CHECK ((redeemed_at_ms >= 0)),
    CONSTRAINT sovereign_invite_redemptions_request_hash_check CHECK ((octet_length(request_hash) = 32)),
    CONSTRAINT sovereign_invite_redemptions_status_check CHECK ((status = ANY (ARRAY['authorized_pending'::text, 'consumed'::text, 'expired_pending'::text])))
);

CREATE TABLE public.sovereign_invites (
    jti uuid NOT NULL,
    token_hash bytea NOT NULL,
    opaque_room_ref bytea NOT NULL,
    issuer_account_id text NOT NULL,
    issuer_device_id text NOT NULL,
    invitee_account_id text NOT NULL,
    max_uses smallint DEFAULT 1 NOT NULL,
    uses_remaining smallint NOT NULL,
    status text NOT NULL,
    issued_at_ms bigint NOT NULL,
    expires_at_ms bigint NOT NULL,
    redeemed_at_ms bigint,
    revoked_at_ms bigint,
    CONSTRAINT sovereign_invites_check CHECK ((issuer_account_id <> invitee_account_id)),
    CONSTRAINT sovereign_invites_check1 CHECK ((((expires_at_ms - issued_at_ms) >= 3600000) AND ((expires_at_ms - issued_at_ms) <= 604800000))),
    CONSTRAINT sovereign_invites_check2 CHECK ((((status = 'issued'::text) AND (uses_remaining = 1) AND (redeemed_at_ms IS NULL) AND (revoked_at_ms IS NULL)) OR ((status = 'redeemed'::text) AND (uses_remaining = 0) AND (redeemed_at_ms IS NOT NULL) AND (revoked_at_ms IS NULL)) OR ((status = 'revoked'::text) AND (uses_remaining = 1) AND (redeemed_at_ms IS NULL) AND (revoked_at_ms IS NOT NULL)))),
    CONSTRAINT sovereign_invites_issued_at_ms_check CHECK ((issued_at_ms >= 0)),
    CONSTRAINT sovereign_invites_max_uses_check CHECK ((max_uses = 1)),
    CONSTRAINT sovereign_invites_status_check CHECK ((status = ANY (ARRAY['issued'::text, 'redeemed'::text, 'revoked'::text]))),
    CONSTRAINT sovereign_invites_token_hash_check CHECK ((octet_length(token_hash) = 32)),
    CONSTRAINT sovereign_invites_uses_remaining_check CHECK ((uses_remaining = ANY (ARRAY[0, 1])))
);

CREATE TABLE public.sovereign_operation_replays (
    actor_account_id text NOT NULL,
    idempotency_key uuid NOT NULL,
    operation_kind text NOT NULL,
    request_hash bytea NOT NULL,
    state text NOT NULL,
    response_hash_32 bytea,
    response_body jsonb,
    expires_at_ms bigint NOT NULL,
    route_token_wrap bytea,
    route_token_wrap_kid text,
    CONSTRAINT sovereign_operation_replays_check CHECK ((((state = 'committed'::text) AND (response_body IS NOT NULL) AND (response_hash_32 IS NOT NULL)) OR ((state = ANY (ARRAY['pending'::text, 'failed_closed'::text])) AND (response_body IS NULL) AND (response_hash_32 IS NULL)))),
    CONSTRAINT sovereign_operation_replays_expires_at_ms_check CHECK ((expires_at_ms >= 0)),
    CONSTRAINT sovereign_operation_replays_operation_kind_check CHECK ((operation_kind = ANY (ARRAY['create_room'::text, 'accept_room'::text, 'depart'::text]))),
    CONSTRAINT sovereign_operation_replays_request_hash_check CHECK ((octet_length(request_hash) = 32)),
    CONSTRAINT sovereign_operation_replays_response_hash_32_check CHECK (((response_hash_32 IS NULL) OR (octet_length(response_hash_32) = 32))),
    CONSTRAINT sovereign_operation_replays_route_token_wrap_check CHECK (((route_token_wrap IS NULL) OR (octet_length(route_token_wrap) = 60))),
    CONSTRAINT sovereign_operation_replays_route_token_wrap_kid_check CHECK (((route_token_wrap_kid IS NULL) OR (route_token_wrap_kid ~ '^[A-Za-z0-9._-]{1,128}$'::text))),
    CONSTRAINT sovereign_operation_replays_state_check CHECK ((state = ANY (ARRAY['pending'::text, 'committed'::text, 'failed_closed'::text])))
);

CREATE TABLE public.sovereign_quota_counters (
    quota_kind text NOT NULL,
    account_id text NOT NULL,
    device_id text DEFAULT ''::text NOT NULL,
    utc_day integer NOT NULL,
    used bigint NOT NULL,
    CONSTRAINT sovereign_quota_counters_quota_kind_check CHECK ((quota_kind = ANY (ARRAY['invite_issue'::text, 'blind_inbound_bytes'::text]))),
    CONSTRAINT sovereign_quota_counters_used_check CHECK ((used >= 0)),
    CONSTRAINT sovereign_quota_counters_utc_day_check CHECK ((utc_day >= 0))
);

CREATE TABLE public.sovereign_room_device_pins (
    opaque_room_ref bytea NOT NULL,
    signer_account_id text NOT NULL,
    signer_device_id text NOT NULL,
    subject_account_id text NOT NULL,
    subject_device_id text NOT NULL,
    statement jsonb NOT NULL,
    CONSTRAINT sovereign_room_device_pins_check CHECK ((signer_account_id <> subject_account_id))
);

CREATE TABLE public.sovereign_room_members (
    opaque_room_ref bytea NOT NULL,
    account_id text NOT NULL,
    role text NOT NULL,
    membership_state text NOT NULL,
    membership_epoch bigint NOT NULL,
    joined_at_ms bigint,
    ended_at_ms bigint,
    source_proof_hash bytea NOT NULL,
    CONSTRAINT sovereign_room_members_membership_epoch_check CHECK ((membership_epoch >= 1)),
    CONSTRAINT sovereign_room_members_membership_state_check CHECK ((membership_state = ANY (ARRAY['pending'::text, 'joined'::text, 'departed'::text, 'revoked'::text]))),
    CONSTRAINT sovereign_room_members_role_check CHECK ((role = ANY (ARRAY['creator'::text, 'counterpart'::text]))),
    CONSTRAINT sovereign_room_members_source_proof_hash_check CHECK ((octet_length(source_proof_hash) = 32))
);

CREATE TABLE public.sovereign_rooms (
    opaque_room_ref bytea NOT NULL,
    creator_account_id text NOT NULL,
    counterpart_account_id text NOT NULL,
    state text NOT NULL,
    membership_epoch bigint DEFAULT 1 NOT NULL,
    created_at_ms bigint NOT NULL,
    activated_at_ms bigint,
    suspended_at_ms bigint,
    tombstoned_at_ms bigint,
    purge_after_ms bigint,
    version bigint DEFAULT 0 NOT NULL,
    envelope_sequence bigint DEFAULT 0 NOT NULL,
    counterpart_prekey_bundle_id uuid,
    creator_device_id text,
    counterpart_device_id text,
    selected_counterpart_device_id text,
    CONSTRAINT sovereign_rooms_check CHECK ((creator_account_id <> counterpart_account_id)),
    CONSTRAINT sovereign_rooms_check1 CHECK ((((state = 'initializing'::text) AND (activated_at_ms IS NULL)) OR (state <> 'initializing'::text))),
    CONSTRAINT sovereign_rooms_created_at_ms_check CHECK ((created_at_ms >= 0)),
    CONSTRAINT sovereign_rooms_envelope_sequence_check CHECK ((envelope_sequence >= 0)),
    CONSTRAINT sovereign_rooms_membership_epoch_check CHECK ((membership_epoch >= 1)),
    CONSTRAINT sovereign_rooms_opaque_room_ref_check CHECK ((octet_length(opaque_room_ref) = 32)),
    CONSTRAINT sovereign_rooms_prekey_binding_complete CHECK ((((counterpart_prekey_bundle_id IS NULL) AND (creator_device_id IS NULL) AND (counterpart_device_id IS NULL)) OR ((counterpart_prekey_bundle_id IS NOT NULL) AND (creator_device_id IS NOT NULL) AND (counterpart_device_id IS NOT NULL) AND ((octet_length(creator_device_id) >= 1) AND (octet_length(creator_device_id) <= 1024)) AND ((octet_length(counterpart_device_id) >= 1) AND (octet_length(counterpart_device_id) <= 1024))))),
    CONSTRAINT sovereign_rooms_state_check CHECK ((state = ANY (ARRAY['initializing'::text, 'active'::text, 'suspended'::text, 'tombstoned'::text, 'purged'::text]))),
    CONSTRAINT sovereign_rooms_version_check CHECK ((version >= 0))
);

CREATE TABLE public.sovereign_route_token_wraps (
    route_token_hash bytea NOT NULL,
    opaque_room_ref bytea NOT NULL,
    account_id text NOT NULL,
    device_id text NOT NULL,
    wrap_kid text NOT NULL,
    wrap bytea NOT NULL,
    created_at_ms bigint NOT NULL,
    CONSTRAINT sovereign_route_token_wraps_created_at_ms_check CHECK ((created_at_ms >= 0)),
    CONSTRAINT sovereign_route_token_wraps_wrap_check CHECK ((octet_length(wrap) = 60)),
    CONSTRAINT sovereign_route_token_wraps_wrap_kid_check CHECK ((wrap_kid ~ '^[A-Za-z0-9._-]{1,128}$'::text))
);

CREATE TABLE public.sovereign_x3dh_acceptance_receipts (
    receipt_id uuid NOT NULL,
    receipt_seq bigint NOT NULL,
    opaque_room_ref bytea NOT NULL,
    dps_id_32 bytea,
    handshake_generation numeric(20,0),
    handshake_id bytea,
    initial_message_hash bytea,
    outcome text NOT NULL,
    errcode text,
    responder_account_id text NOT NULL,
    responder_device_id text NOT NULL,
    initiator_account_id text NOT NULL,
    initiator_device_id text NOT NULL,
    decided_at_ms bigint NOT NULL,
    jti_hash bytea NOT NULL,
    device_signature bytea NOT NULL,
    idempotency_key uuid NOT NULL,
    request_hash bytea NOT NULL,
    stored_at_ms bigint NOT NULL,
    purge_after_ms bigint NOT NULL,
    CONSTRAINT sovereign_x3dh_acceptance_receipts_check CHECK (((purge_after_ms >= 0) AND (purge_after_ms <= (stored_at_ms + '2592000000'::bigint)))),
    CONSTRAINT sovereign_x3dh_acceptance_receipts_check1 CHECK ((((outcome = 'accepted'::text) AND (errcode IS NULL)) OR ((outcome = 'rejected'::text) AND (errcode IS NOT NULL) AND (errcode = ANY (ARRAY['EC_X3DH_METADATA_MISSING'::text, 'EC_X3DH_METADATA_MISMATCH'::text, 'EC_X3DH_AEAD_AUTH_FAILED'::text, 'EC_X3DH_DPS_ALREADY_ESTABLISHED'::text, 'EC_X3DH_INITIAL_MESSAGE_INVALID'::text, 'EC_X3DH_ALL_ZERO_DH'::text]))))),
    CONSTRAINT sovereign_x3dh_acceptance_receipts_check2 CHECK ((((dps_id_32 IS NOT NULL) AND (handshake_generation IS NOT NULL) AND (handshake_id IS NOT NULL)) OR ((NOT (errcode IS DISTINCT FROM 'EC_X3DH_METADATA_MISSING'::text)) AND (COALESCE(initial_message_hash, dps_id_32, handshake_id) IS NOT NULL)) OR ((NOT (errcode IS DISTINCT FROM 'EC_X3DH_METADATA_MISSING'::text)) AND (handshake_generation IS NOT NULL)))),
    CONSTRAINT sovereign_x3dh_acceptance_receipts_decided_at_ms_check CHECK ((decided_at_ms >= 0)),
    CONSTRAINT sovereign_x3dh_acceptance_receipts_device_signature_check CHECK ((octet_length(device_signature) = 64)),
    CONSTRAINT sovereign_x3dh_acceptance_receipts_dps_id_32_check CHECK ((octet_length(dps_id_32) = 32)),
    CONSTRAINT sovereign_x3dh_acceptance_receipts_handshake_generation_check CHECK (((handshake_generation >= (1)::numeric) AND (handshake_generation <= '18446744073709551615'::numeric))),
    CONSTRAINT sovereign_x3dh_acceptance_receipts_handshake_id_check CHECK ((octet_length(handshake_id) = 32)),
    CONSTRAINT sovereign_x3dh_acceptance_receipts_initial_message_hash_check CHECK ((octet_length(initial_message_hash) = 32)),
    CONSTRAINT sovereign_x3dh_acceptance_receipts_jti_hash_check CHECK ((octet_length(jti_hash) = 32)),
    CONSTRAINT sovereign_x3dh_acceptance_receipts_outcome_check CHECK ((outcome = ANY (ARRAY['accepted'::text, 'rejected'::text]))),
    CONSTRAINT sovereign_x3dh_acceptance_receipts_request_hash_check CHECK ((octet_length(request_hash) = 32)),
    CONSTRAINT sovereign_x3dh_acceptance_receipts_stored_at_ms_check CHECK ((stored_at_ms >= 0))
);

CREATE SEQUENCE public.sovereign_x3dh_acceptance_receipts_receipt_seq_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

ALTER SEQUENCE public.sovereign_x3dh_acceptance_receipts_receipt_seq_seq OWNED BY public.sovereign_x3dh_acceptance_receipts.receipt_seq;

CREATE TABLE public.sovereign_x3dh_receipt_nonces (
    receipt_id uuid NOT NULL,
    wrap_kid text NOT NULL,
    wrap bytea NOT NULL,
    CONSTRAINT sovereign_x3dh_receipt_nonces_wrap_check CHECK ((octet_length(wrap) = 60))
);

ALTER TABLE ONLY public.sovereign_x3dh_acceptance_receipts ALTER COLUMN receipt_seq SET DEFAULT nextval('public.sovereign_x3dh_acceptance_receipts_receipt_seq_seq'::regclass);

ALTER TABLE ONLY public.linear_silo_audit_outbox
    ADD CONSTRAINT linear_silo_audit_outbox_pkey PRIMARY KEY (outbox_id);

ALTER TABLE ONLY public.sovereign_accept_prekey_consumptions
    ADD CONSTRAINT sovereign_accept_prekey_consumptions_accept_jti_key UNIQUE (accept_jti);

ALTER TABLE ONLY public.sovereign_accept_prekey_consumptions
    ADD CONSTRAINT sovereign_accept_prekey_consumptions_opaque_room_ref_key UNIQUE (opaque_room_ref);

ALTER TABLE ONLY public.sovereign_accept_prekey_consumptions
    ADD CONSTRAINT sovereign_accept_prekey_consumptions_pkey PRIMARY KEY (prekey_bundle_id);

ALTER TABLE ONLY public.sovereign_depart_replays
    ADD CONSTRAINT sovereign_depart_replays_pkey PRIMARY KEY (account_id, idempotency_key);

ALTER TABLE ONLY public.sovereign_device_routes
    ADD CONSTRAINT sovereign_device_routes_opaque_room_ref_account_id_device_i_key UNIQUE (opaque_room_ref, account_id, device_id);

ALTER TABLE ONLY public.sovereign_device_routes
    ADD CONSTRAINT sovereign_device_routes_pkey PRIMARY KEY (route_token_hash);

ALTER TABLE ONLY public.sovereign_envelope_acks
    ADD CONSTRAINT sovereign_envelope_acks_envelope_id_key UNIQUE (envelope_id);

ALTER TABLE ONLY public.sovereign_envelope_acks
    ADD CONSTRAINT sovereign_envelope_acks_jti_hash_key UNIQUE (jti_hash);

ALTER TABLE ONLY public.sovereign_envelope_acks
    ADD CONSTRAINT sovereign_envelope_acks_pkey PRIMARY KEY (ack_id);

ALTER TABLE ONLY public.sovereign_envelope_maintenance
    ADD CONSTRAINT sovereign_envelope_maintenance_pkey PRIMARY KEY (opaque_room_ref);

ALTER TABLE ONLY public.sovereign_envelopes
    ADD CONSTRAINT sovereign_envelopes_opaque_room_ref_sequence_key UNIQUE (opaque_room_ref, sequence);

ALTER TABLE ONLY public.sovereign_envelopes
    ADD CONSTRAINT sovereign_envelopes_pkey PRIMARY KEY (envelope_id);

ALTER TABLE ONLY public.sovereign_envelopes
    ADD CONSTRAINT sovereign_envelopes_sender_account_id_idempotency_key_key UNIQUE (sender_account_id, idempotency_key);

ALTER TABLE ONLY public.sovereign_fanout_device_exclusions
    ADD CONSTRAINT sovereign_fanout_device_exclu_send_id_account_id_excluded_d_key UNIQUE (send_id, account_id, excluded_device_id);

ALTER TABLE ONLY public.sovereign_fanout_device_exclusions
    ADD CONSTRAINT sovereign_fanout_device_exclusions_pkey PRIMARY KEY (exclusion_id);

ALTER TABLE ONLY public.sovereign_fanout_envelope_acks
    ADD CONSTRAINT sovereign_fanout_envelope_acks_envelope_id_key UNIQUE (envelope_id);

ALTER TABLE ONLY public.sovereign_fanout_envelope_acks
    ADD CONSTRAINT sovereign_fanout_envelope_acks_jti_hash_key UNIQUE (jti_hash);

ALTER TABLE ONLY public.sovereign_fanout_envelope_acks
    ADD CONSTRAINT sovereign_fanout_envelope_acks_pkey PRIMARY KEY (ack_id);

ALTER TABLE ONLY public.sovereign_fanout_envelopes
    ADD CONSTRAINT sovereign_fanout_envelopes_opaque_room_ref_sender_account_i_key UNIQUE (opaque_room_ref, sender_account_id, message_id, target_account_id, target_device_id);

ALTER TABLE ONLY public.sovereign_fanout_envelopes
    ADD CONSTRAINT sovereign_fanout_envelopes_pkey PRIMARY KEY (envelope_id);

ALTER TABLE ONLY public.sovereign_fanout_envelopes
    ADD CONSTRAINT sovereign_fanout_envelopes_send_id_target_account_id_target_key UNIQUE (send_id, target_account_id, target_device_id);

ALTER TABLE ONLY public.sovereign_fanout_sends
    ADD CONSTRAINT sovereign_fanout_sends_opaque_room_ref_sender_account_id_me_key UNIQUE (opaque_room_ref, sender_account_id, message_id);

ALTER TABLE ONLY public.sovereign_fanout_sends
    ADD CONSTRAINT sovereign_fanout_sends_opaque_room_ref_sequence_key UNIQUE (opaque_room_ref, sequence);

ALTER TABLE ONLY public.sovereign_fanout_sends
    ADD CONSTRAINT sovereign_fanout_sends_pkey PRIMARY KEY (send_id);

ALTER TABLE ONLY public.sovereign_fanout_sends
    ADD CONSTRAINT sovereign_fanout_sends_send_id_opaque_room_ref_sender_accou_key UNIQUE (send_id, opaque_room_ref, sender_account_id, sender_device_id, message_id, sequence);

ALTER TABLE ONLY public.sovereign_fanout_sends
    ADD CONSTRAINT sovereign_fanout_sends_sender_account_id_idempotency_key_key UNIQUE (sender_account_id, idempotency_key);

ALTER TABLE ONLY public.sovereign_handshake_escrows
    ADD CONSTRAINT sovereign_handshake_escrows_pkey PRIMARY KEY (opaque_room_ref, handshake_generation);

ALTER TABLE ONLY public.sovereign_handshake_rejections
    ADD CONSTRAINT sovereign_handshake_rejections_pkey PRIMARY KEY (opaque_room_ref, handshake_generation);

ALTER TABLE ONLY public.sovereign_handshake_retry_bindings
    ADD CONSTRAINT sovereign_handshake_retry_bin_opaque_room_ref_previous_gene_key UNIQUE (opaque_room_ref, previous_generation);

ALTER TABLE ONLY public.sovereign_handshake_retry_bindings
    ADD CONSTRAINT sovereign_handshake_retry_bindings_pkey PRIMARY KEY (opaque_room_ref, handshake_generation);

ALTER TABLE ONLY public.sovereign_handshake_retry_bindings
    ADD CONSTRAINT sovereign_handshake_retry_bindings_prekey_bundle_id_key UNIQUE (prekey_bundle_id);

ALTER TABLE ONLY public.sovereign_invite_consumed_nonces
    ADD CONSTRAINT sovereign_invite_consumed_nonces_pkey PRIMARY KEY (jti);

ALTER TABLE ONLY public.sovereign_invite_redemptions
    ADD CONSTRAINT sovereign_invite_redemptions_invitee_account_id_redeem_idem_key UNIQUE (invitee_account_id, redeem_idempotency_key);

ALTER TABLE ONLY public.sovereign_invite_redemptions
    ADD CONSTRAINT sovereign_invite_redemptions_pkey PRIMARY KEY (jti);

ALTER TABLE ONLY public.sovereign_invites
    ADD CONSTRAINT sovereign_invites_pkey PRIMARY KEY (jti);

ALTER TABLE ONLY public.sovereign_invites
    ADD CONSTRAINT sovereign_invites_token_hash_key UNIQUE (token_hash);

ALTER TABLE ONLY public.sovereign_operation_replays
    ADD CONSTRAINT sovereign_operation_replays_pkey PRIMARY KEY (actor_account_id, idempotency_key);

ALTER TABLE ONLY public.sovereign_quota_counters
    ADD CONSTRAINT sovereign_quota_counters_pkey PRIMARY KEY (quota_kind, account_id, device_id, utc_day);

ALTER TABLE ONLY public.sovereign_room_device_pins
    ADD CONSTRAINT sovereign_room_device_pins_pkey PRIMARY KEY (opaque_room_ref, signer_account_id, signer_device_id, subject_account_id, subject_device_id);

ALTER TABLE ONLY public.sovereign_room_members
    ADD CONSTRAINT sovereign_room_members_opaque_room_ref_role_key UNIQUE (opaque_room_ref, role);

ALTER TABLE ONLY public.sovereign_room_members
    ADD CONSTRAINT sovereign_room_members_pkey PRIMARY KEY (opaque_room_ref, account_id);

ALTER TABLE ONLY public.sovereign_rooms
    ADD CONSTRAINT sovereign_rooms_pkey PRIMARY KEY (opaque_room_ref);

ALTER TABLE ONLY public.sovereign_route_token_wraps
    ADD CONSTRAINT sovereign_route_token_wraps_opaque_room_ref_account_id_devi_key UNIQUE (opaque_room_ref, account_id, device_id);

ALTER TABLE ONLY public.sovereign_route_token_wraps
    ADD CONSTRAINT sovereign_route_token_wraps_pkey PRIMARY KEY (route_token_hash);

ALTER TABLE ONLY public.sovereign_x3dh_acceptance_receipts
    ADD CONSTRAINT sovereign_x3dh_acceptance_rec_opaque_room_ref_dps_id_32_han_key UNIQUE (opaque_room_ref, dps_id_32, handshake_generation, handshake_id);

ALTER TABLE ONLY public.sovereign_x3dh_acceptance_receipts
    ADD CONSTRAINT sovereign_x3dh_acceptance_rec_responder_account_id_responde_key UNIQUE (responder_account_id, responder_device_id, idempotency_key);

ALTER TABLE ONLY public.sovereign_x3dh_acceptance_receipts
    ADD CONSTRAINT sovereign_x3dh_acceptance_receipts_jti_hash_key UNIQUE (jti_hash);

ALTER TABLE ONLY public.sovereign_x3dh_acceptance_receipts
    ADD CONSTRAINT sovereign_x3dh_acceptance_receipts_pkey PRIMARY KEY (receipt_id);

ALTER TABLE ONLY public.sovereign_x3dh_acceptance_receipts
    ADD CONSTRAINT sovereign_x3dh_acceptance_receipts_receipt_seq_key UNIQUE (receipt_seq);

ALTER TABLE ONLY public.sovereign_x3dh_receipt_nonces
    ADD CONSTRAINT sovereign_x3dh_receipt_nonces_pkey PRIMARY KEY (receipt_id);

CREATE INDEX linear_silo_audit_outbox_failed ON public.linear_silo_audit_outbox USING btree (created_at) WHERE (status = 'failed'::text);

CREATE INDEX linear_silo_audit_outbox_ready ON public.linear_silo_audit_outbox USING btree (next_attempt_at, created_at) WHERE (status = 'pending'::text);

CREATE INDEX sovereign_device_routes_room_state_idx ON public.sovereign_device_routes USING btree (opaque_room_ref, route_state);

CREATE INDEX sovereign_envelopes_lifecycle_idx ON public.sovereign_envelopes USING btree (opaque_room_ref, state, next_eligible_at_ms, lease_until_ms);

CREATE INDEX sovereign_envelopes_purge_idx ON public.sovereign_envelopes USING btree (purge_after_ms) WHERE (state = ANY (ARRAY['acked'::text, 'expired'::text, 'expired_revoked_device'::text]));

CREATE INDEX sovereign_envelopes_route_sequence_idx ON public.sovereign_envelopes USING btree (recipient_route_hash, sequence);

CREATE UNIQUE INDEX sovereign_fanout_envelopes_handshake_once_idx ON public.sovereign_fanout_envelopes USING btree (target_account_id, target_device_id, handshake_id) WHERE (handshake_id IS NOT NULL);

CREATE INDEX sovereign_fanout_envelopes_lifecycle_idx ON public.sovereign_fanout_envelopes USING btree (opaque_room_ref, state, next_eligible_at_ms, lease_until_ms);

CREATE INDEX sovereign_fanout_envelopes_purge_idx ON public.sovereign_fanout_envelopes USING btree (purge_after_ms) WHERE (state = ANY (ARRAY['acked'::text, 'expired'::text, 'expired_revoked_device'::text]));

CREATE INDEX sovereign_fanout_envelopes_target_sequence_idx ON public.sovereign_fanout_envelopes USING btree (opaque_room_ref, target_account_id, target_device_id, sequence);

CREATE INDEX sovereign_fanout_envelopes_unacked_idx ON public.sovereign_fanout_envelopes USING btree (opaque_room_ref, target_account_id, target_device_id, sequence) WHERE (acked_at_ms IS NULL);

CREATE INDEX sovereign_invite_redemptions_room_status_idx ON public.sovereign_invite_redemptions USING btree (opaque_room_ref, status);

CREATE UNIQUE INDEX sovereign_invites_one_live_per_room ON public.sovereign_invites USING btree (opaque_room_ref) WHERE (status = 'issued'::text);

CREATE INDEX sovereign_invites_room_idx ON public.sovereign_invites USING btree (opaque_room_ref);

CREATE INDEX sovereign_receipt_expiry ON public.sovereign_x3dh_acceptance_receipts USING btree (purge_after_ms, opaque_room_ref);

CREATE INDEX sovereign_receipt_initiator ON public.sovereign_x3dh_acceptance_receipts USING btree (initiator_account_id, initiator_device_id);

CREATE UNIQUE INDEX sovereign_receipt_partial_attempt ON public.sovereign_x3dh_acceptance_receipts USING btree (opaque_room_ref, initial_message_hash, dps_id_32, handshake_generation, handshake_id) NULLS NOT DISTINCT WHERE ((dps_id_32 IS NULL) OR (handshake_generation IS NULL) OR (handshake_id IS NULL));

CREATE INDEX sovereign_receipt_reader ON public.sovereign_x3dh_acceptance_receipts USING btree (opaque_room_ref, receipt_seq);

CREATE UNIQUE INDEX sovereign_receipt_winner ON public.sovereign_x3dh_acceptance_receipts USING btree (opaque_room_ref, dps_id_32) WHERE (outcome = 'accepted'::text);

CREATE INDEX sovereign_room_members_account_state_idx ON public.sovereign_room_members USING btree (account_id, membership_state);

CREATE UNIQUE INDEX sovereign_rooms_account_pair_unique ON public.sovereign_rooms USING btree (LEAST(creator_account_id, counterpart_account_id), GREATEST(creator_account_id, counterpart_account_id)) WHERE (state <> 'purged'::text);

CREATE UNIQUE INDEX sovereign_rooms_prekey_bundle_unique ON public.sovereign_rooms USING btree (counterpart_prekey_bundle_id) WHERE (counterpart_prekey_bundle_id IS NOT NULL);

CREATE INDEX sovereign_rooms_state_purge_idx ON public.sovereign_rooms USING btree (state, purge_after_ms);

CREATE TRIGGER handshake_escrow_immutable BEFORE DELETE OR UPDATE ON public.sovereign_handshake_escrows FOR EACH ROW EXECUTE FUNCTION public.enforce_handshake_escrow_immutable();

CREATE TRIGGER handshake_rejection_immutable BEFORE DELETE OR UPDATE ON public.sovereign_handshake_rejections FOR EACH ROW EXECUTE FUNCTION public.enforce_handshake_retry_history_immutable();

CREATE TRIGGER handshake_retry_binding_immutable BEFORE DELETE OR UPDATE ON public.sovereign_handshake_retry_bindings FOR EACH ROW EXECUTE FUNCTION public.enforce_handshake_retry_history_immutable();

CREATE TRIGGER route_token_wrap_immutable BEFORE DELETE OR UPDATE ON public.sovereign_route_token_wraps FOR EACH ROW EXECUTE FUNCTION public.enforce_route_token_wrap_immutable();

CREATE TRIGGER sovereign_accept_prekey_consumptions_immutable BEFORE DELETE OR UPDATE ON public.sovereign_accept_prekey_consumptions FOR EACH ROW EXECUTE FUNCTION public.enforce_sovereign_accept_consumption_immutable();

CREATE TRIGGER sovereign_envelope_ack_immutable_trigger BEFORE UPDATE ON public.sovereign_envelope_acks FOR EACH ROW EXECUTE FUNCTION public.sovereign_fanout_envelope_ack_immutable();

CREATE TRIGGER sovereign_envelopes_lifecycle BEFORE INSERT OR DELETE OR UPDATE ON public.sovereign_envelopes FOR EACH ROW EXECUTE FUNCTION public.sovereign_envelope_lifecycle_guard();

CREATE TRIGGER sovereign_fanout_envelope_ack_immutable_trigger BEFORE UPDATE ON public.sovereign_fanout_envelope_acks FOR EACH ROW EXECUTE FUNCTION public.sovereign_fanout_envelope_ack_immutable();

CREATE CONSTRAINT TRIGGER sovereign_fanout_envelope_count_trigger AFTER INSERT ON public.sovereign_fanout_envelopes DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION public.sovereign_fanout_count_guard();

CREATE TRIGGER sovereign_fanout_envelope_insert_guard BEFORE INSERT ON public.sovereign_fanout_envelopes FOR EACH ROW EXECUTE FUNCTION public.sovereign_fanout_envelope_guard();

CREATE TRIGGER sovereign_fanout_exclusion_guard_trigger BEFORE INSERT OR UPDATE ON public.sovereign_fanout_device_exclusions FOR EACH ROW EXECUTE FUNCTION public.sovereign_fanout_exclusion_guard();

CREATE TRIGGER sovereign_fanout_lifecycle BEFORE INSERT OR DELETE OR UPDATE ON public.sovereign_fanout_envelopes FOR EACH ROW EXECUTE FUNCTION public.sovereign_envelope_lifecycle_guard();

CREATE CONSTRAINT TRIGGER sovereign_fanout_send_count_trigger AFTER INSERT ON public.sovereign_fanout_sends DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION public.sovereign_fanout_count_guard();

CREATE TRIGGER sovereign_fanout_sends_immutable_trigger BEFORE UPDATE ON public.sovereign_fanout_sends FOR EACH ROW EXECUTE FUNCTION public.sovereign_fanout_send_immutable();

CREATE TRIGGER sovereign_invite_redemptions_transition BEFORE UPDATE ON public.sovereign_invite_redemptions FOR EACH ROW EXECUTE FUNCTION public.enforce_sovereign_invite_redemption_transition();

CREATE TRIGGER sovereign_invites_transition BEFORE UPDATE ON public.sovereign_invites FOR EACH ROW EXECUTE FUNCTION public.enforce_sovereign_invite_transition();

CREATE TRIGGER sovereign_member_end AFTER UPDATE ON public.sovereign_room_members FOR EACH ROW EXECUTE FUNCTION public.sovereign_member_end_cascade();

CREATE TRIGGER sovereign_receipt_immutable BEFORE DELETE OR UPDATE ON public.sovereign_x3dh_acceptance_receipts FOR EACH ROW EXECUTE FUNCTION public.sovereign_guard_x3dh_receipt();

CREATE TRIGGER sovereign_receipt_nonce_immutable BEFORE UPDATE ON public.sovereign_x3dh_receipt_nonces FOR EACH ROW EXECUTE FUNCTION public.enforce_route_token_wrap_immutable();

CREATE TRIGGER sovereign_receipt_room_end AFTER UPDATE OF state ON public.sovereign_rooms FOR EACH ROW WHEN (((new.state = ANY (ARRAY['tombstoned'::text, 'purged'::text])) AND (old.state <> new.state))) EXECUTE FUNCTION public.sovereign_shorten_x3dh_receipts();

CREATE TRIGGER sovereign_room_invite_binding BEFORE UPDATE ON public.sovereign_rooms FOR EACH ROW EXECUTE FUNCTION public.enforce_sovereign_room_invite_binding();

CREATE TRIGGER sovereign_room_members_invariant BEFORE INSERT OR DELETE OR UPDATE ON public.sovereign_room_members FOR EACH ROW EXECUTE FUNCTION public.enforce_sovereign_room_member_invariant();

CREATE TRIGGER sovereign_room_prekey_binding_immutable BEFORE UPDATE ON public.sovereign_rooms FOR EACH ROW EXECUTE FUNCTION public.enforce_sovereign_room_prekey_binding_immutable();

CREATE TRIGGER sovereign_room_state_transition BEFORE UPDATE ON public.sovereign_rooms FOR EACH ROW EXECUTE FUNCTION public.enforce_sovereign_room_state_transition();

CREATE TRIGGER sovereign_route_revocation AFTER UPDATE ON public.sovereign_device_routes FOR EACH ROW EXECUTE FUNCTION public.sovereign_route_revocation_cascade();

ALTER TABLE ONLY public.sovereign_accept_prekey_consumptions
    ADD CONSTRAINT sovereign_accept_prekey_consumptions_opaque_room_ref_fkey FOREIGN KEY (opaque_room_ref) REFERENCES public.sovereign_rooms(opaque_room_ref) ON DELETE RESTRICT;

ALTER TABLE ONLY public.sovereign_device_routes
    ADD CONSTRAINT sovereign_device_routes_opaque_room_ref_fkey FOREIGN KEY (opaque_room_ref) REFERENCES public.sovereign_rooms(opaque_room_ref) ON DELETE RESTRICT;

ALTER TABLE ONLY public.sovereign_envelope_acks
    ADD CONSTRAINT sovereign_envelope_acks_envelope_id_fkey FOREIGN KEY (envelope_id) REFERENCES public.sovereign_envelopes(envelope_id) ON DELETE RESTRICT;

ALTER TABLE ONLY public.sovereign_envelope_maintenance
    ADD CONSTRAINT sovereign_envelope_maintenance_opaque_room_ref_fkey FOREIGN KEY (opaque_room_ref) REFERENCES public.sovereign_rooms(opaque_room_ref);

ALTER TABLE ONLY public.sovereign_envelopes
    ADD CONSTRAINT sovereign_envelopes_opaque_room_ref_fkey FOREIGN KEY (opaque_room_ref) REFERENCES public.sovereign_rooms(opaque_room_ref) ON DELETE RESTRICT;

ALTER TABLE ONLY public.sovereign_envelopes
    ADD CONSTRAINT sovereign_envelopes_recipient_route_hash_fkey FOREIGN KEY (recipient_route_hash) REFERENCES public.sovereign_device_routes(route_token_hash) ON DELETE RESTRICT;

ALTER TABLE ONLY public.sovereign_fanout_device_exclusions
    ADD CONSTRAINT sovereign_fanout_device_exclusions_send_id_fkey FOREIGN KEY (send_id) REFERENCES public.sovereign_fanout_sends(send_id) ON DELETE RESTRICT;

ALTER TABLE ONLY public.sovereign_fanout_envelope_acks
    ADD CONSTRAINT sovereign_fanout_envelope_acks_envelope_id_fkey FOREIGN KEY (envelope_id) REFERENCES public.sovereign_fanout_envelopes(envelope_id) ON DELETE RESTRICT;

ALTER TABLE ONLY public.sovereign_fanout_envelopes
    ADD CONSTRAINT sovereign_fanout_envelopes_send_id_opaque_room_ref_sender__fkey FOREIGN KEY (send_id, opaque_room_ref, sender_account_id, sender_device_id, message_id, sequence) REFERENCES public.sovereign_fanout_sends(send_id, opaque_room_ref, sender_account_id, sender_device_id, message_id, sequence) ON DELETE RESTRICT;

ALTER TABLE ONLY public.sovereign_fanout_sends
    ADD CONSTRAINT sovereign_fanout_sends_opaque_room_ref_fkey FOREIGN KEY (opaque_room_ref) REFERENCES public.sovereign_rooms(opaque_room_ref) ON DELETE RESTRICT;

ALTER TABLE ONLY public.sovereign_handshake_escrows
    ADD CONSTRAINT sovereign_handshake_escrows_opaque_room_ref_fkey FOREIGN KEY (opaque_room_ref) REFERENCES public.sovereign_rooms(opaque_room_ref);

ALTER TABLE ONLY public.sovereign_handshake_rejections
    ADD CONSTRAINT sovereign_handshake_rejection_opaque_room_ref_handshake_ge_fkey FOREIGN KEY (opaque_room_ref, handshake_generation) REFERENCES public.sovereign_handshake_escrows(opaque_room_ref, handshake_generation);

ALTER TABLE ONLY public.sovereign_handshake_retry_bindings
    ADD CONSTRAINT sovereign_handshake_retry_bin_opaque_room_ref_handshake_ge_fkey FOREIGN KEY (opaque_room_ref, handshake_generation) REFERENCES public.sovereign_handshake_escrows(opaque_room_ref, handshake_generation) DEFERRABLE INITIALLY DEFERRED;

ALTER TABLE ONLY public.sovereign_handshake_retry_bindings
    ADD CONSTRAINT sovereign_handshake_retry_bin_opaque_room_ref_previous_gen_fkey FOREIGN KEY (opaque_room_ref, previous_generation) REFERENCES public.sovereign_handshake_rejections(opaque_room_ref, handshake_generation);

ALTER TABLE ONLY public.sovereign_invite_consumed_nonces
    ADD CONSTRAINT sovereign_invite_consumed_nonces_jti_fkey FOREIGN KEY (jti) REFERENCES public.sovereign_invites(jti) ON DELETE RESTRICT;

ALTER TABLE ONLY public.sovereign_invite_redemptions
    ADD CONSTRAINT sovereign_invite_redemptions_jti_fkey FOREIGN KEY (jti) REFERENCES public.sovereign_invite_consumed_nonces(jti) ON DELETE RESTRICT;

ALTER TABLE ONLY public.sovereign_invite_redemptions
    ADD CONSTRAINT sovereign_invite_redemptions_opaque_room_ref_fkey FOREIGN KEY (opaque_room_ref) REFERENCES public.sovereign_rooms(opaque_room_ref) ON DELETE RESTRICT;

ALTER TABLE ONLY public.sovereign_invites
    ADD CONSTRAINT sovereign_invites_opaque_room_ref_fkey FOREIGN KEY (opaque_room_ref) REFERENCES public.sovereign_rooms(opaque_room_ref) ON DELETE RESTRICT;

ALTER TABLE ONLY public.sovereign_room_device_pins
    ADD CONSTRAINT sovereign_room_device_pins_opaque_room_ref_fkey FOREIGN KEY (opaque_room_ref) REFERENCES public.sovereign_rooms(opaque_room_ref) ON DELETE CASCADE;

ALTER TABLE ONLY public.sovereign_room_members
    ADD CONSTRAINT sovereign_room_members_opaque_room_ref_fkey FOREIGN KEY (opaque_room_ref) REFERENCES public.sovereign_rooms(opaque_room_ref) ON DELETE RESTRICT;

ALTER TABLE ONLY public.sovereign_route_token_wraps
    ADD CONSTRAINT sovereign_route_token_wraps_opaque_room_ref_account_id_dev_fkey FOREIGN KEY (opaque_room_ref, account_id, device_id) REFERENCES public.sovereign_device_routes(opaque_room_ref, account_id, device_id) ON DELETE RESTRICT;

ALTER TABLE ONLY public.sovereign_route_token_wraps
    ADD CONSTRAINT sovereign_route_token_wraps_route_token_hash_fkey FOREIGN KEY (route_token_hash) REFERENCES public.sovereign_device_routes(route_token_hash) ON DELETE RESTRICT;

ALTER TABLE ONLY public.sovereign_x3dh_acceptance_receipts
    ADD CONSTRAINT sovereign_x3dh_acceptance_receipts_opaque_room_ref_fkey FOREIGN KEY (opaque_room_ref) REFERENCES public.sovereign_rooms(opaque_room_ref);

ALTER TABLE ONLY public.sovereign_x3dh_receipt_nonces
    ADD CONSTRAINT sovereign_x3dh_receipt_nonces_receipt_id_fkey FOREIGN KEY (receipt_id) REFERENCES public.sovereign_x3dh_acceptance_receipts(receipt_id) ON DELETE CASCADE;
