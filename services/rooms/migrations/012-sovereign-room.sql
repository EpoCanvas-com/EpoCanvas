CREATE TABLE IF NOT EXISTS sovereign_rooms (
    opaque_room_ref BYTEA PRIMARY KEY
        CHECK (octet_length(opaque_room_ref) = 32),
    creator_account_id TEXT NOT NULL
        REFERENCES ecas_accounts(account_id) ON DELETE RESTRICT,
    counterpart_account_id TEXT NOT NULL
        REFERENCES ecas_accounts(account_id) ON DELETE RESTRICT,
    state TEXT NOT NULL CHECK (state IN (
        'initializing', 'active', 'suspended', 'tombstoned', 'purged'
    )),
    membership_epoch BIGINT NOT NULL DEFAULT 1 CHECK (membership_epoch >= 1),
    created_at_ms BIGINT NOT NULL CHECK (created_at_ms >= 0),
    activated_at_ms BIGINT,
    suspended_at_ms BIGINT,
    tombstoned_at_ms BIGINT,
    purge_after_ms BIGINT,
    version BIGINT NOT NULL DEFAULT 0 CHECK (version >= 0),
    CHECK (creator_account_id <> counterpart_account_id),
    CHECK ((state = 'initializing' AND activated_at_ms IS NULL)
        OR (state <> 'initializing'))
);

CREATE UNIQUE INDEX IF NOT EXISTS sovereign_rooms_account_pair_unique
    ON sovereign_rooms (
        LEAST(creator_account_id, counterpart_account_id),
        GREATEST(creator_account_id, counterpart_account_id)
    )
    WHERE state <> 'purged';

CREATE TABLE IF NOT EXISTS sovereign_room_members (
    opaque_room_ref BYTEA NOT NULL
        REFERENCES sovereign_rooms(opaque_room_ref) ON DELETE RESTRICT,
    account_id TEXT NOT NULL
        REFERENCES ecas_accounts(account_id) ON DELETE RESTRICT,
    role TEXT NOT NULL CHECK (role IN ('creator', 'counterpart')),
    membership_state TEXT NOT NULL CHECK (membership_state IN (
        'pending', 'joined', 'departed', 'revoked'
    )),
    membership_epoch BIGINT NOT NULL CHECK (membership_epoch >= 1),
    joined_at_ms BIGINT,
    ended_at_ms BIGINT,
    source_proof_hash BYTEA NOT NULL
        CHECK (octet_length(source_proof_hash) = 32),
    PRIMARY KEY (opaque_room_ref, account_id),
    UNIQUE (opaque_room_ref, role)
);

CREATE TABLE IF NOT EXISTS sovereign_operation_replays (
    actor_account_id TEXT NOT NULL
        REFERENCES ecas_accounts(account_id) ON DELETE CASCADE,
    idempotency_key UUID NOT NULL,
    operation_kind TEXT NOT NULL CHECK (operation_kind IN (
        'create_room', 'accept_room', 'depart'
    )),
    request_hash BYTEA NOT NULL CHECK (octet_length(request_hash) = 32),
    state TEXT NOT NULL CHECK (state IN ('pending', 'committed', 'failed_closed')),
    response_hash_32 BYTEA
        CHECK (response_hash_32 IS NULL OR octet_length(response_hash_32) = 32),
    response_body JSONB,
    expires_at_ms BIGINT NOT NULL CHECK (expires_at_ms >= 0),
    PRIMARY KEY (actor_account_id, idempotency_key),
    CHECK (
        (state = 'committed' AND response_body IS NOT NULL AND response_hash_32 IS NOT NULL)
        OR (state IN ('pending', 'failed_closed') AND response_body IS NULL AND response_hash_32 IS NULL)
    )
);

CREATE INDEX IF NOT EXISTS sovereign_room_members_account_state_idx
    ON sovereign_room_members(account_id, membership_state);
CREATE INDEX IF NOT EXISTS sovereign_rooms_state_purge_idx
    ON sovereign_rooms(state, purge_after_ms);

CREATE OR REPLACE FUNCTION enforce_sovereign_room_member_invariant()
RETURNS trigger
LANGUAGE plpgsql
AS $$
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
$$;

DROP TRIGGER IF EXISTS sovereign_room_members_invariant ON sovereign_room_members;
CREATE TRIGGER sovereign_room_members_invariant
BEFORE INSERT OR UPDATE OR DELETE ON sovereign_room_members
FOR EACH ROW EXECUTE FUNCTION enforce_sovereign_room_member_invariant();

CREATE OR REPLACE FUNCTION enforce_sovereign_room_state_transition()
RETURNS trigger
LANGUAGE plpgsql
AS $$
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
$$;

DROP TRIGGER IF EXISTS sovereign_room_state_transition ON sovereign_rooms;
CREATE TRIGGER sovereign_room_state_transition
BEFORE UPDATE ON sovereign_rooms
FOR EACH ROW EXECUTE FUNCTION enforce_sovereign_room_state_transition();
