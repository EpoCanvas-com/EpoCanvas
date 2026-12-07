CREATE TABLE authority_fences (
    scope_hash text PRIMARY KEY,
    max_seen_seq bigint NOT NULL CHECK (max_seen_seq > 0)
);
-- A row is inserted only after the scope-specific cleanup has succeeded.
CREATE TABLE authority_applied (
    intent_id uuid PRIMARY KEY,
    seq bigint NOT NULL UNIQUE CHECK (seq > 0),
    intent jsonb NOT NULL,
    confirmation jsonb NOT NULL
);
CREATE TABLE authority_consumptions (
    grant_id uuid PRIMARY KEY,
    grant_digest text NOT NULL,
    logical_key text NOT NULL,
    binding_digest text NOT NULL,
    success_grant_id uuid NOT NULL,
    result bytea NOT NULL,
    committed_at_ms bigint NOT NULL,
    accounted boolean NOT NULL DEFAULT false,
    activity boolean NOT NULL DEFAULT false
);
CREATE UNIQUE INDEX authority_logical_success ON authority_consumptions(logical_key) WHERE success_grant_id=grant_id;
CREATE INDEX authority_success_pending ON authority_consumptions(grant_id) WHERE NOT accounted;

-- COMMIT and socket handoff span two failure domains. Keep the barrier closed
-- even if the lock-owning database session disappears between those events.
CREATE TABLE authority_handoffs (
    handoff_id uuid PRIMARY KEY,
    writer_host text NOT NULL,
    writer_id uuid NOT NULL,
    subjects jsonb NOT NULL,
    scopes text[] NOT NULL CHECK (cardinality(scopes)>0),
    completed boolean NOT NULL DEFAULT false
);
CREATE INDEX authority_open_handoffs ON authority_handoffs USING gin(scopes) WHERE NOT completed;
