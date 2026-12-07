CREATE TABLE authority_sequence (
    singleton boolean PRIMARY KEY CHECK (singleton),
    seq bigint NOT NULL CHECK (seq >= 0)
);

CREATE TABLE authority_intents (
    intent_id uuid PRIMARY KEY,
    seq bigint NOT NULL UNIQUE CHECK (seq > 0),
    account_id text NOT NULL REFERENCES ecas_accounts,
    device_id text,
    kind text NOT NULL CHECK (kind IN ('revoke_device','logout_all','replace_password','terminate_account')),
    scope_hash text NOT NULL,
    request_hash text NOT NULL,
    token_version bigint NOT NULL CHECK (token_version > 0),
    intent jsonb NOT NULL,
    replacement_verifier text,
    confirmation jsonb,
    CHECK ((kind='revoke_device') = (device_id IS NOT NULL)),
    CHECK ((kind='replace_password' AND confirmation IS NULL) = (replacement_verifier IS NOT NULL))
);
CREATE INDEX authority_intents_pending ON authority_intents(account_id,device_id,seq) WHERE confirmation IS NULL;
CREATE TABLE authority_grants (
    grant_id uuid PRIMARY KEY,
    grant_digest text NOT NULL,
    claims jsonb NOT NULL,
    expires_at_ms bigint NOT NULL
);
CREATE TABLE authority_successes (
    grant_id uuid PRIMARY KEY REFERENCES authority_grants,
    success_grant_id uuid NOT NULL REFERENCES authority_grants,
    committed_at_ms bigint NOT NULL,
    activity boolean NOT NULL DEFAULT false
);
