CREATE TABLE authority_password_attempts (
    account_id text PRIMARY KEY REFERENCES ecas_accounts(account_id),
    failed_attempts integer NOT NULL CHECK (failed_attempts BETWEEN 0 AND 4),
    locked_until timestamptz
);

-- The receipt and the final domain mutation must both have been written by
-- the current transaction. A previously finalized intent cannot be reused.
CREATE FUNCTION check_final_authority_version() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.token_version=OLD.token_version AND NEW.account_state=OLD.account_state THEN RETURN NULL; END IF;
    IF OLD.account_state<>'active' OR NEW.token_version<>OLD.token_version+1 OR NOT EXISTS (
        SELECT FROM authority_intents WHERE account_id=OLD.account_id AND device_id IS NULL
        AND token_version=OLD.token_version AND confirmation IS NOT NULL AND xmin=pg_current_xact_id()::xid
        AND ((kind='terminate_account' AND NEW.account_state='terminal') OR
             (kind IN ('replace_password','logout_all') AND NEW.account_state='active'))
    ) THEN RAISE EXCEPTION 'authority fence required' USING ERRCODE='23514'; END IF;
    RETURN NULL;
END $$;
CREATE CONSTRAINT TRIGGER final_authority_version AFTER UPDATE OF token_version,account_state ON ecas_accounts
    DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION check_final_authority_version();

CREATE FUNCTION check_final_device_revocation() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF (NEW.state,NEW.revoked_at,NEW.revocation_epoch) IS NOT DISTINCT FROM
       (OLD.state,OLD.revoked_at,OLD.revocation_epoch) THEN RETURN NULL; END IF;
    IF OLD.state<>'active' OR NEW.state<>'revoked' OR NEW.revoked_at IS NULL OR
       NEW.revocation_epoch<>OLD.revocation_epoch+1 OR NOT EXISTS (
        SELECT FROM authority_intents WHERE account_id=OLD.account_id AND device_id=OLD.device_id
        AND kind='revoke_device' AND confirmation IS NOT NULL AND xmin=pg_current_xact_id()::xid
    ) THEN RAISE EXCEPTION 'device fence required' USING ERRCODE='23514'; END IF;
    RETURN NULL;
END $$;
CREATE CONSTRAINT TRIGGER final_device_revocation AFTER UPDATE OF state,revoked_at,revocation_epoch ON device_registrations
    DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION check_final_device_revocation();

CREATE FUNCTION check_final_password_change() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.password_hash IS DISTINCT FROM OLD.password_hash AND NOT EXISTS (
        SELECT FROM authority_intents i JOIN ecas_accounts a USING(account_id) WHERE i.account_id=OLD.account_id
        AND i.kind='replace_password' AND i.confirmation IS NOT NULL AND i.xmin=pg_current_xact_id()::xid
        AND a.token_version=i.token_version+1 AND a.xmin=pg_current_xact_id()::xid
    ) THEN RAISE EXCEPTION 'password fence required' USING ERRCODE='23514'; END IF;
    RETURN NULL;
END $$;
CREATE CONSTRAINT TRIGGER final_password_change AFTER UPDATE OF password_hash ON ecas_account_passwords
    DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION check_final_password_change();

CREATE FUNCTION freeze_final_intent() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF OLD.confirmation IS NOT NULL THEN RAISE EXCEPTION 'final intent is immutable' USING ERRCODE='23514'; END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER immutable_final_intent BEFORE UPDATE ON authority_intents FOR EACH ROW EXECUTE FUNCTION freeze_final_intent();
