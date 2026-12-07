-- Legacy grants contain only digests in this database. The subjects of a response
-- cannot be reconstructed from a digest. Retire every legacy copy atomically.
UPDATE authority_consumptions SET result=''::bytea WHERE octet_length(result)>0;
ALTER TABLE authority_consumptions ALTER COLUMN result SET DEFAULT ''::bytea,
    ADD CONSTRAINT authority_empty_legacy_result CHECK (octet_length(result)=0);

CREATE TABLE authority_response_payloads (
    success_grant_id uuid PRIMARY KEY REFERENCES authority_consumptions(grant_id),
    account_id text NOT NULL,
    device_id text NOT NULL,
    scopes text[] NOT NULL CHECK (cardinality(scopes)>0),
    request_hash text NOT NULL,
    binding_digest text NOT NULL,
    payload bytea,
    retain_until_ms bigint NOT NULL,
    cleared_at_ms bigint,
    CHECK ((payload IS NULL)=(cleared_at_ms IS NOT NULL))
);
CREATE INDEX authority_payload_expiry ON authority_response_payloads(retain_until_ms,success_grant_id) WHERE payload IS NOT NULL;
CREATE INDEX authority_payload_subjects ON authority_response_payloads USING gin(scopes) WHERE payload IS NOT NULL;
CREATE FUNCTION restrict_response_update() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.payload IS DISTINCT FROM OLD.payload AND NEW.payload IS NOT NULL THEN
        RAISE EXCEPTION 'response material is immutable';
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER authority_response_immutable BEFORE UPDATE ON authority_response_payloads
    FOR EACH ROW EXECUTE FUNCTION restrict_response_update();
