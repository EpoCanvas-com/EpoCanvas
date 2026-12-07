ALTER TABLE ecas_device_link_requests
    ADD COLUMN endorsement_signature BYTEA,
    ADD COLUMN witness_commitment BYTEA,
    ADD COLUMN completion_witness BYTEA,
    ADD COLUMN completion_signature BYTEA,
    ADD CHECK ((endorsement_signature IS NULL) = (witness_commitment IS NULL)),
    ADD CHECK (octet_length(endorsement_signature) = 64 AND octet_length(witness_commitment) = 32),
    ADD CHECK ((completion_witness IS NULL) = (completion_signature IS NULL)),
    ADD CHECK (octet_length(completion_witness) = 32 AND octet_length(completion_signature) = 64),
    ADD CHECK (completion_witness IS NULL OR (state = 'completed' AND endorsement_signature IS NOT NULL));
