ALTER TABLE ecas_totp_credentials
    ADD COLUMN IF NOT EXISTS enrollment_resume_hash bytea
    CHECK (enrollment_resume_hash IS NULL OR
           (enrollment_state = 'pending' AND octet_length(enrollment_resume_hash) = 32));
