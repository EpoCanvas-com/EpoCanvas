CREATE TABLE room_dps_endpoint_revocations (
    dps_id bytea NOT NULL CHECK (octet_length(dps_id)=32),
    account_id text NOT NULL,
    device_id text NOT NULL,
    seq bigint NOT NULL CHECK (seq > 0),
    state text NOT NULL DEFAULT 'revoked_endpoint' CHECK (state='revoked_endpoint'),
    PRIMARY KEY (dps_id, account_id, device_id)
);

-- Project only endpoint identities. Initial message, signature and ciphertext stay in their stores.
CREATE FUNCTION room_dps_endpoints(wanted_account text, wanted_device text)
RETURNS TABLE (dps_id bytea, account_id text, device_id text)
LANGUAGE sql STABLE AS $$
    SELECT DISTINCT pairs.dps, ep.account, ep.device FROM (
        SELECT i.dps_id AS dps, i.initiator_account_id AS a, i.initiator_device_id AS ad,
            i.responder_account_id AS b, i.responder_device_id AS bd FROM room_verified_bundle_issues i
        UNION ALL SELECT h.dps_id,h.creator_account_id,h.creator_device_id,h.counterpart_account_id,h.counterpart_device_id
            FROM sovereign_handshake_escrows h
        UNION ALL SELECT r.dps_id_32,r.initiator_account_id,r.initiator_device_id,r.responder_account_id,r.responder_device_id
            FROM sovereign_x3dh_acceptance_receipts r WHERE r.dps_id_32 IS NOT NULL
        UNION ALL SELECT e.dps_id_32,e.sender_account_id,e.sender_device_id,e.target_account_id,e.target_device_id
            FROM sovereign_fanout_envelopes e WHERE e.dps_id_32 IS NOT NULL
    ) pairs CROSS JOIN LATERAL (VALUES (pairs.a,pairs.ad),(pairs.b,pairs.bd)) AS ep(account,device)
    WHERE ep.account=wanted_account AND (wanted_device IS NULL OR ep.device=wanted_device)
$$;

-- Reconcile previously committed split fences with the DPS records still in the database.
INSERT INTO room_dps_endpoint_revocations(dps_id,account_id,device_id,seq)
SELECT ep.dps_id,ep.account_id,ep.device_id,min(a.seq)
FROM authority_applied a CROSS JOIN LATERAL room_dps_endpoints(
    a.intent#>>'{claims,subject,0}',a.intent#>>'{claims,subject,1}') ep
WHERE a.intent#>>'{claims,kind}' IN ('revoke_device','terminate_account')
GROUP BY ep.dps_id,ep.account_id,ep.device_id;
