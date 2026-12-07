-- PREVIEW：023 將房間停用；帳號終止的保留期限直接依兩端帳號計算。
CREATE FUNCTION sovereign_shorten_account_receipts() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE deadline BIGINT := floor(extract(epoch FROM clock_timestamp()) * 1000)::bigint + 86400000;
BEGIN
    UPDATE sovereign_x3dh_acceptance_receipts SET purge_after_ms = deadline
        WHERE (initiator_account_id = NEW.account_id OR responder_account_id = NEW.account_id)
          AND purge_after_ms > deadline;
    RETURN NEW;
END $$;
CREATE TRIGGER sovereign_receipt_account_end AFTER UPDATE OF account_state ON ecas_accounts
    FOR EACH ROW WHEN (OLD.account_state <> NEW.account_state AND NEW.account_state = 'terminal')
    EXECUTE FUNCTION sovereign_shorten_account_receipts();

-- 對 026 已落盤的回執沿用 023 留存的終止成員時間，取兩端較早期限。
WITH deadlines AS (
    SELECT m.opaque_room_ref, min(m.ended_at_ms) + 86400000 AS deadline
    FROM sovereign_room_members m JOIN ecas_accounts a USING (account_id)
    WHERE a.account_state = 'terminal' AND m.membership_state = 'revoked'
    GROUP BY m.opaque_room_ref
)
UPDATE sovereign_x3dh_acceptance_receipts r SET purge_after_ms = d.deadline
    FROM deadlines d WHERE r.opaque_room_ref = d.opaque_room_ref AND r.purge_after_ms > d.deadline;
