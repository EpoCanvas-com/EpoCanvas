export async function readLiveAuthority(client, authentication) {
    const refused = (httpStatus,errcode) => ({accepted:false,httpStatus,errcode});
    const account = (await client.query(`SELECT account_state,token_version,
        to_regclass('public.authority_intents') IS NOT NULL AS split
        FROM ecas_accounts WHERE account_id=$1 FOR SHARE`,[authentication.accountId])).rows[0];
    if (account?.account_state !== "active") return refused(401,"EC_ACCOUNT_STATE_INVALID");
    if (account.split) {
        const pending = (await client.query(`SELECT kind,device_id FROM authority_intents
            WHERE account_id=$1 AND (device_id IS NULL OR device_id=$2) AND confirmation IS NULL
            ORDER BY (device_id IS NOT NULL) DESC LIMIT 1`,
            [authentication.accountId,authentication.deviceId])).rows[0];
        if (pending) {
            return pending.kind === "revoke_device" && pending.device_id === authentication.deviceId
                ? refused(401,"EC_DEVICE_REVOKED")
                : refused(403,"EC_TOKEN_OBSOLETE");
        }
    }
    const version = BigInt(account.token_version);
    if (authentication.tokenVersion < version) return refused(403,"EC_TOKEN_OBSOLETE");
    if (authentication.tokenVersion !== version) return refused(401,"EC_TOKEN_VERSION_INVALID");
    const device = (await client.query(`SELECT d.state,d.revoked_at,clock_timestamp() >= d.last_authenticated_at +
        make_interval(days=>a.device_idle_timeout_days) AS expired FROM device_registrations d
        JOIN ecas_accounts a USING (account_id) WHERE d.account_id=$1 AND d.device_id=$2 FOR SHARE OF d`,
        [authentication.accountId,authentication.deviceId])).rows[0];
    if (!device) return refused(401,"EC_DEVICE_BINDING_INVALID");
    if (device.state==="revoked" || device.revoked_at!==null) return refused(401,"EC_DEVICE_REVOKED");
    if (device.state!=="active") return refused(401,"EC_DEVICE_BINDING_INVALID");
    if (device.expired) return {...refused(401,"EC_DEVICE_IDLE_EXPIRED"),errorFields:{reauthentication:"password_totp"}};
    return {accepted:true};
}
