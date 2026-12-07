// Co-located authority reads hold their row locks on the caller's transaction.
export async function devices(client, accounts, purpose, cap) {
    const { singleNodeDevices } = await import("./internal-identity.mjs");
    return singleNodeDevices(client, accounts, purpose, cap);
}

/**
 * @typedef {{ query: (text: string, values?: unknown[]) => Promise<{ rows: any[], rowCount: number }> }} Queryable
 */

/**
 * 帳號狀態與 token_version（交易內 FOR SHARE，阻擋並發狀態變更）。
 * @param {Queryable} client
 * @param {string} accountId
 * @returns {Promise<{ accountState: string, tokenVersion: bigint } | null>}
 */
export async function readAccountAuthority(client, accountId) {
    const result = await client.query(`
        SELECT account_state, token_version
        FROM ecas_accounts
        WHERE account_id = $1
        FOR SHARE
    `, [accountId]);
    const row = result.rows[0];
    return row ? { accountState: row.account_state, tokenVersion: BigInt(row.token_version) } : null;
}

/**
 * 設備狀態與閒置逾期（依帳號 device_idle_timeout_days；交易內 FOR SHARE OF device_registrations）。
 * @param {Queryable} client
 * @param {string} accountId
 * @param {string} deviceId
 * @returns {Promise<{ state: string, idleExpired: boolean } | null>}
 */
export async function readDeviceAuthority(client, accountId, deviceId) {
    const result = await client.query(`
        SELECT device_registrations.state,
               clock_timestamp() >= device_registrations.last_authenticated_at
                   + (ecas_accounts.device_idle_timeout_days::text || ' days')::interval AS idle_expired
        FROM device_registrations
        JOIN ecas_accounts USING (account_id)
        WHERE device_registrations.account_id = $1
          AND device_registrations.device_id = $2
        FOR SHARE OF device_registrations
    `, [accountId, deviceId]);
    const row = result.rows[0];
    return row ? { state: row.state, idleExpired: Boolean(row.idle_expired) } : null;
}

/**
 * 設備目前狀態（不加鎖；交易外或交易內皆可）。
 * @param {Queryable} queryable
 * @param {string} accountId
 * @param {string} deviceId
 * @returns {Promise<string | null>}
 */
export async function readDeviceState(queryable, accountId, deviceId) {
    const result = await queryable.query(`
        SELECT state FROM device_registrations
        WHERE account_id = $1 AND device_id = $2
    `, [accountId, deviceId]);
    return result.rows[0]?.state ?? null;
}

/**
 * 多個帳號的 active 設備（交易內 FOR SHARE；依 account_id、device_id 的 "C" 定序排序，順序固定）。
 * @param {Queryable} client
 * @param {string[]} accountIds
 * @returns {Promise<Array<{ accountId: string, deviceId: string }>>}
 */
export async function listActiveDevicesForShare(client, accountIds) {
    const result = await client.query(`
        SELECT account_id, device_id
        FROM device_registrations
        WHERE account_id = ANY($1::text[]) AND state = 'active'
        ORDER BY account_id COLLATE "C", device_id COLLATE "C"
        FOR SHARE
    `, [accountIds]);
    return result.rows.map((row) => ({ accountId: row.account_id, deviceId: row.device_id }));
}

/**
 * 指名設備的狀態與其登記的 Ed25519 Device Identity 公鑰（交易內 FOR SHARE OF device）。
 * @param {Queryable} client
 * @param {string} accountId
 * @param {string} deviceId
 * @returns {Promise<{ state: string, notRevoked: boolean, identityKeyPublic: Buffer } | null>}
 */
export async function readDeviceIdentityForShare(client, accountId, deviceId) {
    const result = await client.query(`
        SELECT device.state, device.revoked_at IS NULL AS not_revoked, identity.identity_key_public
        FROM device_registrations AS device
        JOIN x3dh_device_identities AS identity
          ON identity.account_id = device.account_id AND identity.device_id = device.device_id
        WHERE device.account_id = $1 AND device.device_id = $2
        FOR SHARE OF device
    `, [accountId, deviceId]);
    const row = result.rows[0];
    return row
        ? { state: row.state, notRevoked: Boolean(row.not_revoked), identityKeyPublic: Buffer.from(row.identity_key_public) }
        : null;
}

/**
 * PreKey bundle 發出紀錄（交易內 FOR SHARE）。
 * @param {Queryable} client
 * @param {string} bundleId
 * @returns {Promise<{ initiatorAccountId: string, initiatorDeviceId: string, responderAccountId: string, responderDeviceId: string, resultHttpStatus: number, dpsId: Buffer, handshakeGeneration: string, identityKeyPublic: Buffer, spkId: number, opkId: number | null } | null>}
 */
export async function readPrekeyBundleIssueForShare(client, bundleId) {
    const result = await client.query(`
        SELECT initiator_account_id, initiator_device_id, responder_account_id, responder_device_id, result_http_status, dps_id, handshake_generation, identity_key_public, spk_id, opk_id
        FROM x3dh_bundle_issues
        WHERE bundle_id = $1
        FOR SHARE
    `, [bundleId]);
    const row = result.rows[0];
    return row
        ? {
            initiatorAccountId: row.initiator_account_id,
            spkId: Number(row.spk_id),
            opkId: row.opk_id === null ? null : Number(row.opk_id),
            initiatorDeviceId: row.initiator_device_id,
            dpsId: Buffer.from(row.dps_id),
            handshakeGeneration: String(row.handshake_generation),
            responderAccountId: row.responder_account_id,
            responderDeviceId: row.responder_device_id,
            resultHttpStatus: Number(row.result_http_status),
            identityKeyPublic: Buffer.from(row.identity_key_public),
        }
        : null;
}
