// PREVIEW：本地 roster 子集；跨帳號共享房間權限經釋放 M2 連線後的只讀 M4 room:read 裁決，無跨庫 SQL fallback。
const MAX_AUTHORITY_VERSION = 9223372036854775807n;

/**
 * @typedef {{device_id: string, device_encryption_key_public: string, registered_at: string}} RosterEntry
 * @typedef {{errcode: string, reauthentication?: string}} RefusalBody
 * @typedef {{httpStatus: number, responseBody: RosterEntry[] | RefusalBody}} RosterResult
 */

/**
 * @param {number} httpStatus
 * @param {string} errcode
 * @param {string} [reauthentication]
 * @returns {RosterResult}
 */
function refusal(httpStatus, errcode, reauthentication) {
    return {
        httpStatus,
        responseBody: reauthentication === undefined ? { errcode } : { errcode, reauthentication },
    };
}

function unavailableError() {
    return Object.assign(new Error("room context unavailable"), {
        status: 503,
        code: "EC_IDENTITY_UNAVAILABLE",
    });
}

/**
 * @typedef {{device_id: string, device_encryption_key_public: Buffer, registered_at: Date}} AuthorizedRosterRow
 * @typedef {{permitted: boolean, devices: AuthorizedRosterRow[]}} AuthorizedRoster
 */

/**
 * ECCP §16.2 本域目標帳號與非撤銷設備名單查詢（純 M2 資料表）。
 * self 分支無條件允許；跨帳號呼叫端須先經 M4 room:read 取得 roomPermitted === true，否則一律 fail-closed。
 *
 * @param {{query: (text: string, values?: unknown[]) => Promise<{rows: any[]}>}} client
 * @param {{
 *   requesterAccountId: string,
 *   targetAccountId: string,
 *   maxFanoutDevicesPerAccount: number,
 *   roomPermitted?: boolean,
 *   coordinated?: boolean,
 * }} options
 * @returns {Promise<AuthorizedRoster>}
 */
export async function selectAuthorizedRoster(client, {
    requesterAccountId,
    targetAccountId,
    maxFanoutDevicesPerAccount,
    roomPermitted = false,
    coordinated = false,
}) {
    if (targetAccountId !== requesterAccountId && roomPermitted !== true) {
        return { permitted: false, devices: [] };
    }
    const pendingAccountFilter = coordinated
        ? "AND NOT EXISTS (SELECT 1 FROM authority_intents p WHERE p.account_id = target.account_id AND p.device_id IS NULL AND p.confirmation IS NULL)"
        : "";
    const pendingDeviceFilter = coordinated
        ? "AND NOT EXISTS (SELECT 1 FROM authority_intents p WHERE p.account_id = device_registrations.account_id AND (p.device_id IS NULL OR p.device_id = device_registrations.device_id) AND p.confirmation IS NULL)"
        : "";
    const rosterResult = await client.query(`
        WITH roster_authority AS (
            SELECT CASE
                WHEN $1::text = $2::text THEN TRUE
                ELSE EXISTS (
                    SELECT 1
                    FROM ecas_accounts AS target
                    WHERE target.account_id = $1
                      AND target.account_state = 'active'
                      ${pendingAccountFilter}
                )
            END AS permitted
        )
        SELECT authority.permitted, device.device_id,
               device.device_encryption_key_public, device.registered_at
        FROM roster_authority AS authority
        LEFT JOIN LATERAL (
            SELECT device_id, device_encryption_key_public, registered_at
            FROM device_registrations
            WHERE authority.permitted
              AND account_id = $1
              AND state = 'active'
              AND revoked_at IS NULL
              ${pendingDeviceFilter}
            ORDER BY registered_at DESC, device_id COLLATE "C"
            LIMIT $3::integer
        ) AS device ON TRUE
        ORDER BY device.registered_at DESC, device.device_id COLLATE "C"
    `, [targetAccountId, requesterAccountId, maxFanoutDevicesPerAccount]);
    if (rosterResult.rows[0]?.permitted !== true) {
        return { permitted: false, devices: [] };
    }
    return {
        permitted: true,
        devices: rosterResult.rows.filter((row) => row.device_id !== null),
    };
}

async function verifyCallerRosterAuthority(client, {
    accountId,
    deviceId,
    embeddedAuthorityVersion,
    coordinated,
}) {
    const authorityResult = await client.query(`
        SELECT account.account_state, account.token_version, device.state, device.revoked_at,
               clock_timestamp() >= device.last_authenticated_at
                 + (account.device_idle_timeout_days::text || ' days')::interval AS idle_expired
        FROM ecas_accounts AS account
        JOIN device_registrations AS device
          ON device.account_id = account.account_id AND device.device_id = $2
        WHERE account.account_id = $1
        FOR SHARE OF account FOR UPDATE OF device
    `, [accountId, deviceId]);
    const authority = authorityResult.rows[0];
    if (!authority || authority.account_state !== "active") {
        return { accepted: false, commit: false, result: refusal(401, "EC_ACCOUNT_STATE_INVALID") };
    }
    if (coordinated) {
        const pending = await client.query(`
            SELECT 1 FROM authority_intents
            WHERE account_id = $1 AND (device_id IS NULL OR device_id = $2) AND confirmation IS NULL
            LIMIT 1
        `, [accountId, deviceId]);
        if (pending.rowCount > 0) {
            return { accepted: false, commit: false, result: refusal(403, "EC_TOKEN_OBSOLETE") };
        }
    }
    const liveVersion = BigInt(authority.token_version);
    if (embeddedAuthorityVersion !== liveVersion) {
        return {
            accepted: false,
            commit: false,
            result: embeddedAuthorityVersion < liveVersion
                ? refusal(403, "EC_TOKEN_OBSOLETE")
                : refusal(401, "EC_ACCOUNT_STATE_INVALID"),
        };
    }
    if (authority.state !== "active" || authority.revoked_at !== null) {
        return { accepted: false, commit: false, result: refusal(401, "EC_ACCOUNT_STATE_INVALID") };
    }
    if (authority.idle_expired) {
        await client.query(`
            UPDATE ecas_access_sessions SET state = 'revoked', revoked_at = clock_timestamp()
            WHERE account_id = $1 AND device_id = $2 AND state = 'active'
        `, [accountId, deviceId]);
        return {
            accepted: false,
            commit: true,
            result: refusal(401, "EC_DEVICE_IDLE_EXPIRED", "password_totp"),
        };
    }
    return { accepted: true };
}

function formatRosterRows(devices) {
    return devices.map((row) => ({
        device_id: row.device_id,
        device_encryption_key_public: Buffer.from(row.device_encryption_key_public).toString("base64"),
        registered_at: row.registered_at.toISOString(),
    }));
}

async function advanceCallerIdleStamp(client, accountId, deviceId) {
    await client.query(`
        UPDATE device_registrations
        SET last_authenticated_at = GREATEST(last_authenticated_at, clock_timestamp())
        WHERE account_id = $1 AND device_id = $2
    `, [accountId, deviceId]);
}

/**
 * ECCP §16.2：self 跳過共享會話查詢；跨帳號先驗證本域 requester 資格並釋放 M2 連線，
 * 經內部只讀 M4 room:read 驗證活躍房間與 joined epoch 後，再於本域交易內重驗 requester 資格、讀取目標設備並更新閒置戳記。
 *
 * @param {{
 *   pool: import("pg").Pool,
 *   accountId: string,
 *   deviceId: string,
 *   embeddedAuthorityVersion: bigint,
 *   targetAccountId: string,
 *   maxFanoutDevicesPerAccount: number,
 *   roomContext?: {
 *     roster?: (requester: string, target: string) => Promise<boolean>,
 *     rosterContext?: (requester: string, target: string) => Promise<{permitted: boolean, rooms: Array<{opaque_room_ref: string, membership_epoch: string}>}>
 *   },
 *   coordinated?: boolean,
 * }} options
 * @returns {Promise<RosterResult>}
 */
export async function readDeviceRoster({
    pool,
    accountId,
    deviceId,
    embeddedAuthorityVersion,
    targetAccountId,
    maxFanoutDevicesPerAccount,
    roomContext,
    coordinated = false,
}) {
    if (typeof targetAccountId !== "string"
        || targetAccountId.length === 0
        || targetAccountId.length > 512
        || /[\u0000-\u001f\u007f]/u.test(targetAccountId)) {
        return refusal(400, "EC_INVALID_REQUEST");
    }
    if (typeof embeddedAuthorityVersion !== "bigint"
        || embeddedAuthorityVersion < 1n
        || embeddedAuthorityVersion > MAX_AUTHORITY_VERSION) {
        return refusal(401, "EC_TOKEN_VERSION_INVALID");
    }
    if (!Number.isInteger(maxFanoutDevicesPerAccount)
        || maxFanoutDevicesPerAccount < 1 || maxFanoutDevicesPerAccount > 16) {
        return refusal(400, "EC_FANOUT_DEVICE_CAP_INVALID");
    }

    const firstClient = await pool.connect();
    try {
        await firstClient.query("BEGIN");
        const callerDecision = await verifyCallerRosterAuthority(firstClient, {
            accountId,
            deviceId,
            embeddedAuthorityVersion,
            coordinated,
        });
        if (!callerDecision.accepted) {
            await firstClient.query(callerDecision.commit ? "COMMIT" : "ROLLBACK");
            return callerDecision.result;
        }
        if (targetAccountId === accountId) {
            const selfRoster = await selectAuthorizedRoster(firstClient, {
                requesterAccountId: accountId,
                targetAccountId,
                maxFanoutDevicesPerAccount,
                roomPermitted: true,
                coordinated,
            });
            const responseBody = formatRosterRows(selfRoster.devices);
            await advanceCallerIdleStamp(firstClient, accountId, deviceId);
            await firstClient.query("COMMIT");
            return { httpStatus: 200, responseBody };
        }
        await firstClient.query("ROLLBACK");
    } catch (error) {
        await firstClient.query("ROLLBACK").catch(() => {});
        throw error;
    } finally {
        firstClient.release();
    }

    if (!roomContext) {
        throw unavailableError();
    }
    let roomPermitted;
    if (typeof roomContext.rosterContext === "function") {
        const contextResult = await roomContext.rosterContext(accountId, targetAccountId);
        if (typeof contextResult?.permitted !== "boolean") throw unavailableError();
        roomPermitted = contextResult.permitted;
    } else if (typeof roomContext.roster === "function") {
        const directPermitted = await roomContext.roster(accountId, targetAccountId);
        if (typeof directPermitted !== "boolean") throw unavailableError();
        roomPermitted = directPermitted;
    } else {
        throw unavailableError();
    }
    if (!roomPermitted) {
        return refusal(403, "EC_ROSTER_ACCESS_DENIED");
    }

    const secondClient = await pool.connect();
    try {
        await secondClient.query("BEGIN");
        const callerDecision = await verifyCallerRosterAuthority(secondClient, {
            accountId,
            deviceId,
            embeddedAuthorityVersion,
            coordinated,
        });
        if (!callerDecision.accepted) {
            await secondClient.query(callerDecision.commit ? "COMMIT" : "ROLLBACK");
            return callerDecision.result;
        }
        const roster = await selectAuthorizedRoster(secondClient, {
            requesterAccountId: accountId,
            targetAccountId,
            maxFanoutDevicesPerAccount,
            roomPermitted: true,
            coordinated,
        });
        if (!roster.permitted) {
            await secondClient.query("ROLLBACK");
            return refusal(403, "EC_ROSTER_ACCESS_DENIED");
        }
        const responseBody = formatRosterRows(roster.devices);
        await advanceCallerIdleStamp(secondClient, accountId, deviceId);
        await secondClient.query("COMMIT");
        return { httpStatus: 200, responseBody };
    } catch (error) {
        await secondClient.query("ROLLBACK").catch(() => {});
        throw error;
    } finally {
        secondClient.release();
    }
}
