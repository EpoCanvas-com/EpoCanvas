import { randomBytes } from "node:crypto";

const MAX_AUTHORITY_VERSION = 9223372036854775807n;

function normalizeAuthorityVersion(value) {
    if (typeof value !== "bigint" || value < 1n || value > MAX_AUTHORITY_VERSION) {
        return null;
    }
    return value;
}

async function rollback(client) {
    await client.query("ROLLBACK");
}

function genericRefusal() {
    return {
        accepted: false,
        genericRefusal: true,
    };
}

export async function admitEposyncStream({
    pool,
    accountId,
    deviceId,
    embeddedAuthorityVersion,
    roomId,
    requestedCursor = null,
    roomAuthority,
}) {
    const embedded = normalizeAuthorityVersion(embeddedAuthorityVersion);
    if (embedded === null) {
        return {
            accepted: false,
            httpStatus: 401,
            errcode: "EC_TOKEN_VERSION_INVALID",
        };
    }
    if (requestedCursor !== null
        && (typeof requestedCursor !== "string"
            || requestedCursor.length === 0
            || requestedCursor.length > 512
            || /[\u0000-\u001f\u007f]/u.test(requestedCursor))) {
        return {
            accepted: false,
            httpStatus: 410,
            errcode: "EC_SYNC_TOKEN_EXPIRED",
        };
    }

    const client = await pool.connect();
    try {
        await client.query("BEGIN");
        const authorityResult = await client.query(`
            SELECT account.account_state, account.token_version,
                   device.state AS device_state,
                   to_regclass('public.authority_intents') IS NOT NULL AS split,
                   clock_timestamp() >= device.last_authenticated_at
                       + (account.device_idle_timeout_days::text || ' days')::interval AS idle_expired
            FROM ecas_accounts AS account
            JOIN device_registrations AS device USING (account_id)
            WHERE account.account_id = $1 AND device.device_id = $2
        `, [accountId, deviceId]);
        const authority = authorityResult.rows[0];
        if (!authority || authority.account_state !== "active") {
            await rollback(client);
            return genericRefusal();
        }
        if (authority.split) {
            if (roomAuthority?.roomId!==roomId || !roomAuthority.generation) {
                await rollback(client);
                return {accepted:false,httpStatus:503,errcode:"EC_IDENTITY_UNAVAILABLE"};
            }
            const pending = await client.query(`
                SELECT kind, device_id FROM authority_intents
                WHERE account_id = $1 AND (device_id IS NULL OR device_id = $2) AND confirmation IS NULL
                ORDER BY (device_id IS NOT NULL) DESC LIMIT 1
            `, [accountId, deviceId]);
            if (pending.rowCount > 0) {
                await rollback(client);
                const row = pending.rows[0];
                return row.kind === "revoke_device" && row.device_id === deviceId
                    ? { accepted: false, httpStatus: 401, errcode: "EC_DEVICE_REVOKED" }
                    : { accepted: false, httpStatus: 403, errcode: "EC_TOKEN_OBSOLETE" };
            }
        }
        if (authority.device_state === "revoked") {
            await rollback(client);
            return {
                accepted: false,
                httpStatus: 401,
                errcode: "EC_DEVICE_REVOKED",
            };
        }
        if (authority.device_state !== "active") {
            await rollback(client);
            return genericRefusal();
        }
        const live = normalizeAuthorityVersion(BigInt(authority.token_version));
        if (live === null) {
            await rollback(client);
            return genericRefusal();
        }
        if (embedded !== live) {
            await rollback(client);
            return embedded < live
                ? { accepted: false, httpStatus: 403, errcode: "EC_TOKEN_OBSOLETE" }
                : genericRefusal();
        }
        if (authority.idle_expired) {
            // §4.3.3: idle expiry revokes every access and refresh session
            // bound to this account/device (same rule the prekey and
            // account-access-authority admission paths already enforce);
            // the timestamp is NOT advanced on this failure path.
            await client.query(`
                UPDATE ecas_access_sessions
                SET state = 'revoked', revoked_at = clock_timestamp()
                WHERE account_id = $1 AND device_id = $2 AND state = 'active'
            `, [accountId, deviceId]);
            await client.query("COMMIT");
            return {
                accepted: false,
                httpStatus: 401,
                errcode: "EC_DEVICE_IDLE_EXPIRED",
                reauthentication: "password_totp",
            };
        }

        const externalRoom = authority.split && roomId.startsWith("osr_");
        const membership = externalRoom ? null : await client.query(`
            SELECT 1
            FROM eposync_room_members
            WHERE room_id = $1 AND account_id = $2
        `, [roomId, accountId]);
        if (externalRoom ? roomAuthority?.roomId !== roomId || !roomAuthority.epoch : membership.rowCount !== 1) {
            await rollback(client);
            return {
                accepted: false,
                httpStatus: 403,
                errcode: "EC_ROOM_MEMBERSHIP_REQUIRED",
            };
        }
        let afterSequence = 0n;
        if (requestedCursor !== null) {
            const cursorResult = await client.query(`
                SELECT room_id, sequence
                FROM eposync_cursor_issuances
                WHERE cursor = $1
            `, [requestedCursor]);
            const cursor = cursorResult.rows[0];
            if (!cursor || cursor.room_id !== roomId) {
                await rollback(client);
                return {
                    accepted: false,
                    httpStatus: 410,
                    errcode: "EC_SYNC_TOKEN_EXPIRED",
                };
            }
            afterSequence = BigInt(cursor.sequence);
        }
        const eventsResult = await client.query(`
            SELECT event_id, room_id, sequence, payload_json
            FROM eposync_events
            WHERE room_id = $1 AND sequence > $2
            ORDER BY sequence ASC LIMIT 100
        `, [roomId, afterSequence]);
        // §4.3.3 (interpretation A: every successful authenticated operation
        // counts as use): a successfully opened stream advances the device
        // idle authority. GREATEST keeps the update monotonic so a slower
        // concurrent transaction can never move the timestamp backward.
        if (!authority.split) await client.query(`
            UPDATE device_registrations
            SET last_authenticated_at = GREATEST(last_authenticated_at, clock_timestamp())
            WHERE account_id = $1 AND device_id = $2
        `, [accountId, deviceId]);
        await client.query("COMMIT");
        return {
            accepted: true,
            httpStatus: 200,
            accountId,
            deviceId,
            embeddedAuthorityVersion: embedded,
            roomId,
            afterSequence,
            events: eventsResult.rows,
        };
    } catch (error) {
        await rollback(client).catch(() => {});
        throw error;
    } finally {
        client.release();
    }
}

export async function readEposyncEventsAfter({ pool, roomId, afterSequence }) {
    const result = await pool.query(`
        SELECT event_id, room_id, sequence, payload_json
        FROM eposync_events
        WHERE room_id = $1 AND sequence > $2
        ORDER BY sequence ASC LIMIT 100
    `, [roomId, afterSequence]);
    return result.rows;
}

export async function issueEposyncCursor({ pool, roomId, sequence }) {
    for (let attempt=0; attempt<3; attempt++) {
        const cursor = randomBytes(18).toString("base64url");
        const issued = await pool.query(`
                INSERT INTO eposync_cursor_issuances(cursor, room_id, sequence, issued_at_ms)
                VALUES ($1, $2, $3, $4) ON CONFLICT (cursor) DO NOTHING
            `, [cursor, roomId, sequence, Date.now()]);
        if (issued.rowCount) return cursor;
    }
    throw new Error("cursor issuance unavailable");
}

export async function recheckEposyncStreamAuthority({
    pool,
    accountId,
    deviceId,
    embeddedAuthorityVersion,
    roomId = null,
    recordActivity = false,
}) {
    const embedded = normalizeAuthorityVersion(embeddedAuthorityVersion);
    if (embedded === null) {
        return { accepted: false };
    }
    const client = await pool.connect();
    try {
        await client.query("BEGIN");
        const result = await client.query(`
            SELECT account.account_state, account.token_version,
                   device.state AS device_state,
                   to_regclass('public.authority_intents') IS NOT NULL AS split,
                   clock_timestamp() >= device.last_authenticated_at
                       + (account.device_idle_timeout_days::text || ' days')::interval AS idle_expired
            FROM ecas_accounts AS account
            JOIN device_registrations AS device USING (account_id)
            WHERE account.account_id = $1 AND device.device_id = $2
        `, [accountId, deviceId]);
        const authority = result.rows[0];
        let hasPendingIntent = false;
        if (authority?.split) {
            const pending = await client.query(`
                SELECT 1 FROM authority_intents
                WHERE account_id = $1 AND (device_id IS NULL OR device_id = $2) AND confirmation IS NULL
                LIMIT 1
            `, [accountId, deviceId]);
            hasPendingIntent = pending.rowCount > 0;
        }
        const live = authority ? normalizeAuthorityVersion(BigInt(authority.token_version)) : null;
        const member = roomId === null || (await client.query(
            "SELECT FROM eposync_room_members WHERE room_id = $1 AND account_id = $2", [roomId, accountId],
        )).rowCount === 1;
        const accepted = Boolean(authority) && member
            && !hasPendingIntent
            && authority.account_state === "active"
            && authority.device_state === "active"
            && authority.idle_expired === false
            && live !== null
            && live === embedded;
        if (accepted && recordActivity) {
            await client.query(`
                UPDATE device_registrations
                SET last_authenticated_at = GREATEST(last_authenticated_at, clock_timestamp())
                WHERE account_id = $1 AND device_id = $2
            `, [accountId, deviceId]);
        }
        await client.query("COMMIT");
        return { accepted };
    } catch (error) {
        await rollback(client).catch(() => {});
        throw error;
    } finally {
        client.release();
    }
}

export function createEposyncStreamRegistry() {
    const byDevice = new Map();

    function key(accountId, deviceId) {
        return `${accountId}\u0000${deviceId}`;
    }

    function register({ accountId, deviceId, close }) {
        const streamKey = key(accountId, deviceId);
        const streams = byDevice.get(streamKey) ?? new Set();
        const entry = { close };
        streams.add(entry);
        byDevice.set(streamKey, streams);
        return () => {
            streams.delete(entry);
            if (streams.size === 0) {
                byDevice.delete(streamKey);
            }
        };
    }

    function closeDevice(accountId, deviceId) {
        const streams = [...(byDevice.get(key(accountId, deviceId)) ?? [])];
        for (const stream of streams) {
            stream.close();
        }
        return streams.length;
    }

    function closeAccount(accountId) {
        const entries = [];
        for (const [streamKey, streams] of byDevice) {
            if (streamKey.startsWith(`${accountId}\u0000`)) {
                entries.push(...streams);
            }
        }
        for (const stream of entries) {
            stream.close();
        }
        return entries.length;
    }

    return {
        closeAccount,
        closeDevice,
        register,
    };
}
