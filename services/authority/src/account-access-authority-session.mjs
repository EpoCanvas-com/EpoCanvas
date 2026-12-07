import { notifyAuthorityChange } from "./authority-change-events.mjs";

const MAX_AUTHORITY_VERSION = 9223372036854775807n;

function normalizeAuthorityVersion(value) {
    if (typeof value !== "bigint" || value < 1n || value > MAX_AUTHORITY_VERSION) {
        return null;
    }
    return value;
}

function refusal(httpStatus, errcode, extras = {}) {
    return { accepted: false, httpStatus, errcode, ...extras };
}

async function rollback(client) {
    await client.query("ROLLBACK");
}

async function transitionAccountSessions({
    pool,
    accountId,
    deviceId,
    embeddedAuthorityVersion,
    beforeCompareAndCommit = async () => {},
    terminateAccount,
}) {
    const embedded = normalizeAuthorityVersion(embeddedAuthorityVersion);
    if (embedded === null) {
        return refusal(401, "EC_TOKEN_VERSION_INVALID");
    }

    const client = await pool.connect();
    try {
        await client.query("BEGIN");
        const authorityResult = await client.query(`
            SELECT account.account_state,
                   account.token_version,
                   device.state AS device_state,
                   clock_timestamp() >= device.last_authenticated_at
                       + (account.device_idle_timeout_days::text || ' days')::interval
                       AS device_idle_expired
            FROM ecas_accounts AS account
            JOIN device_registrations AS device USING (account_id)
            WHERE account.account_id = $1 AND device.device_id = $2
            FOR SHARE OF device
        `, [accountId, deviceId]);
        const authority = authorityResult.rows[0];
        if (!authority || authority.account_state !== "active") {
            await rollback(client);
            return refusal(401, "EC_ACCOUNT_STATE_INVALID");
        }
        const live = normalizeAuthorityVersion(BigInt(authority.token_version));
        if (live === null) {
            await rollback(client);
            return refusal(401, "EC_ACCOUNT_STATE_INVALID");
        }
        if (embedded !== live) {
            await rollback(client);
            return embedded < live
                ? refusal(403, "EC_TOKEN_OBSOLETE")
                : refusal(401, "EC_TOKEN_VERSION_MISMATCH");
        }
        if (authority.device_state === "revoked") {
            await rollback(client);
            return refusal(401, "EC_DEVICE_REVOKED");
        }
        if (authority.device_state !== "active") {
            await rollback(client);
            return refusal(401, "EC_DEVICE_BINDING_INVALID");
        }
        // §4.3.3 (owner ruling 2026-09-25): teardown endpoints evaluate the
        // same idle_deadline refusal branch as every other authenticated
        // endpoint — an idle-expired device may not execute logout_all /
        // account-terminate. Only the sessions bound to the calling
        // account/device revoke (not the whole account), the stamp does not
        // advance, and the CAS write below is never reached. The session
        // UPDATE under the initial FOR SHARE device lock mirrors the success
        // path's own lock profile, and the branch runs before
        // beforeCompareAndCommit so the race choreography is unaffected.
        if (authority.device_idle_expired) {
            await client.query(`
                UPDATE ecas_access_sessions
                SET state = 'revoked', revoked_at = clock_timestamp()
                WHERE account_id = $1 AND device_id = $2 AND state = 'active'
            `, [accountId, deviceId]);
            await client.query("COMMIT");
            return refusal(401, "EC_DEVICE_IDLE_EXPIRED", { reauthentication: "password_totp" });
        }

        await beforeCompareAndCommit();
        const updated = await client.query(`
            UPDATE ecas_accounts
            SET account_state = CASE WHEN $4 THEN 'terminal' ELSE account_state END,
                token_version = token_version + 1
            WHERE account_id = $1
              AND account_state = 'active'
              AND token_version = $2
              AND token_version < $3
            RETURNING account_state, token_version
        `, [accountId, embedded, MAX_AUTHORITY_VERSION, terminateAccount]);
        if (updated.rowCount !== 1) {
            await rollback(client);
            return refusal(409, "EC_TOKEN_VERSION_RACE");
        }
        await client.query(`
            UPDATE ecas_access_sessions
            SET state = 'revoked', revoked_at = clock_timestamp()
            WHERE account_id = $1 AND state = 'active'
        `, [accountId]);
        await client.query(`
            DELETE FROM account_access_issuances
            WHERE account_id = $1 AND materialized_at IS NULL
        `, [accountId]);
        await client.query("COMMIT");
        notifyAuthorityChange();
        // §4.3.3 (interpretation A): a successful logout_all / terminate is
        // still a successful authenticated operation, so the calling-device
        // stamp advances per the specification letter — even though the
        // committed transaction revoked every session and bumped the token
        // version, which makes the new stamp practically ineffective
        // (compliant-but-inert, recorded for the owner).
        //
        // The stamp is a post-commit monotonic conditional update rather
        // than an in-transaction write: the established CAS race
        // choreography parks a request at beforeCompareAndCommit while
        // holding its initial row locks, so an in-transaction device-row
        // write would either starve the second participant behind a
        // FOR UPDATE taken up front, or deadlock on a FOR SHARE → write
        // upgrade between two same-device requests. §4.3.3 requires the
        // advance to be atomic and monotonic ("serialized or a monotonic
        // conditional update so that an older transaction cannot move the
        // timestamp backward"), which a single post-commit GREATEST
        // statement satisfies; it runs only after the operation committed,
        // so failures still never advance the timer. The residual gap is a
        // crash window between COMMIT and this statement that would lose
        // the stamp — a fail-safe direction for teardown endpoints whose
        // stamp is inert anyway.
        await client.query(`
            UPDATE device_registrations
            SET last_authenticated_at = GREATEST(last_authenticated_at, clock_timestamp())
            WHERE account_id = $1 AND device_id = $2
        `, [accountId, deviceId]);
        return {
            accepted: true,
            httpStatus: 200,
            responseBody: {
                ...(terminateAccount ? { account_state: updated.rows[0].account_state } : {}),
                token_version: String(updated.rows[0].token_version),
            },
        };
    } catch (error) {
        await rollback(client).catch(() => {});
        throw error;
    } finally {
        client.release();
    }
}

export function logoutAllAccountSessions(options) {
    return transitionAccountSessions({ ...options, terminateAccount: false });
}

export function terminateAccount(options) {
    return transitionAccountSessions({ ...options, terminateAccount: true });
}
