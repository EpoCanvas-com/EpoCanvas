import { notifyAuthorityChange } from "./authority-change-events.mjs";

const MAX_AUTHORITY_VERSION = 9223372036854775807n;

function normalizeAuthorityVersion(value) {
    if (typeof value !== "bigint" || value < 1n || value > MAX_AUTHORITY_VERSION) {
        return null;
    }
    return value;
}

function validIdentifier(value) {
    return typeof value === "string"
        && value.length > 0
        && value.length <= 512
        && !/[\u0000-\u001f\u007f]/u.test(value);
}

async function rollback(client) {
    await client.query("ROLLBACK");
}

function refusal(httpStatus, errcode, extras = {}) {
    return { accepted: false, httpStatus, errcode, ...extras };
}

const MAXIMUM_RETRIES = 3;

export async function revokeEposyncDevice({
    pool,
    accountId,
    initiatorDeviceId,
    embeddedAuthorityVersion,
    requestId,
    targetDeviceId,
    beforeCompareAndCommit = async () => {},
}) {
    const embedded = normalizeAuthorityVersion(embeddedAuthorityVersion);
    if (embedded === null) {
        return refusal(401, "EC_TOKEN_VERSION_INVALID");
    }
    if (!validIdentifier(requestId) || !validIdentifier(targetDeviceId)) {
        return refusal(400, "EC_INVALID_REQUEST");
    }
    if (initiatorDeviceId === targetDeviceId) {
        return refusal(400, "EC_DEVICE_TARGET_INVALID");
    }

    const client = await pool.connect();
    try {
        for (let retryCount = 0; retryCount <= MAXIMUM_RETRIES; retryCount += 1) {
            let transactionOpen = false;
            try {
                await client.query("BEGIN");
                transactionOpen = true;
                const authorityResult = await client.query(`
                    SELECT account.account_state,
                           account.token_version,
                           initiator.state AS initiator_state,
                           clock_timestamp() >= initiator.last_authenticated_at
                               + (account.device_idle_timeout_days::text || ' days')::interval
                               AS initiator_idle_expired,
                           target.device_id AS target_device_id,
                           target.state AS target_state,
                           target.revocation_epoch AS target_revocation_epoch,
                           target.xmin::text AS target_row_version
                    FROM ecas_accounts AS account
                    JOIN device_registrations AS initiator
                      ON initiator.account_id = account.account_id
                     AND initiator.device_id = $2
                    LEFT JOIN device_registrations AS target
                      ON target.account_id = account.account_id
                     AND target.device_id = $3
                    WHERE account.account_id = $1
                    FOR SHARE OF account FOR UPDATE OF initiator
                `, [accountId, initiatorDeviceId, targetDeviceId]);
                const authority = authorityResult.rows[0];
                if (!authority || authority.account_state !== "active") {
                    await rollback(client);
                    transactionOpen = false;
                    return refusal(401, "EC_ACCOUNT_STATE_INVALID");
                }
                const live = normalizeAuthorityVersion(BigInt(authority.token_version));
                if (live === null) {
                    await rollback(client);
                    transactionOpen = false;
                    return refusal(401, "EC_ACCOUNT_STATE_INVALID");
                }
                if (embedded !== live) {
                    await rollback(client);
                    transactionOpen = false;
                    return embedded < live
                        ? refusal(403, "EC_TOKEN_OBSOLETE")
                        : refusal(401, "EC_TOKEN_VERSION_MISMATCH");
                }
                if (authority.initiator_state === "revoked") {
                    await rollback(client);
                    transactionOpen = false;
                    return refusal(401, "EC_DEVICE_REVOKED");
                }
                if (authority.initiator_state !== "active") {
                    await rollback(client);
                    transactionOpen = false;
                    return refusal(401, "EC_DEVICE_BINDING_INVALID");
                }
                // §4.3.3 (owner ruling 2026-09-25): teardown endpoints evaluate
                // the same idle_deadline refusal branch as every other
                // authenticated endpoint — an idle-expired device may not
                // execute a revocation. The sessions bound to the calling
                // account/device revoke inside the committed transaction
                // (same pattern as eposync-prekey.mjs / admitAccessRequest);
                // the stamp does not advance, and the stored-replay lookup
                // below is never reached.
                if (authority.initiator_idle_expired) {
                    await client.query(`
                        UPDATE ecas_access_sessions
                        SET state = 'revoked', revoked_at = clock_timestamp()
                        WHERE account_id = $1 AND device_id = $2 AND state = 'active'
                    `, [accountId, initiatorDeviceId]);
                    await client.query("COMMIT");
                    transactionOpen = false;
                    return refusal(401, "EC_DEVICE_IDLE_EXPIRED", { reauthentication: "password_totp" });
                }

                const replayResult = await client.query(`
                    SELECT account_id, initiator_device_id, target_device_id,
                           token_version, token_version_retry_count
                    FROM ecas_revocation_requests
                    WHERE request_id = $1
                    FOR SHARE
                `, [requestId]);
                const replay = replayResult.rows[0];
                if (replay) {
                    if (replay.account_id !== accountId
                        || replay.initiator_device_id !== initiatorDeviceId
                        || replay.target_device_id !== targetDeviceId) {
                        await rollback(client);
                        transactionOpen = false;
                        return refusal(409, "EC_IDEMPOTENCY_KEY_REUSED");
                    }
                    // §4.3.3 (interpretation A): an idempotent replay of a
                    // committed revocation is itself a successful
                    // authenticated operation, so the initiator idle
                    // authority advances even though the revocation is not
                    // re-applied. GREATEST keeps concurrent advances
                    // monotonic.
                    await client.query(`
                        UPDATE device_registrations
                        SET last_authenticated_at = GREATEST(last_authenticated_at, clock_timestamp())
                        WHERE account_id = $1 AND device_id = $2
                    `, [accountId, initiatorDeviceId]);
                    await client.query("COMMIT");
                    transactionOpen = false;
                    return {
                        accepted: true,
                        committedDeviceRevocation: false,
                        httpStatus: 200,
                        responseBody: {
                            device_id: replay.target_device_id,
                            token_version: String(replay.token_version),
                            token_version_retry_count: Number(replay.token_version_retry_count),
                        },
                    };
                }
                if (authority.target_device_id === null) {
                    await rollback(client);
                    transactionOpen = false;
                    return refusal(404, "EC_DEVICE_NOT_FOUND");
                }
                if (authority.target_state !== "active") {
                    await rollback(client);
                    transactionOpen = false;
                    return refusal(409, "EC_DEVICE_REVOKED_STATE_INVALID");
                }

                await beforeCompareAndCommit(retryCount);
                const updated = await client.query(`
                    UPDATE device_registrations
                    SET state = 'revoked',
                        revoked_at = clock_timestamp(),
                        revocation_epoch = revocation_epoch + 1
                    WHERE account_id = $1
                      AND device_id = $2
                      AND state = 'active'
                      AND revocation_epoch = $3
                      AND xmin::text = $4
                    RETURNING revocation_epoch,
                              floor(extract(epoch FROM revoked_at) * 1000)::bigint AS revoked_at_ms
                `, [
                    accountId,
                    targetDeviceId,
                    authority.target_revocation_epoch,
                    authority.target_row_version,
                ]);
                if (updated.rowCount !== 1) {
                    await rollback(client);
                    transactionOpen = false;
                    if (retryCount === MAXIMUM_RETRIES) {
                        return {
                            accepted: false,
                            httpStatus: 409,
                            errcode: "EC_TOKEN_VERSION_RACE",
                            errorBody: {
                                errcode: "EC_TOKEN_VERSION_RACE",
                                token_version_retry_count: retryCount,
                            },
                        };
                    }
                    continue;
                }
                await client.query(`
                    INSERT INTO ecas_device_revocations(
                        account_id, device_id, token_version, revoked_at_ms
                    ) VALUES ($1, $2, $3, $4)
                `, [accountId, targetDeviceId, live, updated.rows[0].revoked_at_ms]);
                await client.query(`
                    INSERT INTO ecas_revocation_requests(
                        request_id, account_id, initiator_device_id, target_device_id,
                        token_version, token_version_retry_count, committed_at_ms
                    ) VALUES (
                        $1, $2, $3, $4, $5, $6,
                        floor(extract(epoch FROM clock_timestamp()) * 1000)::bigint
                    )
                `, [requestId, accountId, initiatorDeviceId, targetDeviceId, live, retryCount]);
                // §4.3.3 (interpretation A): a committed revocation is a
                // successful authenticated operation by the initiator, so the
                // initiator idle authority advances (the revoked target's own
                // stamp is deliberately untouched). GREATEST keeps concurrent
                // advances monotonic.
                await client.query(`
                    UPDATE device_registrations
                    SET last_authenticated_at = GREATEST(last_authenticated_at, clock_timestamp())
                    WHERE account_id = $1 AND device_id = $2
                `, [accountId, initiatorDeviceId]);
                await client.query("COMMIT");
                transactionOpen = false;
                notifyAuthorityChange();
                return {
                    accepted: true,
                    committedDeviceRevocation: true,
                    httpStatus: 200,
                    responseBody: {
                        device_id: targetDeviceId,
                        token_version: live.toString(),
                        token_version_retry_count: retryCount,
                    },
                };
            } catch (error) {
                if (transactionOpen) {
                    await rollback(client).catch(() => {});
                }
                throw error;
            }
        }
        throw new Error("revocation retry loop exited without a result");
    } finally {
        client.release();
    }
}
