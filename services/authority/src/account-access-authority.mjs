const MAX_AUTHORITY_VERSION = 9223372036854775807n;
const TOTP_LOCK_DURATION_MS = 900000n;
const MIN_ACCOUNT_PASSWORD_BYTES = 8;
const BASE32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

import { createHash, createHmac, randomBytes, randomUUID } from "node:crypto";

import { hashAccountPassword, verifyAccountPassword,verifyPasswordStep } from "./password-verifier.mjs";
import { ownerSessionScopeClaim } from "./token-scopes.mjs";
import { issueAccessToken } from "./token-wire.mjs";
import { matchingTotpSteps } from "./totp-verifier.mjs";

function normalizeAuthorityVersion(value) {
    if (typeof value !== "bigint" || value < 1n || value > MAX_AUTHORITY_VERSION) {
        return null;
    }
    return value;
}

function genericRefusal() {
    return {
        accepted: false,
        genericRefusal: true,
        protectedBehaviorStarted: false,
    };
}

function versionRefusal(embedded, live) {
    if (embedded < live) {
        return {
            accepted: false,
            httpStatus: 403,
            errcode: "EC_TOKEN_OBSOLETE",
            protectedBehaviorStarted: false,
        };
    }
    return genericRefusal();
}

async function databaseNowMs(client) {
    const result = await client.query(`
        SELECT floor(extract(epoch FROM clock_timestamp()) * 1000)::bigint AS now_ms
    `);
    return BigInt(result.rows[0].now_ms);
}

async function rollback(client) {
    await client.query("ROLLBACK");
}

async function readLiveAccount(client, query, parameters) {
    try {
        return await client.query(query, parameters);
    } catch {
        await rollback(client).catch(() => {});
        return null;
    }
}

function isBoundedIdentifier(value) {
    return typeof value === "string"
        && value.length > 0
        && value === value.trim()
        && Buffer.byteLength(value, "utf8") <= 256
        && !/[\u0000-\u001f\u007f]/u.test(value);
}

function decodeDeviceEncryptionKey(value) {
    if (typeof value !== "string" || !/^[A-Za-z0-9_-]{43}$/.test(value)) {
        return null;
    }
    const decoded = Buffer.from(value, "base64url");
    return decoded.length === 32 && decoded.toString("base64url") === value
        ? decoded : null;
}

function encodeBase32(value) {
    let accumulator = 0;
    let bits = 0;
    let encoded = "";
    for (const byte of value) {
        accumulator = (accumulator << 8) | byte;
        bits += 8;
        while (bits >= 5) {
            bits -= 5;
            encoded += BASE32_ALPHABET[(accumulator >>> bits) & 0x1f];
        }
    }
    if (bits > 0) {
        encoded += BASE32_ALPHABET[(accumulator << (5 - bits)) & 0x1f];
    }
    return encoded;
}

function enrollmentRefusal(httpStatus = 401) {
    return {
        accepted: false,
        httpStatus,
        errcode: "EC_TOTP_ENROLLMENT_INVALID",
    };
}

// Allocate the same server-owned UUID for the browser's pending registration.
// This lookup grants no authority and creates no account or device rows.
export function allocateEnrollmentDevice(keyring, accountId, resumeKey, kid = keyring.active.kid) {
    if (!isBoundedIdentifier(accountId) || !decodeDeviceEncryptionKey(resumeKey)) return null;
    const key = [keyring.active, ...keyring.verifyOnly].find(candidate => candidate.kid === kid);
    if (!key) return null;
    const bytes = createHmac("sha256", key.secret)
        .update(JSON.stringify(["ecas-pending-device-v1", accountId, resumeKey])).digest().subarray(0, 16);
    bytes[6] = (bytes[6] & 15) | 64;
    bytes[8] = (bytes[8] & 63) | 128;
    const hex = bytes.toString("hex");
    return { device_id: [hex.slice(0, 8), hex.slice(8, 12), hex.slice(12, 16), hex.slice(16, 20), hex.slice(20)].join("-"), allocation_kid: kid };
}

export async function createAccountEnrollment({
    pool,
    accountId,
    password,
    deviceEncryptionKeyPublic,
    enrollmentResumeKey,
    allocatedDevice,
    requestedDeviceId,
}) {
    const deviceKey = decodeDeviceEncryptionKey(deviceEncryptionKeyPublic);
    const resumeKey = decodeDeviceEncryptionKey(enrollmentResumeKey);
    if (enrollmentResumeKey !== undefined && !resumeKey) {
        return { accepted: false, httpStatus: 400, errcode: "EC_INVALID_REQUEST" };
    }
    const resumeHash = resumeKey && createHash("sha256").update(resumeKey).digest();
    if (!isBoundedIdentifier(accountId)
        || typeof password !== "string"
        || Buffer.byteLength(password, "utf8") < MIN_ACCOUNT_PASSWORD_BYTES
        || Buffer.byteLength(password, "utf8") > 1024
        || deviceKey === null) {
        return {
            accepted: false,
            httpStatus: 400,
            errcode: "EC_INVALID_REQUEST",
        };
    }

    const existingAccount = await pool.query(
        "SELECT 1 FROM ecas_accounts WHERE account_id = $1",
        [accountId],
    );
    if (existingAccount.rowCount !== 0 && !resumeHash) {
        return {
            accepted: false,
            httpStatus: 409,
            errcode: "EC_ACCOUNT_ALREADY_EXISTS",
        };
    }

    const enrollmentId = randomUUID();
    const deviceId = allocatedDevice?.device_id ?? randomUUID();
    const totpSecret = randomBytes(20);
    const client = await pool.connect();
    try {
        await client.query("BEGIN");
        // Serialize opt-in first submissions and retries even before an account row exists.
        if (resumeHash) {
            await client.query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))", [accountId]);
            const existing = await client.query("SELECT 1 FROM ecas_accounts WHERE account_id=$1", [accountId]);
            if (existing.rowCount) {
                const { rows: [pending] } = await client.query(`
                    SELECT c.enrollment_device_id, c.secret, c.enrollment_id, p.password_hash,
                           d.device_encryption_key_public, c.enrollment_expires_at <= clock_timestamp() AS expired
                    FROM ecas_totp_credentials c JOIN ecas_accounts a USING (account_id)
                    JOIN ecas_account_passwords p USING (account_id)
                    JOIN device_registrations d ON d.account_id=c.account_id AND d.device_id=c.enrollment_device_id
                    WHERE c.account_id=$1 AND c.enrollment_resume_hash=$2 AND c.enrollment_state='pending'
                      AND a.account_state='active' AND d.state='active'
                      AND (c.enrollment_locked_until IS NULL OR c.enrollment_locked_until <= clock_timestamp())
                    FOR UPDATE OF c,a,d,p`, [accountId, resumeHash]);
                if (!pending || !pending.device_encryption_key_public.equals(deviceKey)
                    || (requestedDeviceId !== undefined && requestedDeviceId !== pending.enrollment_device_id)
                    || !await verifyAccountPassword(pending.password_hash, password)) {
                    await rollback(client);
                    return { accepted: false, httpStatus: 409, errcode: "EC_ACCOUNT_ALREADY_EXISTS" };
                }
                if (pending.expired) {
                    // Invalidate the earlier confirmation challenge before returning a replacement.
                    await client.query(`UPDATE ecas_totp_credentials SET secret=$2, enrollment_id=$3,
                        enrollment_created_at=clock_timestamp(), enrollment_expires_at=clock_timestamp()+interval '15 minutes'
                        WHERE account_id=$1`, [accountId, totpSecret, enrollmentId]);
                    pending.secret = totpSecret;
                    pending.enrollment_id = enrollmentId;
                }
                await client.query("COMMIT");
                return { accepted: true, httpStatus: 200, accountId, deviceId: pending.enrollment_device_id,
                    enrollmentId: pending.enrollment_id, totpSecretBase32: encodeBase32(pending.secret) };
            }
        }
        if (requestedDeviceId !== undefined && allocatedDevice?.device_id !== requestedDeviceId) {
            await rollback(client);
            return { accepted: false, httpStatus: 400, errcode: "EC_INVALID_REQUEST" };
        }
        const passwordHash = await hashAccountPassword(password, randomBytes(16));
        await client.query(`
            INSERT INTO ecas_accounts(account_id, account_state)
            VALUES ($1, 'active')
        `, [accountId]);
        await client.query(`
            INSERT INTO ecas_account_passwords(account_id, password_hash)
            VALUES ($1, $2)
        `, [accountId, passwordHash]);
        await client.query(`
            INSERT INTO device_registrations(
                account_id, device_id, device_encryption_key_public, state
            ) VALUES ($1, $2, $3, 'active')
        `, [accountId, deviceId, deviceKey]);
        await client.query(`
            INSERT INTO ecas_totp_credentials(
                account_id, secret, enrollment_state, enrollment_id, enrollment_device_id,
                enrollment_created_at, enrollment_expires_at, enrollment_resume_hash
            ) VALUES (
                $1, $2, 'pending', $3, $4,
                statement_timestamp(), statement_timestamp() + INTERVAL '15 minutes', $5
            )
        `, [accountId, totpSecret, enrollmentId, deviceId, resumeHash]);
        await client.query("COMMIT");
        return {
            accepted: true,
            httpStatus: 201,
            accountId,
            deviceId,
            enrollmentId,
            totpSecretBase32: encodeBase32(totpSecret),
        };
    } catch (error) {
        await rollback(client).catch(() => {});
        if (error?.code === "23505" && error.constraint === "ecas_accounts_pkey") {
            return {
                accepted: false,
                httpStatus: 409,
                errcode: "EC_ACCOUNT_ALREADY_EXISTS",
            };
        }
        if (error?.code === "23505") {
            return {
                accepted: false,
                httpStatus: 409,
                errcode: "EC_ACCOUNT_CREATE_CONFLICT",
            };
        }
        throw error;
    } finally {
        client.release();
    }
}

export async function confirmTotpEnrollment({ pool, enrollmentId, totpCode }) {
    if (typeof enrollmentId !== "string"
        || !/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/.test(enrollmentId)
        || typeof totpCode !== "string"
        || !/^\d{6}$/.test(totpCode)) {
        return enrollmentRefusal();
    }

    const client = await pool.connect();
    try {
        await client.query("BEGIN");
        const pendingResult = await client.query(`
            SELECT credential.account_id, credential.secret,
                   credential.enrollment_device_id AS device_id,
                   credential.enrollment_failure_count,
                   floor(extract(epoch FROM credential.enrollment_locked_until) * 1000)::bigint
                       AS enrollment_locked_until_ms,
                   floor(extract(epoch FROM credential.enrollment_expires_at) * 1000)::bigint
                       AS enrollment_expires_at_ms,
                   account.token_version
            FROM ecas_totp_credentials AS credential
            JOIN ecas_accounts AS account USING (account_id)
            JOIN device_registrations AS device
              ON device.account_id = credential.account_id
             AND device.device_id = credential.enrollment_device_id
            WHERE credential.enrollment_id = $1
              AND credential.enrollment_state = 'pending'
              AND account.account_state = 'active'
              AND device.state = 'active'
            FOR UPDATE OF credential, account, device
        `, [enrollmentId]);
        const pending = pendingResult.rows[0];
        if (!pending) {
            await rollback(client);
            return enrollmentRefusal();
        }

        const nowMs = await databaseNowMs(client);
        if (nowMs >= BigInt(pending.enrollment_expires_at_ms)) {
            await rollback(client);
            return enrollmentRefusal();
        }
        const lockedUntilMs = pending.enrollment_locked_until_ms === null
            ? null : BigInt(pending.enrollment_locked_until_ms);
        if (lockedUntilMs !== null && nowMs < lockedUntilMs) {
            await rollback(client);
            return enrollmentRefusal(429);
        }
        if (lockedUntilMs !== null) {
            await client.query(`
                UPDATE ecas_totp_credentials
                SET enrollment_failure_count = 0,
                    enrollment_locked_until = NULL
                WHERE account_id = $1
            `, [pending.account_id]);
            pending.enrollment_failure_count = 0;
        }
        const matchingSteps = matchingTotpSteps({
            code: totpCode,
            secret: pending.secret,
            databaseNowMs: nowMs,
        });
        if (matchingSteps.length === 0) {
            await client.query(`
                UPDATE ecas_totp_credentials
                SET enrollment_failure_count = CASE
                        WHEN enrollment_failure_count >= 4 THEN 5
                        ELSE enrollment_failure_count + 1
                    END,
                    enrollment_locked_until = CASE
                        WHEN enrollment_failure_count >= 4
                            THEN clock_timestamp() + INTERVAL '15 minutes'
                        ELSE NULL
                    END
                WHERE account_id = $1
            `, [pending.account_id]);
            await client.query("COMMIT");
            return enrollmentRefusal();
        }

        const loginAttemptId = `enrollment-${randomUUID()}`;
        await client.query(`
            UPDATE ecas_totp_credentials
            SET enrollment_state = 'active',
                enrollment_resume_hash = NULL,
                enrollment_id = NULL,
                enrollment_device_id = NULL,
                enrollment_failure_count = 0,
                enrollment_locked_until = NULL,
                enrollment_created_at = NULL,
                enrollment_expires_at = NULL,
                confirmed_at = clock_timestamp()
            WHERE account_id = $1
        `, [pending.account_id]);
        await client.query(`
            INSERT INTO ecas_password_step_attempts(
                login_attempt_id, account_id, device_id, token_version
            ) VALUES ($1, $2, $3, $4)
        `, [loginAttemptId, pending.account_id, pending.device_id, pending.token_version]);
        await client.query("COMMIT");
        return {
            accepted: true,
            httpStatus: 200,
            accountId: pending.account_id,
            deviceId: pending.device_id,
            loginAttemptId,
            tokenVersion: String(pending.token_version),
        };
    } catch (error) {
        await rollback(client).catch(() => {});
        throw error;
    } finally {
        client.release();
    }
}

/**
 * Begin the user-facing password step of login.  The browser receives only a
 * short-lived attempt handle; bearer access is issued by the existing final
 * TOTP endpoint after the second factor succeeds.
 */
export async function beginPasswordLogin({ pool, accountId, password, deviceId }) {
    if (!isBoundedIdentifier(accountId) || typeof password !== "string" || password.length === 0) {
        return { accepted: false, httpStatus: 401, errcode: "EC_AUTHENTICATION_FAILED" };
    }
    const account = await pool.query(`
        SELECT account.account_id, account.token_version, account.account_state,
               device.device_id, password.password_hash
        FROM ecas_accounts AS account
        JOIN ecas_account_passwords AS password USING (account_id)
        JOIN device_registrations AS device USING (account_id)
        WHERE account.account_id = $1
          AND account.account_state = 'active'
          AND device.state = 'active'
          AND ($2::text IS NULL OR device.device_id = $2)
        ORDER BY device.registered_at ASC
        LIMIT 1
    `, [accountId, typeof deviceId === "string" ? deviceId : null]);
    const row = account.rows[0];
    const verified = row ? await verifyPasswordStep(pool,accountId,row.password_hash,password) : false;
    if (!row || !verified) {
        return { accepted: false, httpStatus: 401, errcode: "EC_AUTHENTICATION_FAILED" };
    }
    const credential = await pool.query(`
        SELECT 1 FROM ecas_totp_credentials
        WHERE account_id = $1 AND enrollment_state = 'active'
    `, [accountId]);
    if (credential.rowCount !== 1) {
        return { accepted: false, httpStatus: 401, errcode: "EC_AUTHENTICATION_FAILED" };
    }
    const loginAttemptId = `login-${randomUUID()}`;
    await pool.query(`
        INSERT INTO ecas_password_step_attempts(login_attempt_id, account_id, device_id, token_version)
        VALUES ($1, $2, $3, $4)
    `, [loginAttemptId, row.account_id, row.device_id, row.token_version]);
    return {
        accepted: true,
        httpStatus: 200,
        accountId: row.account_id,
        deviceId: row.device_id,
        loginAttemptId,
        tokenVersion: String(row.token_version),
    };
}

// Ops-only cutover validation seam. This creates no account, credential, or
// user-reachable login/enrollment capability; it only prepares one attempt for
// the already-supported final-TOTP flow when all authority rows already exist.
export async function createCutoverPasswordStepAttempt({ pool, accountId, deviceId }) {
    if (typeof accountId !== "string" || accountId.length === 0) {
        throw new TypeError("accountId must be a non-empty string");
    }
    if (typeof deviceId !== "string" || deviceId.length === 0) {
        throw new TypeError("deviceId must be a non-empty string");
    }

    const client = await pool.connect();
    try {
        await client.query("BEGIN");
        const prerequisite = await client.query(`
            SELECT account.token_version
            FROM ecas_accounts AS account
            JOIN device_registrations AS device
              ON device.account_id = account.account_id
             AND device.device_id = $2
            JOIN ecas_totp_credentials AS credential
              ON credential.account_id = account.account_id
            WHERE account.account_id = $1
              AND account.account_state = 'active'
              AND device.state = 'active'
              AND credential.enrollment_state = 'active'
            FOR SHARE OF account, device, credential
        `, [accountId, deviceId]);
        const tokenVersion = prerequisite.rows[0]?.token_version;
        if (tokenVersion === undefined) {
            await rollback(client);
            return {
                created: false,
                reason: "cutover-prerequisite-unavailable",
            };
        }

        const loginAttemptId = `cutover-${randomUUID()}`;
        const inserted = await client.query(`
            INSERT INTO ecas_password_step_attempts(
                login_attempt_id, account_id, device_id, token_version
            )
            VALUES ($1, $2, $3, $4)
            RETURNING token_version
        `, [loginAttemptId, accountId, deviceId, tokenVersion]);
        if (inserted.rowCount !== 1) {
            throw new Error("cutover attempt was not created");
        }
        await client.query("COMMIT");
        return {
            created: true,
            purpose: "issuer-keyring-cutover-validation",
            login_attempt_id: loginAttemptId,
            account_id: accountId,
            device_id: deviceId,
            token_version: String(inserted.rows[0].token_version),
        };
    } catch (error) {
        await rollback(client).catch(() => {});
        throw error;
    } finally {
        client.release();
    }
}

export async function changeIdleWindow({
    pool,
    accountId,
    deviceId,
    embeddedAuthorityVersion,
    requestedDays,
    currentPassword,
    onPasswordVerificationStart,
}) {
    if (!Number.isInteger(requestedDays) || requestedDays < 1 || requestedDays > 30) {
        return {
            accepted: false,
            httpStatus: 400,
            errcode: "EC_IDLE_TIMEOUT_RANGE",
            error: "device_idle_timeout_days must be an integer from 1 through 30",
        };
    }
    const embedded = normalizeAuthorityVersion(embeddedAuthorityVersion);
    if (embedded === null) {
        return {
            accepted: false,
            httpStatus: 401,
            errcode: "EC_TOKEN_VERSION_INVALID",
            protectedBehaviorStarted: false,
        };
    }

    const client = await pool.connect();
    try {
        await client.query("BEGIN");
        const accountResult = await readLiveAccount(client, `
            SELECT account_state, token_version, device_idle_timeout_days
            FROM ecas_accounts
            WHERE account_id = $1
            FOR UPDATE
        `, [accountId]);
        if (accountResult === null) {
            return genericRefusal();
        }
        const account = accountResult.rows[0];
        if (!account || account.account_state !== "active") {
            await rollback(client);
            return genericRefusal();
        }
        const live = normalizeAuthorityVersion(BigInt(account.token_version));
        if (live === null) {
            await rollback(client);
            return genericRefusal();
        }
        if (embedded !== live) {
            await rollback(client);
            return versionRefusal(embedded, live);
        }

        const currentDays = Number(account.device_idle_timeout_days);
        const isRaise = requestedDays > currentDays;
        if (isRaise) {
            const passwordResult = await client.query(`
                SELECT password_hash
                FROM ecas_account_passwords
                WHERE account_id = $1
            `, [accountId]);
            await onPasswordVerificationStart?.();
            const verified = typeof currentPassword === "string"
                && currentPassword.length > 0
                && await verifyAccountPassword(passwordResult.rows[0]?.password_hash, currentPassword);
            if (!verified) {
                await rollback(client);
                return {
                    accepted: false,
                    httpStatus: 403,
                    errcode: "EC_LAYER1_PASSWORD_REAUTH_REQUIRED",
                    committedDays: currentDays,
                };
            }
        }

        const device = await client.query(`
            SELECT state
            FROM device_registrations
            WHERE account_id = $1 AND device_id = $2
            FOR UPDATE
        `, [accountId, deviceId]);
        if (device.rows[0]?.state !== "active") {
            await rollback(client);
            return genericRefusal();
        }
        await client.query(`
            UPDATE ecas_accounts
            SET device_idle_timeout_days = $2
            WHERE account_id = $1
        `, [accountId, requestedDays]);
        await client.query(`
            UPDATE device_registrations
            SET last_authenticated_at = GREATEST(last_authenticated_at, clock_timestamp())
            WHERE account_id = $1 AND device_id = $2
        `, [accountId, deviceId]);
        await client.query("COMMIT");
        return {
            accepted: true,
            httpStatus: 200,
            committedDays: requestedDays,
            currentPasswordEvaluated: isRaise,
        };
    } catch (error) {
        await rollback(client).catch(() => {});
        throw error;
    } finally {
        client.release();
    }
}

export async function admitAccessRequest({
    pool,
    accountId,
    deviceId,
    embeddedAuthorityVersion,
    materializeProtectedResponse,
}) {
    const embedded = normalizeAuthorityVersion(embeddedAuthorityVersion);
    if (embedded === null) {
        return {
            accepted: false,
            httpStatus: 401,
            errcode: "EC_TOKEN_VERSION_INVALID",
            protectedBehaviorStarted: false,
        };
    }

    const client = await pool.connect();
    try {
        await client.query("BEGIN");
        const accountResult = await readLiveAccount(client, `
            SELECT account_state, token_version, device_idle_timeout_days
            FROM ecas_accounts
            WHERE account_id = $1
            FOR SHARE
        `, [accountId]);
        if (accountResult === null) {
            return genericRefusal();
        }
        const account = accountResult.rows[0];
        if (!account || account.account_state !== "active") {
            await rollback(client);
            return genericRefusal();
        }
        const live = normalizeAuthorityVersion(BigInt(account.token_version));
        if (live === null) {
            await rollback(client);
            return genericRefusal();
        }
        if (embedded !== live) {
            await rollback(client);
            return versionRefusal(embedded, live);
        }

        const deviceResult = await client.query(`
            SELECT state, last_authenticated_at,
                   clock_timestamp() >= last_authenticated_at
                       + (device_idle_timeout_days::text || ' days')::interval AS idle_expired
            FROM device_registrations
            JOIN ecas_accounts USING (account_id)
            WHERE account_id = $1 AND device_id = $2
            FOR UPDATE OF device_registrations
        `, [accountId, deviceId]);
        const device = deviceResult.rows[0];
        if (!device || device.state !== "active") {
            await rollback(client);
            return genericRefusal();
        }
        if (device.idle_expired) {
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
                protectedBehaviorStarted: false,
            };
        }

        const protectedResponse = await materializeProtectedResponse();
        await client.query(`
            UPDATE device_registrations
            SET last_authenticated_at = GREATEST(last_authenticated_at, clock_timestamp())
            WHERE account_id = $1 AND device_id = $2
        `, [accountId, deviceId]);
        await client.query("COMMIT");
        return {
            accepted: true,
            httpStatus: 200,
            protectedBehaviorStarted: true,
            protectedResponseBoundToTransaction: true,
            protectedResponse,
        };
    } catch (error) {
        await rollback(client).catch(() => {});
        throw error;
    } finally {
        client.release();
    }
}

export async function submitFinalTotp({
    pool,
    accountId,
    loginAttemptId,
    passwordStepVersion,
    totpCode,
    totpSecret,
    onIssuanceInserted,
    onTotpEvaluationStart,
}) {
    const passwordVersion = normalizeAuthorityVersion(passwordStepVersion);
    if (passwordVersion === null) {
        return {
            accepted: false,
            restartAt: "password-step",
            invalidInput: true,
            issuanceCreated: false,
            credentialBytes: null,
        };
    }

    const client = await pool.connect();
    try {
        await client.query("BEGIN");
        const accountResult = await client.query(`
            SELECT account_state, token_version, totp_failure_count,
                   totp_locked_until_ms, totp_last_accepted_step
            FROM ecas_accounts
            WHERE account_id = $1
            FOR UPDATE
        `, [accountId]);
        const account = accountResult.rows[0];
        const live = account ? normalizeAuthorityVersion(BigInt(account.token_version)) : null;
        if (!account || account.account_state !== "active" || live === null || passwordVersion !== live) {
            await rollback(client);
            return {
                accepted: false,
                restartAt: "password-step",
                issuanceCreated: false,
                credentialBytes: null,
            };
        }

        const nowMs = await databaseNowMs(client);
        const lockedUntilMs = account.totp_locked_until_ms === null
            ? null
            : BigInt(account.totp_locked_until_ms);
        if (lockedUntilMs !== null && nowMs < lockedUntilMs) {
            await rollback(client);
            return {
                accepted: false,
                codeEvaluated: false,
                issuanceCreated: false,
                credentialBytes: null,
            };
        }

        const expiredLock = lockedUntilMs !== null && nowMs >= lockedUntilMs;
        const failureCount = expiredLock ? 0 : Number(account.totp_failure_count);
        onTotpEvaluationStart?.();
        const matchingSteps = matchingTotpSteps({
            code: totpCode,
            secret: totpSecret,
            databaseNowMs: nowMs,
        });
        const selectedStep = matchingSteps.length === 0
            ? null
            : matchingSteps.reduce((maximum, step) => step > maximum ? step : maximum);
        const previousStep = account.totp_last_accepted_step === null
            ? null
            : BigInt(account.totp_last_accepted_step);

        if (selectedStep === null || (previousStep !== null && selectedStep <= previousStep)) {
            const nextFailureCount = failureCount === 4 ? 0 : failureCount + 1;
            const nextLockedUntilMs = failureCount === 4 ? nowMs + TOTP_LOCK_DURATION_MS : null;
            await client.query(`
                UPDATE ecas_accounts
                SET totp_failure_count = $2,
                    totp_locked_until_ms = $3
                WHERE account_id = $1
            `, [accountId, nextFailureCount, nextLockedUntilMs]);
            await client.query("COMMIT");
            return {
                accepted: false,
                codeEvaluated: true,
                failureCount: nextFailureCount,
                lockedUntilMs: nextLockedUntilMs,
                issuanceCreated: false,
                credentialBytes: null,
            };
        }

        await client.query(`
            UPDATE ecas_accounts
            SET totp_failure_count = 0,
                totp_locked_until_ms = NULL,
                totp_last_accepted_step = $2
            WHERE account_id = $1
        `, [accountId, selectedStep]);
        const issuanceInsert = await client.query(`
            INSERT INTO account_access_issuances(account_id, login_attempt_id, token_version)
            VALUES ($1, $2, $3)
            ON CONFLICT (account_id, login_attempt_id, token_version) DO NOTHING
        `, [accountId, loginAttemptId, live]);
        const issuanceCreated = issuanceInsert.rowCount === 1;
        await onIssuanceInserted?.();
        await client.query("COMMIT");
        return {
            accepted: true,
            selectedStep,
            failureCount: 0,
            lastAcceptedStep: selectedStep,
            issuanceCreated,
            issuanceState: issuanceCreated ? "private-committed" : "already-existed",
            issuanceVisibleBeforeCommit: false,
            credentialBytes: null,
        };
    } catch (error) {
        await rollback(client).catch(() => {});
        throw error;
    } finally {
        client.release();
    }
}

function collectionRestart(includeMaterializationFlag = false) {
    const result = {
        accepted: false,
        httpStatus: 401,
        errcode: "EC_LOGIN_RESTART_REQUIRED",
        credentialBytes: null,
    };
    if (includeMaterializationFlag) {
        result.credentialMaterialized = false;
    }
    return result;
}

export async function collectIssuedAccess({
    pool,
    accountId,
    deviceId,
    loginAttemptId,
    passwordStepVersion,
    issuerKeyring,
    consumePasswordStepAttempt = false,
}) {
    const passwordVersion = normalizeAuthorityVersion(passwordStepVersion);
    if (passwordVersion === null) {
        return collectionRestart();
    }

    const client = await pool.connect();
    try {
        await client.query("BEGIN");
        const accountResult = await client.query(`
            SELECT account_state, token_version
            FROM ecas_accounts
            WHERE account_id = $1
            FOR UPDATE
        `, [accountId]);
        const account = accountResult.rows[0];
        const live = account ? normalizeAuthorityVersion(BigInt(account.token_version)) : null;
        if (!account || account.account_state !== "active" || live === null || live !== passwordVersion) {
            await rollback(client);
            return collectionRestart();
        }

        const issuanceResult = await client.query(`
            SELECT materialized_at
            FROM account_access_issuances
            WHERE account_id = $1 AND login_attempt_id = $2 AND token_version = $3
            FOR UPDATE
        `, [accountId, loginAttemptId, live]);
        if (!issuanceResult.rows[0] || issuanceResult.rows[0].materialized_at !== null) {
            await rollback(client);
            return collectionRestart();
        }

        if (consumePasswordStepAttempt) {
            const consumedAttempt = await client.query(`
                UPDATE ecas_password_step_attempts
                SET consumed_at = clock_timestamp()
                WHERE login_attempt_id = $1
                  AND account_id = $2
                  AND device_id = $3
                  AND token_version = $4
                  AND consumed_at IS NULL
            `, [loginAttemptId, accountId, deviceId, live]);
            if (consumedAttempt.rowCount !== 1) {
                await rollback(client);
                return collectionRestart();
            }
        }

        await client.query(`
            UPDATE account_access_issuances
            SET materialized_at = clock_timestamp()
            WHERE account_id = $1 AND login_attempt_id = $2 AND token_version = $3
        `, [accountId, loginAttemptId, live]);
        // ECCP-74-R27-IDLE-AUTHORITY-001: a successful full Layer 1 login
        // (password step consumed + TOTP accepted + token materialized) sets
        // the device idle authority from database time. Without this stamp an
        // idle-expired device could never complete the password_totp
        // reauthentication the expiry response prescribes.
        const deviceStamp = await client.query(`
            UPDATE device_registrations
            SET last_authenticated_at = GREATEST(last_authenticated_at, clock_timestamp())
            WHERE account_id = $1 AND device_id = $2
        `, [accountId, deviceId]);
        if (deviceStamp.rowCount !== 1) {
            await rollback(client);
            return collectionRestart();
        }
        let accessToken;
        try {
            accessToken = issueAccessToken({
                accountId,
                deviceId,
                tokenVersion: live,
                issuerKeyring,
                expiresAtSeconds: Math.floor(Date.now() / 1000) + 3600,
                // Minimal viable v1: every account session receives the full
                // default user scope list (see token-scopes.mjs).
                scope: await ownerSessionScopeClaim(client),
            });
        } catch {
            await rollback(client);
            return collectionRestart(true);
        }
        await client.query("COMMIT");
        return {
            accepted: true,
            httpStatus: 200,
            credentialMaterialized: true,
            credentialBytes: null,
            accessToken,
        };
    } catch (error) {
        await rollback(client).catch(() => {});
        throw error;
    } finally {
        client.release();
    }
}
