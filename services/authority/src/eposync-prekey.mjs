import { createPublicKey, randomBytes, verify } from "node:crypto";

const MAX_AUTHORITY_VERSION = 9_223_372_036_854_775_807n;
const MAX_UINT32 = 4_294_967_295;
const MAX_ASSIGNABLE_OPK_ID = MAX_UINT32 - 1;
const MAX_UINT64 = 18_446_744_073_709_551_615n;
const STANDARD_SPK_MAX_VALIDITY_MS = 777_600_000n;
const ELEVATED_SPK_MAX_VALIDITY_MS = 432_000_000n;
const MAX_OPK_BATCH = 100;
const SPK_TAG = Buffer.from("ECCP-SPK-v1", "utf8");
const ED25519_SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");
const uploadFields = new Set([
    "descriptor_version",
    "device_id",
    "identity_key",
    "spk_public",
    "spk_signature",
    "spk_id",
    "not_before_ms",
    "not_after_ms",
    "opk_batch",
]);
const opkFields = new Set(["opk_id", "opk_public"]);
const claimQueryFields = new Set(["dps_id", "handshake_generation"]);

function isPlainObject(value) {
    if (value === null || typeof value !== "object" || Array.isArray(value)) {
        return false;
    }
    const prototype = Object.getPrototypeOf(value);
    return prototype === Object.prototype || prototype === null;
}

function hasExactFields(value, fields) {
    return Object.keys(value).length === fields.size
        && Object.keys(value).every((field) => fields.has(field))
        && [...fields].every((field) => Object.hasOwn(value, field));
}

function isCanonicalDeviceId(value) {
    return typeof value === "string" && /^[a-z0-9][a-z0-9-]{0,127}$/.test(value);
}

function decodeCanonicalBase64url(value, expectedLength) {
    if (typeof value !== "string" || !/^[A-Za-z0-9_-]+$/.test(value)) {
        return null;
    }
    const decoded = Buffer.from(value, "base64url");
    return decoded.length === expectedLength && decoded.toString("base64url") === value
        ? decoded : null;
}

function normalizeUint64(value) {
    let normalized;
    if (typeof value === "number" && Number.isSafeInteger(value)) {
        normalized = BigInt(value);
    } else if (typeof value === "string" && /^(0|[1-9][0-9]*)$/.test(value)) {
        normalized = BigInt(value);
    } else {
        return null;
    }
    return normalized >= 0n && normalized <= MAX_UINT64 ? normalized : null;
}

function isUint32(value) {
    return Number.isSafeInteger(value) && value >= 0 && value <= MAX_UINT32;
}

function isAssignableOpkId(value) {
    return Number.isSafeInteger(value) && value >= 0 && value <= MAX_ASSIGNABLE_OPK_ID;
}

function validationFailure(violation) {
    return { accepted: false, violation };
}

function validateUploadRequest(body) {
    if (!isPlainObject(body)) {
        return validationFailure("invalid_request_shape");
    }
    if (!hasExactFields(body, uploadFields)) {
        return validationFailure("unknown_field");
    }
    if (body.descriptor_version !== 1) {
        return validationFailure("unsupported_descriptor_version");
    }
    if (!isCanonicalDeviceId(body.device_id)) {
        return validationFailure("invalid_device_id");
    }
    const identityKey = decodeCanonicalBase64url(body.identity_key, 32);
    const spkPublic = decodeCanonicalBase64url(body.spk_public, 32);
    const spkSignature = decodeCanonicalBase64url(body.spk_signature, 64);
    if (identityKey === null || spkPublic === null || spkSignature === null) {
        return validationFailure("invalid_fixture_reference");
    }
    if (!isUint32(body.spk_id)) {
        return validationFailure("invalid_spk_id");
    }
    const notBeforeMs = normalizeUint64(body.not_before_ms);
    const notAfterMs = normalizeUint64(body.not_after_ms);
    if (notBeforeMs === null || notAfterMs === null || notAfterMs <= notBeforeMs) {
        return validationFailure("invalid_spk_validity");
    }
    if (!Array.isArray(body.opk_batch) || body.opk_batch.length > MAX_OPK_BATCH) {
        return validationFailure("invalid_opk_batch");
    }

    const opkIds = new Set();
    const opks = [];
    for (const opk of body.opk_batch) {
        if (!isPlainObject(opk) || !hasExactFields(opk, opkFields)) {
            return validationFailure("invalid_opk_shape");
        }
        if (!isAssignableOpkId(opk.opk_id)) {
            return validationFailure("invalid_opk_id");
        }
        const opkPublic = decodeCanonicalBase64url(opk.opk_public, 32);
        if (opkPublic === null) {
            return validationFailure("invalid_opk_shape");
        }
        if (opkIds.has(opk.opk_id)) {
            return validationFailure("duplicate_opk_id");
        }
        opkIds.add(opk.opk_id);
        opks.push({ opkId: BigInt(opk.opk_id), opkPublic });
    }

    return {
        accepted: true,
        value: {
            deviceId: body.device_id,
            identityKey,
            spkId: body.spk_id,
            spkPublic,
            spkSignature,
            notBeforeMs,
            notAfterMs,
            opks,
        },
    };
}

function uint16(value) {
    const encoded = Buffer.alloc(2);
    encoded.writeUInt16BE(value);
    return encoded;
}

function uint32(value) {
    const encoded = Buffer.alloc(4);
    encoded.writeUInt32BE(value);
    return encoded;
}

function uint64(value) {
    const encoded = Buffer.alloc(8);
    encoded.writeBigUInt64BE(value);
    return encoded;
}

export function buildSignedPreKeyDescriptor({
    deviceId,
    spkId,
    notBeforeMs,
    notAfterMs,
    spkPublic,
}) {
    const deviceIdBytes = Buffer.from(deviceId, "utf8");
    return Buffer.concat([
        uint16(12),
        SPK_TAG,
        uint16(deviceIdBytes.length),
        deviceIdBytes,
        uint32(spkId),
        uint64(notBeforeMs),
        uint64(notAfterMs),
        spkPublic,
    ]);
}

function verifySignedPreKey(value) {
    try {
        const verificationKey = createPublicKey({
            key: Buffer.concat([ED25519_SPKI_PREFIX, value.identityKey]),
            format: "der",
            type: "spki",
        });
        return verify(
            null,
            buildSignedPreKeyDescriptor(value),
            verificationKey,
            value.spkSignature,
        );
    } catch {
        return false;
    }
}

function failure(httpStatus, errcode, violation, extraFields) {
    const responseBody = { errcode };
    if (violation !== undefined) {
        responseBody.violation = violation;
    }
    if (extraFields !== undefined) {
        Object.assign(responseBody, extraFields);
    }
    return { accepted: false, httpStatus, responseBody };
}

function invalidRequest(violation) {
    return failure(400, "EC_PREKEY_REQUEST_INVALID", violation);
}

function createUuidV7(timestampMs) {
    if (timestampMs < 0n || timestampMs > 0xffffffffffffn) {
        return null;
    }
    const bytes = randomBytes(16);
    let remaining = timestampMs;
    for (let index = 5; index >= 0; index -= 1) {
        bytes[index] = Number(remaining & 0xffn);
        remaining >>= 8n;
    }
    bytes[6] = (bytes[6] & 0x0f) | 0x70;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    const hex = bytes.toString("hex");
    return [
        hex.slice(0, 8),
        hex.slice(8, 12),
        hex.slice(12, 16),
        hex.slice(16, 20),
        hex.slice(20),
    ].join("-");
}

function validateClaimRequest({ responderDeviceId, queryEntries }) {
    if (!isCanonicalDeviceId(responderDeviceId)
        || !Array.isArray(queryEntries)
        || queryEntries.length !== claimQueryFields.size
        || !queryEntries.every(([field]) => claimQueryFields.has(field))
        || new Set(queryEntries.map(([field]) => field)).size !== claimQueryFields.size) {
        return validationFailure("invalid_request_shape");
    }
    const query = Object.fromEntries(queryEntries);
    const dpsId = decodeCanonicalBase64url(query.dps_id, 32);
    if (dpsId === null) {
        return validationFailure("invalid_dps_id");
    }
    const handshakeGeneration = normalizeUint64(query.handshake_generation);
    if (handshakeGeneration === null || handshakeGeneration === 0n) {
        return validationFailure("invalid_handshake_generation");
    }
    return {
        accepted: true,
        value: { responderDeviceId, dpsId, handshakeGeneration },
    };
}

function responseFromBundleJson(bundleJson) {
    const bundle = JSON.parse(bundleJson);
    const hasOpk = bundle.opk_id !== null;
    return {
        accepted: true,
        httpStatus: 200,
        responseBody: {
            accepted: true,
            bundle,
            bundle_json: bundleJson,
            dh_mode: hasOpk ? "four_dh" : "three_dh_fallback",
            prekey_pool_exhausted: !hasOpk,
            opk_consumed: hasOpk,
            dh_started: false,
            ratchet_started: false,
            cached_authority_accepted: false,
        },
    };
}

function responseFromIssue(issue) {
    if (Number(issue.result_http_status) === 200) {
        return responseFromBundleJson(issue.bundle_json);
    }
    return failure(Number(issue.result_http_status), issue.result_errcode, issue.result_violation);
}

// PREVIEW (ALPHA-1-B02-PREKEY-SERVER-20261024): §16.2 retains the prior SPK
// server-side for a 48h in-flight grace period after rotation.
export const SPK_GRACE_PERIOD_MS = 48n * 60n * 60n * 1000n;
const GOVERNANCE_PROFILES = new Set(["zero_audit", "lightweight_batch", "full_compliance"]);
// §12.3 PREKEY_POOL_EXHAUSTED: zero_audit MUST NOT persist any alternate
// audit record; only the other profiles get the service-owned local record.
const EXHAUSTION_RECORD_PROFILES = new Set(["lightweight_batch", "full_compliance"]);
const UUID_V7_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;

/**
 * Decides whether a stored SPK may still back a bundle at `nowMs`.
 *
 * The descriptor `not_after_ms` bound is checked first and keeps the existing
 * inclusive endpoint (`nowMs > notAfterMs` expires). A superseded SPK is
 * retained on the half-open interval [supersededAtMs, supersededAtMs + 48h):
 * exactly 48:00:00 after supersession is already expired (owner-confirmed in
 * ALPHA-1-B02-FOLLOWUP-20261027).
 *
 * Args:
 *   isCurrent: Whether the SPK row is the device's current SPK.
 *   supersededAtMs: Supersession instant in ms (bigint), or null when current.
 *   notAfterMs: Descriptor `not_after_ms` (bigint).
 *   nowMs: Authoritative database time in ms (bigint).
 *
 * Returns:
 *   `{ retained: true, state }` or `{ retained: false, violation }`.
 *
 * Raises:
 *   TypeError: When any input has the wrong type or shape.
 */
export function evaluateSignedPreKeyRetention({ isCurrent, supersededAtMs, notAfterMs, nowMs }) {
    if (typeof isCurrent !== "boolean"
        || typeof notAfterMs !== "bigint"
        || typeof nowMs !== "bigint"
        || (isCurrent ? supersededAtMs !== null : typeof supersededAtMs !== "bigint")) {
        throw new TypeError("signed prekey retention inputs are invalid");
    }
    if (nowMs > notAfterMs) {
        return { retained: false, violation: "spk_descriptor_expired" };
    }
    if (isCurrent) {
        return { retained: true, state: "current" };
    }
    if (nowMs >= supersededAtMs + SPK_GRACE_PERIOD_MS) {
        return { retained: false, violation: "spk_grace_expired" };
    }
    return { retained: true, state: "superseded_in_grace" };
}

// PREVIEW (ALPHA-1-P2-3B-ROT-20261118): §16.2 "The server stops serving an
// SPK as current after seven days in standard posture or three days in
// elevated posture"; `not_after_ms` adds the 48h in-flight grace on top.
const SPK_ROTATION_INTERVAL_MS = new Map([
    ["standard", 7n * 24n * 60n * 60n * 1000n],
    ["elevated", 3n * 24n * 60n * 60n * 1000n],
]);

/**
 * Decides whether a current SPK may back a NEW bundle allocation at `nowMs`.
 *
 * The rotation deadline is `notBeforeMs` plus the posture-specific rotation
 * interval, on the half-open interval [notBeforeMs, deadline): exactly at the
 * deadline the SPK is no longer served as current. Already-issued bundles are
 * governed by `evaluateSignedPreKeyRetention` (descriptor `not_after_ms`).
 *
 * Args:
 *   notBeforeMs: Descriptor `not_before_ms` (bigint).
 *   nowMs: Authoritative database time in ms (bigint).
 *   securityPosture: Active posture, `standard` or `elevated`.
 *
 * Returns:
 *   `{ servable: true }` or `{ servable: false, violation }`.
 *
 * Raises:
 *   TypeError: When any input has the wrong type or the posture is unknown.
 */
export function evaluateSignedPreKeyServability({ notBeforeMs, nowMs, securityPosture }) {
    const rotationIntervalMs = SPK_ROTATION_INTERVAL_MS.get(securityPosture);
    if (rotationIntervalMs === undefined
        || typeof notBeforeMs !== "bigint"
        || typeof nowMs !== "bigint") {
        throw new TypeError("signed prekey servability inputs are invalid");
    }
    if (nowMs >= notBeforeMs + rotationIntervalMs) {
        return { servable: false, violation: "spk_rotation_overdue" };
    }
    return { servable: true };
}

async function bundleSignedPreKeyRetention(client, issue) {
    const result = await client.query(`
        SELECT is_current, spk_public, spk_signature,
               floor(extract(epoch FROM superseded_at) * 1000)::bigint AS superseded_at_ms,
               floor(extract(epoch FROM clock_timestamp()) * 1000)::bigint AS now_ms
        FROM x3dh_signed_prekeys
        WHERE account_id = $1 AND device_id = $2 AND spk_id = $3
        FOR SHARE
    `, [issue.responder_account_id, issue.responder_device_id, issue.spk_id]);
    const spk = result.rows[0];
    if (!spk
        || !Buffer.from(spk.spk_public).equals(Buffer.from(issue.spk_public))
        || !Buffer.from(spk.spk_signature).equals(Buffer.from(issue.spk_signature))) {
        return { retained: false, violation: "spk_retention_missing" };
    }
    return evaluateSignedPreKeyRetention({
        isCurrent: spk.is_current,
        supersededAtMs: spk.superseded_at_ms === null ? null : BigInt(spk.superseded_at_ms),
        notAfterMs: BigInt(issue.not_after_ms),
        nowMs: BigInt(spk.now_ms),
    });
}

function retentionFailureErrcode(violation) {
    return violation === "spk_grace_expired"
        ? "EC_X3DH_SPK_GRACE_EXPIRED"
        : "EC_X3DH_METADATA_MISSING";
}

/**
 * Server-side check that an issued bundle's SPK is still retained.
 *
 * Intended for in-flight handshake verification: a bundle whose SPK is current
 * or superseded within the 48h grace period is accepted; past grace, past the
 * descriptor `not_after_ms`, unknown, or never successfully issued bundles are
 * deterministically rejected. Uses database time; does not mutate state.
 *
 * Args:
 *   pool: PostgreSQL pool for the dedicated instance.
 *   bundleId: RFC 9562 UUIDv7 bundle identifier string.
 *
 * Returns:
 *   An `{ accepted, httpStatus, responseBody }` result.
 */
export async function verifyBundleSignedPreKeyRetention({ pool, bundleId }) {
    if (typeof bundleId !== "string" || !UUID_V7_PATTERN.test(bundleId)) {
        return failure(400, "EC_X3DH_INITIAL_MESSAGE_INVALID", "invalid_bundle_id");
    }
    const client = await pool.connect();
    try {
        await client.query("BEGIN");
        const issueResult = await client.query(`
            SELECT responder_account_id, responder_device_id, spk_id, spk_public,
                   spk_signature, not_after_ms, result_http_status
            FROM x3dh_bundle_issues
            WHERE bundle_id = $1
        `, [bundleId]);
        const issue = issueResult.rows[0];
        if (!issue || Number(issue.result_http_status) !== 200) {
            await rollback(client);
            return failure(404, "EC_X3DH_METADATA_MISSING", issue ? "bundle_not_issued" : "bundle_missing");
        }
        const retention = await bundleSignedPreKeyRetention(client, issue);
        await client.query("COMMIT");
        if (!retention.retained) {
            return failure(404, retentionFailureErrcode(retention.violation), retention.violation);
        }
        return {
            accepted: true,
            httpStatus: 200,
            responseBody: {
                accepted: true,
                bundle_id: bundleId,
                spk_id: Number(issue.spk_id),
                spk_state: retention.state,
            },
        };
    } catch (error) {
        await rollback(client).catch(() => {});
        throw error;
    } finally {
        client.release();
    }
}

async function rollback(client) {
    await client.query("ROLLBACK");
}

function sameSignedPreKey(row, value) {
    return Number(row.descriptor_version) === 1
        && BigInt(row.spk_id) === BigInt(value.spkId)
        && Buffer.from(row.spk_public).equals(value.spkPublic)
        && Buffer.from(row.spk_signature).equals(value.spkSignature)
        && BigInt(row.not_before_ms) === value.notBeforeMs
        && BigInt(row.not_after_ms) === value.notAfterMs;
}

async function insertOpks(client, accountId, deviceId, opks) {
    if (opks.length === 0) {
        return;
    }
    const parameters = [accountId, deviceId];
    const rows = opks.map(({ opkId, opkPublic }) => {
        parameters.push(opkId.toString(), opkPublic);
        return `($1, $2, $${parameters.length - 1}, $${parameters.length}, 'available')`;
    });
    await client.query(`
        INSERT INTO x3dh_opks(account_id, device_id, opk_id, opk_public, state)
        VALUES ${rows.join(", ")}
    `, parameters);
}

/**
 * PREVIEW DEVICE-ADD-1（ALPHA-1-DEVICE-ADD-1-20261107）：新增設備請求與啟用共用的首批 PreKey 驗證——與
 * uploadEposyncPreKeys 相同的本文結構、SPK 有效期上限、時間窗與 SPK 簽章規則；nowMs 為資料庫時間。
 * @returns {{accepted: true, value: object} | {accepted: false, httpStatus: number, responseBody: object}}
 */
export function validateInitialDevicePreKeys(body, { securityPosture, nowMs }) {
    const parsed = validateUploadRequest(body);
    if (!parsed.accepted) {
        return invalidRequest(parsed.violation);
    }
    const value = parsed.value;
    const maximumValidity = securityPosture === "elevated"
        ? ELEVATED_SPK_MAX_VALIDITY_MS
        : securityPosture === "standard"
            ? STANDARD_SPK_MAX_VALIDITY_MS
            : null;
    if (maximumValidity === null) {
        throw new TypeError("securityPosture must be standard or elevated");
    }
    if (value.notAfterMs - value.notBeforeMs > maximumValidity) {
        return invalidRequest("spk_validity_window_exceeded");
    }
    if (nowMs < value.notBeforeMs) {
        return invalidRequest("spk_not_yet_valid");
    }
    if (nowMs > value.notAfterMs) {
        return invalidRequest("spk_expired");
    }
    if (!verifySignedPreKey(value)) {
        return failure(400, "EC_X3DH_SPK_SIGNATURE_INVALID", "spk_signature_invalid");
    }
    return { accepted: true, value };
}

/**
 * PREVIEW DEVICE-ADD-1：在呼叫端交易內為「剛插入 active 列」的新設備寫入身分、目前 SPK 與 OPK（不推進 last_authenticated_at，
 * 新列預設即為資料庫時間）。value 須先經 validateInitialDevicePreKeys；唯一索引衝突由呼叫端處理（23505）。
 */
export async function insertInitialDevicePreKeys(client, { accountId, deviceId, value }) {
    await client.query(`
        INSERT INTO x3dh_device_identities(account_id, device_id, identity_key_public)
        VALUES ($1, $2, $3)
    `, [accountId, deviceId, value.identityKey]);
    await client.query(`
        INSERT INTO x3dh_signed_prekeys(
            account_id, device_id, descriptor_version, spk_id,
            spk_public, spk_signature, not_before_ms, not_after_ms
        ) VALUES ($1, $2, 1, $3, $4, $5, $6, $7)
    `, [accountId, deviceId, value.spkId, value.spkPublic, value.spkSignature, value.notBeforeMs.toString(), value.notAfterMs.toString()]);
    await insertOpks(client, accountId, deviceId, value.opks);
}

export async function uploadEposyncPreKeys({
    pool,
    accountId,
    deviceId,
    embeddedAuthorityVersion,
    body,
    securityPosture,
}) {
    const parsed = validateUploadRequest(body);
    if (!parsed.accepted) {
        return invalidRequest(parsed.violation);
    }
    const value = parsed.value;
    if (deviceId !== value.deviceId) {
        return failure(403, "EC_DEVICE_BINDING_INVALID", "authenticated_device_mismatch");
    }
    if (typeof embeddedAuthorityVersion !== "bigint"
        || embeddedAuthorityVersion < 1n
        || embeddedAuthorityVersion > MAX_AUTHORITY_VERSION) {
        return failure(401, "EC_TOKEN_VERSION_INVALID");
    }
    const maximumValidity = securityPosture === "elevated"
        ? ELEVATED_SPK_MAX_VALIDITY_MS
        : securityPosture === "standard"
            ? STANDARD_SPK_MAX_VALIDITY_MS
            : null;
    if (maximumValidity === null) {
        throw new TypeError("securityPosture must be standard or elevated");
    }

    const client = await pool.connect();
    try {
        await client.query("BEGIN");
        const accountResult = await client.query(`
            SELECT account_state, token_version
            FROM ecas_accounts
            WHERE account_id = $1
            FOR SHARE
        `, [accountId]);
        const account = accountResult.rows[0];
        if (!account || account.account_state !== "active") {
            await rollback(client);
            return failure(401, "EC_ACCOUNT_STATE_INVALID");
        }
        const liveAuthorityVersion = BigInt(account.token_version);
        if (embeddedAuthorityVersion < liveAuthorityVersion) {
            await rollback(client);
            return failure(403, "EC_TOKEN_OBSOLETE");
        }
        if (embeddedAuthorityVersion !== liveAuthorityVersion) {
            await rollback(client);
            return failure(401, "EC_ACCOUNT_STATE_INVALID");
        }

        const deviceResult = await client.query(`
            SELECT device.state,
                   clock_timestamp() >= device.last_authenticated_at
                       + (account.device_idle_timeout_days::text || ' days')::interval AS idle_expired,
                   floor(extract(epoch FROM clock_timestamp()) * 1000)::bigint AS now_ms
            FROM device_registrations AS device
            JOIN ecas_accounts AS account USING (account_id)
            WHERE device.account_id = $1 AND device.device_id = $2
            FOR UPDATE OF device
        `, [accountId, deviceId]);
        const device = deviceResult.rows[0];
        if (!device || device.state !== "active") {
            await rollback(client);
            return failure(401, "EC_ACCOUNT_STATE_INVALID");
        }
        if (device.idle_expired) {
            await client.query(`
                UPDATE ecas_access_sessions
                SET state = 'revoked', revoked_at = clock_timestamp()
                WHERE account_id = $1 AND device_id = $2 AND state = 'active'
            `, [accountId, deviceId]);
            await client.query("COMMIT");
            return failure(401, "EC_DEVICE_IDLE_EXPIRED", undefined, { reauthentication: "password_totp" });
        }

        const nowMs = BigInt(device.now_ms);
        if (value.notAfterMs - value.notBeforeMs > maximumValidity) {
            await rollback(client);
            return invalidRequest("spk_validity_window_exceeded");
        }
        if (nowMs < value.notBeforeMs) {
            await rollback(client);
            return invalidRequest("spk_not_yet_valid");
        }
        if (nowMs > value.notAfterMs) {
            await rollback(client);
            return invalidRequest("spk_expired");
        }

        const identityResult = await client.query(`
            SELECT identity_key_public
            FROM x3dh_device_identities
            WHERE account_id = $1 AND device_id = $2
            FOR UPDATE
        `, [accountId, deviceId]);
        const existingIdentity = identityResult.rows[0]?.identity_key_public;
        if (existingIdentity !== undefined && !Buffer.from(existingIdentity).equals(value.identityKey)) {
            await rollback(client);
            return failure(400, "EC_X3DH_METADATA_MISMATCH", "identity_key_mismatch");
        }
        if (!verifySignedPreKey(value)) {
            await rollback(client);
            return failure(400, "EC_X3DH_SPK_SIGNATURE_INVALID", "spk_signature_invalid");
        }

        const duplicateOpks = value.opks.length === 0
            ? { rowCount: 0 }
            : await client.query(`
                SELECT opk_id
                FROM x3dh_opks
                WHERE account_id = $1 AND device_id = $2
                  AND opk_id = ANY($3::bigint[])
                FOR UPDATE
            `, [accountId, deviceId, value.opks.map(({ opkId }) => opkId.toString())]);
        if (duplicateOpks.rowCount !== 0) {
            await rollback(client);
            return invalidRequest("duplicate_opk_id");
        }

        const currentResult = await client.query(`
            SELECT descriptor_version, spk_id, spk_public, spk_signature,
                   not_before_ms, not_after_ms
            FROM x3dh_signed_prekeys
            WHERE account_id = $1 AND device_id = $2 AND is_current
            FOR UPDATE
        `, [accountId, deviceId]);
        const current = currentResult.rows[0];
        if (current && BigInt(current.spk_id) === BigInt(value.spkId) && !sameSignedPreKey(current, value)) {
            await rollback(client);
            return failure(400, "EC_X3DH_METADATA_MISMATCH", "spk_id_mismatch");
        }
        if (!current || BigInt(current.spk_id) !== BigInt(value.spkId)) {
            const reusedSpkId = await client.query(`
                SELECT 1
                FROM x3dh_signed_prekeys
                WHERE account_id = $1 AND device_id = $2 AND spk_id = $3
                FOR UPDATE
            `, [accountId, deviceId, value.spkId]);
            if (reusedSpkId.rowCount !== 0) {
                await rollback(client);
                return invalidRequest("invalid_spk_id");
            }
        }

        if (existingIdentity === undefined) {
            await client.query(`
                INSERT INTO x3dh_device_identities(account_id, device_id, identity_key_public)
                VALUES ($1, $2, $3)
            `, [accountId, deviceId, value.identityKey]);
        }
        if (!current || BigInt(current.spk_id) !== BigInt(value.spkId)) {
            if (current) {
                await client.query(`
                    UPDATE x3dh_signed_prekeys
                    SET is_current = FALSE, superseded_at = clock_timestamp()
                    WHERE account_id = $1 AND device_id = $2 AND is_current
                `, [accountId, deviceId]);
            }
            await client.query(`
                INSERT INTO x3dh_signed_prekeys(
                    account_id, device_id, descriptor_version, spk_id,
                    spk_public, spk_signature, not_before_ms, not_after_ms
                ) VALUES ($1, $2, 1, $3, $4, $5, $6, $7)
            `, [
                accountId,
                deviceId,
                value.spkId,
                value.spkPublic,
                value.spkSignature,
                value.notBeforeMs.toString(),
                value.notAfterMs.toString(),
            ]);
        }
        await insertOpks(client, accountId, deviceId, value.opks);
        const availableResult = await client.query(`
            SELECT count(*)::integer AS available_opk_count
            FROM x3dh_opks
            WHERE account_id = $1 AND device_id = $2 AND state = 'available'
        `, [accountId, deviceId]);
        await client.query(`
            UPDATE device_registrations
            SET last_authenticated_at = GREATEST(last_authenticated_at, clock_timestamp())
            WHERE account_id = $1 AND device_id = $2
        `, [accountId, deviceId]);
        await client.query("COMMIT");
        return {
            accepted: true,
            httpStatus: 200,
            responseBody: {
                accepted: true,
                uploaded: true,
                device_id: deviceId,
                available_opk_count: availableResult.rows[0].available_opk_count,
                dh_started: false,
                ratchet_started: false,
                cached_authority_accepted: false,
            },
        };
    } catch (error) {
        await rollback(client).catch(() => {});
        if (error?.code === "23505" && error.constraint === "x3dh_device_identities_key_unique") {
            return failure(400, "EC_X3DH_METADATA_MISMATCH", "identity_key_mismatch");
        }
        throw error;
    } finally {
        client.release();
    }
}

export async function claimEposyncPreKeyBundle({
    pool,
    accountId,
    deviceId,
    embeddedAuthorityVersion,
    responderDeviceId,
    queryEntries,
    governanceProfile,
    // PREVIEW: the HTTP route always passes the typed snapshot axis. Direct
    // library callers that omit it (existing mvp-4 test fixtures) get the
    // baseline `standard` window; any explicit unknown value still throws.
    securityPosture = "standard",
}) {
    if (!GOVERNANCE_PROFILES.has(governanceProfile)) {
        throw new TypeError("governanceProfile must be a typed governance profile");
    }
    if (!SPK_ROTATION_INTERVAL_MS.has(securityPosture)) {
        throw new TypeError("securityPosture must be standard or elevated");
    }
    const parsed = validateClaimRequest({ responderDeviceId, queryEntries });
    if (!parsed.accepted) {
        return invalidRequest(parsed.violation);
    }
    if (typeof embeddedAuthorityVersion !== "bigint"
        || embeddedAuthorityVersion < 1n
        || embeddedAuthorityVersion > MAX_AUTHORITY_VERSION) {
        return failure(401, "EC_TOKEN_VERSION_INVALID");
    }
    const claim = parsed.value;
    const allocationLockKey = JSON.stringify([
        deviceId,
        claim.responderDeviceId,
        claim.dpsId.toString("base64url"),
        claim.handshakeGeneration.toString(),
    ]);
    const client = await pool.connect();
    try {
        await client.query("BEGIN");
        const initiatorResult = await client.query(`
            SELECT account.account_state, account.token_version, device.state,
                   clock_timestamp() >= device.last_authenticated_at
                       + (account.device_idle_timeout_days::text || ' days')::interval AS idle_expired
            FROM ecas_accounts AS account
            JOIN device_registrations AS device
              ON device.account_id = account.account_id
             AND device.device_id = $2
            WHERE account.account_id = $1
            FOR SHARE OF account FOR UPDATE OF device
        `, [accountId, deviceId]);
        const initiator = initiatorResult.rows[0];
        if (!initiator || initiator.account_state !== "active") {
            await rollback(client);
            return failure(401, "EC_ACCOUNT_STATE_INVALID");
        }
        const liveAuthorityVersion = BigInt(initiator.token_version);
        if (embeddedAuthorityVersion < liveAuthorityVersion) {
            await rollback(client);
            return failure(403, "EC_TOKEN_OBSOLETE");
        }
        if (embeddedAuthorityVersion !== liveAuthorityVersion) {
            await rollback(client);
            return failure(401, "EC_ACCOUNT_STATE_INVALID");
        }
        if (initiator.state === "revoked") {
            await rollback(client);
            return failure(401, "EC_DEVICE_REVOKED", "authenticated_device_revoked");
        }
        if (initiator.state !== "active") {
            await rollback(client);
            return failure(401, "EC_DEVICE_BINDING_INVALID", "authenticated_device_invalid");
        }
        if (initiator.idle_expired) {
            await client.query(`
                UPDATE ecas_access_sessions
                SET state = 'revoked', revoked_at = clock_timestamp()
                WHERE account_id = $1 AND device_id = $2 AND state = 'active'
            `, [accountId, deviceId]);
            await client.query("COMMIT");
            return failure(401, "EC_DEVICE_IDLE_EXPIRED", undefined, { reauthentication: "password_totp" });
        }

        const responderResult = await client.query(`
            SELECT identity.account_id, identity.identity_key_public,
                   account.account_state, device.state,
                   spk.descriptor_version, spk.spk_id, spk.spk_public,
                   spk.spk_signature, spk.not_before_ms, spk.not_after_ms
            FROM x3dh_device_identities AS identity
            JOIN ecas_accounts AS account USING (account_id)
            JOIN device_registrations AS device USING (account_id, device_id)
            JOIN x3dh_signed_prekeys AS spk USING (account_id, device_id)
            WHERE identity.device_id = $1 AND spk.is_current
            FOR SHARE OF identity, account, device, spk
        `, [claim.responderDeviceId]);
        if (responderResult.rowCount !== 1) {
            await rollback(client);
            return failure(404, "EC_X3DH_METADATA_MISSING");
        }
        const responder = responderResult.rows[0];
        if (responder.account_state !== "active") {
            await rollback(client);
            return failure(401, "EC_ACCOUNT_STATE_INVALID", "responder_account_invalid");
        }
        if (responder.state === "revoked") {
            await rollback(client);
            return failure(401, "EC_DEVICE_REVOKED", "responder_device_revoked");
        }
        if (responder.state !== "active") {
            await rollback(client);
            return failure(401, "EC_DEVICE_BINDING_INVALID", "responder_device_invalid");
        }

        await client.query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))", [allocationLockKey]);
        const replayResult = await client.query(`
            SELECT bundle_json, result_http_status, result_errcode, result_violation,
                   responder_account_id, responder_device_id, spk_id, spk_public,
                   spk_signature, not_after_ms
            FROM x3dh_bundle_issues
            WHERE initiator_device_id = $1
              AND responder_device_id = $2
              AND dps_id = $3
              AND handshake_generation = $4
            FOR UPDATE
        `, [deviceId, claim.responderDeviceId, claim.dpsId, claim.handshakeGeneration.toString()]);
        const replay = replayResult.rows[0];
        if (replay) {
            if (replay.result_http_status === null) {
                throw new Error("stored bundle issue has no terminal result");
            }
            // §4.3.3 (interpretation A): an idempotent replay of a successful
            // claim is itself a successful authenticated operation and
            // advances the initiator idle authority; a replayed failure
            // (stored non-200 result) never does.
            if (Number(replay.result_http_status) === 200) {
                // PREVIEW (ALPHA-1-B02): a stored success replays only while
                // its SPK is retained (current, or superseded within the 48h
                // grace); otherwise stale SPK replay is deterministically
                // rejected and nothing is mutated (§16.2, §14284).
                const retention = await bundleSignedPreKeyRetention(client, replay);
                if (!retention.retained) {
                    await rollback(client);
                    return failure(
                        404,
                        retentionFailureErrcode(retention.violation),
                        retention.violation,
                    );
                }
                await client.query(`
                    UPDATE device_registrations
                    SET last_authenticated_at = GREATEST(last_authenticated_at, clock_timestamp())
                    WHERE account_id = $1 AND device_id = $2
                `, [accountId, deviceId]);
            }
            await client.query("COMMIT");
            return responseFromIssue(replay);
        }

        const clockResult = await client.query(
            "SELECT floor(extract(epoch FROM clock_timestamp()) * 1000)::bigint AS now_ms",
        );
        const issuedAtMs = BigInt(clockResult.rows[0].now_ms);
        // PREVIEW (ALPHA-1-P2-3B-ROT-20261118): only a NEW allocation is
        // gated by the rotation deadline; stored bundles replay above until
        // the descriptor not_after_ms (deadline + 48h in-flight grace). The
        // rejection mutates nothing, so the same allocation key succeeds once
        // the device rotates.
        const servability = evaluateSignedPreKeyServability({
            notBeforeMs: BigInt(responder.not_before_ms),
            nowMs: issuedAtMs,
            securityPosture,
        });
        if (!servability.servable) {
            await rollback(client);
            return failure(404, "EC_X3DH_METADATA_MISSING", servability.violation);
        }
        const bundleId = createUuidV7(issuedAtMs);
        if (bundleId === null) {
            await rollback(client);
            return invalidRequest("bundle_id_generation_invalid");
        }
        const opkResult = await client.query(`
            SELECT opk_id, opk_public
            FROM x3dh_opks
            WHERE account_id = $1 AND device_id = $2 AND state = 'available'
            ORDER BY opk_id
            FOR UPDATE SKIP LOCKED
            LIMIT 1
        `, [responder.account_id, claim.responderDeviceId]);
        const opk = opkResult.rows[0] ?? null;
        const bundle = {
            descriptor_version: Number(responder.descriptor_version),
            device_id: claim.responderDeviceId,
            identity_key: Buffer.from(responder.identity_key_public).toString("base64url"),
            spk_public: Buffer.from(responder.spk_public).toString("base64url"),
            spk_signature: Buffer.from(responder.spk_signature).toString("base64url"),
            spk_id: Number(responder.spk_id),
            not_before_ms: String(responder.not_before_ms),
            not_after_ms: String(responder.not_after_ms),
            bundle_id: bundleId,
            opk_id: opk === null ? null : Number(opk.opk_id),
            opk_public: opk === null ? null : Buffer.from(opk.opk_public).toString("base64url"),
        };
        const bundleJson = JSON.stringify(bundle);
        if (opk !== null) {
            const issued = await client.query(`
                UPDATE x3dh_opks
                SET state = 'issued', issued_bundle_id = $3, issued_at_ms = $4
                WHERE account_id = $1 AND device_id = $2 AND opk_id = $5 AND state = 'available'
            `, [
                responder.account_id,
                claim.responderDeviceId,
                bundleId,
                issuedAtMs.toString(),
                opk.opk_id,
            ]);
            if (issued.rowCount !== 1) {
                throw new Error("locked one-time prekey was not available for issue");
            }
        }
        await client.query(`
            INSERT INTO x3dh_bundle_issues(
                bundle_id, initiator_account_id, initiator_device_id,
                responder_account_id, responder_device_id, dps_id,
                handshake_generation, descriptor_version, identity_key_public,
                spk_id, spk_public, spk_signature, not_before_ms, not_after_ms,
                opk_id, opk_public, bundle_json, issued_at_ms
            ) VALUES (
                $1, $2, $3, $4, $5, $6, $7, $8, $9,
                $10, $11, $12, $13, $14, $15, $16, $17, $18
            )
        `, [
            bundleId,
            accountId,
            deviceId,
            responder.account_id,
            claim.responderDeviceId,
            claim.dpsId,
            claim.handshakeGeneration.toString(),
            responder.descriptor_version,
            responder.identity_key_public,
            responder.spk_id,
            responder.spk_public,
            responder.spk_signature,
            responder.not_before_ms,
            responder.not_after_ms,
            opk?.opk_id ?? null,
            opk?.opk_public ?? null,
            bundleJson,
            issuedAtMs.toString(),
        ]);
        // PREVIEW (ALPHA-1-B02 / ALPHA-1-B02C Step H): PREKEY_POOL_EXHAUSTED
        // is recorded in the same transaction as the OPK-less allocation with
        // requesting_party_hint = NULL; zero_audit persists nothing (§12.3).
        if (opk === null && EXHAUSTION_RECORD_PROFILES.has(governanceProfile)) {
            await client.query(`
                INSERT INTO x3dh_prekey_pool_exhaustion_events(
                    bundle_id, responder_account_id, responder_device_id,
                    requesting_party_hint, governance_profile, occurred_at_ms
                ) VALUES ($1, $2, $3, $4, $5, $6)
            `, [
                bundleId,
                responder.account_id,
                claim.responderDeviceId,
                null,
                governanceProfile,
                issuedAtMs.toString(),
            ]);
        }

        const finalClockResult = await client.query(
            "SELECT floor(extract(epoch FROM clock_timestamp()) * 1000)::bigint AS now_ms",
        );
        const finalNowMs = BigInt(finalClockResult.rows[0].now_ms);
        const notBeforeMs = BigInt(responder.not_before_ms);
        const notAfterMs = BigInt(responder.not_after_ms);
        const result = finalNowMs < notBeforeMs
            ? invalidRequest("spk_not_yet_valid")
            : finalNowMs > notAfterMs
                ? invalidRequest("spk_expired")
                : responseFromBundleJson(bundleJson);
        await client.query(`
            UPDATE x3dh_bundle_issues
            SET result_http_status = $2, result_errcode = $3, result_violation = $4
            WHERE bundle_id = $1 AND result_http_status IS NULL
        `, [
            bundleId,
            result.httpStatus,
            result.accepted ? null : result.responseBody.errcode,
            result.accepted ? null : result.responseBody.violation,
        ]);
        // §4.3.3 (interpretation A): only a claim that reaches its defined
        // success outcome advances the initiator idle authority; a claim that
        // resolves to a validation failure (spk_not_yet_valid / spk_expired)
        // does not. GREATEST keeps concurrent advances monotonic.
        if (result.accepted) {
            await client.query(`
                UPDATE device_registrations
                SET last_authenticated_at = GREATEST(last_authenticated_at, clock_timestamp())
                WHERE account_id = $1 AND device_id = $2
            `, [accountId, deviceId]);
        }
        await client.query("COMMIT");
        return result;
    } catch (error) {
        await rollback(client).catch(() => {});
        throw error;
    } finally {
        client.release();
    }
}

// PREVIEW — ALPHA-1-B02C-CLIENT-PREKEY-20261031 (Step 0(b) read-only status endpoint,
// registered for owner confirmation). Strictly read-only, device-bound, returns
// only available OPK count and never returns any key material.
export async function getEposyncPreKeyStatus({
    pool,
    accountId,
    deviceId,
    embeddedAuthorityVersion,
    queryEntries,
}) {
    if (!Array.isArray(queryEntries) || queryEntries.length > 0) {
        return failure(400, "EC_INVALID_REQUEST", "invalid_request_shape");
    }
    if (typeof embeddedAuthorityVersion !== "bigint"
        || embeddedAuthorityVersion < 1n
        || embeddedAuthorityVersion > MAX_AUTHORITY_VERSION) {
        return failure(401, "EC_TOKEN_VERSION_INVALID");
    }
    const client = await pool.connect();
    try {
        await client.query("BEGIN TRANSACTION READ ONLY");
        const authResult = await client.query(`
            SELECT account.account_state, account.token_version, device.state,
                   clock_timestamp() >= device.last_authenticated_at
                       + (account.device_idle_timeout_days::text || ' days')::interval AS idle_expired
            FROM ecas_accounts AS account
            JOIN device_registrations AS device
              ON device.account_id = account.account_id
             AND device.device_id = $2
            WHERE account.account_id = $1
        `, [accountId, deviceId]);
        const auth = authResult.rows[0];
        if (!auth || auth.account_state !== "active") {
            await rollback(client);
            return failure(401, "EC_ACCOUNT_STATE_INVALID");
        }
        const liveAuthorityVersion = BigInt(auth.token_version);
        if (embeddedAuthorityVersion < liveAuthorityVersion) {
            await rollback(client);
            return failure(403, "EC_TOKEN_OBSOLETE");
        }
        if (embeddedAuthorityVersion !== liveAuthorityVersion) {
            await rollback(client);
            return failure(401, "EC_ACCOUNT_STATE_INVALID");
        }
        if (auth.state === "revoked") {
            await rollback(client);
            return failure(401, "EC_DEVICE_REVOKED", "authenticated_device_revoked");
        }
        if (auth.state !== "active") {
            await rollback(client);
            return failure(401, "EC_DEVICE_BINDING_INVALID", "authenticated_device_invalid");
        }
        if (auth.idle_expired) {
            await client.query("COMMIT");
            return failure(401, "EC_DEVICE_IDLE_EXPIRED", undefined, { reauthentication: "password_totp" });
        }
        const countResult = await client.query(`
            SELECT count(*)::integer AS available_opk_count
            FROM x3dh_opks
            WHERE account_id = $1 AND device_id = $2 AND state = 'available'
        `, [accountId, deviceId]);
        await client.query("COMMIT");
        return {
            accepted: true,
            httpStatus: 200,
            responseBody: {
                accepted: true,
                device_id: deviceId,
                available_opk_count: Number(countResult.rows[0].available_opk_count),
            },
        };
    } catch (error) {
        await rollback(client).catch(() => {});
        throw error;
    } finally {
        client.release();
    }
}
