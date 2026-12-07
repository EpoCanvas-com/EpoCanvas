import { createServer } from "node:http";
import { fileURLToPath } from "node:url";

import {
    admitAccessRequest,
    allocateEnrollmentDevice,
    beginPasswordLogin,
    changeIdleWindow,
    collectIssuedAccess,
    confirmTotpEnrollment,
    createAccountEnrollment,
    submitFinalTotp,
} from "./account-access-authority.mjs";
import { logoutAllAccountSessions, terminateAccount } from "./account-access-authority-session.mjs";
import { createDatabasePool, probeDatabaseReadiness, runMigrations } from "./database.mjs";
import {
    abortDeviceLink,
    approveDeviceLink,
    claimDeviceLink,
    completeDeviceLink,
    listAccountDevices,
    listDeviceLinkRequests,
    readDeviceLinkStatus,
    readPairEndorsement,
    rejectDeviceLink,
    requestDeviceLink,
    startDeviceLink,
} from "./device-link.mjs";
import { readDeviceRoster } from "./device-roster.mjs";
import {
    claimEposyncPreKeyBundle,
    getEposyncPreKeyStatus,
    uploadEposyncPreKeys,
} from "./eposync-prekey.mjs";
import { revokeEposyncDevice } from "./eposync-revocation.mjs";
import {
    admitEposyncStream,
    createEposyncStreamRegistry,
    issueEposyncCursor,
    readEposyncEventsAfter,
    recheckEposyncStreamAuthority,
} from "./eposync-stream.mjs";
import { readIssuerKeyringFromEnvironment } from "./issuer-keyring.mjs";
import { scopeClaimAllows } from "./token-scopes.mjs";
import { verifyAccessToken } from "./token-wire.mjs";
import { createTypedConfigurationReadFacade, installTypedConfigurationReloadHandler, loadTypedConfigurationSnapshot } from "./typed-configuration.mjs";
import {
    isLoopbackBindAddress,
    SPLIT_DEPLOYMENT_PROFILES,
    validateSplitDeploymentProfile,
} from "../../../shared/internal/deployment-profile.mjs";
import { admitBusiness } from "../../../shared/postgres/coordination-transaction.mjs";

const MAX_CONCURRENT_ACCOUNT_CREATIONS = 2;
const EPOSYNC_EVENT_POLL_MS = 1_000;

function createRaceWaiter(enabled) {
    const pendingGates = new Map();

    return async function waitForRaceTurn(request, attemptIndex = 0) {
        if (!enabled) {
            return;
        }
        const gates = String(request.headers["x-m2-race-gates"] ?? "")
            .split(",")
            .filter((gate) => gate.length > 0);
        const gate = gates[attemptIndex];
        if (!gate) {
            return;
        }
        const participants = Number(request.headers["x-m2-race-participants"]);
        const rank = Number(request.headers["x-m2-race-rank"]);
        if (!Number.isInteger(participants) || participants < 2 || participants > 8
            || !Number.isInteger(rank) || rank < 0 || rank >= participants) {
            throw new Error("invalid race schedule");
        }

        await new Promise((resolve, reject) => {
            const entry = pendingGates.get(gate) ?? { participants, waiters: new Map() };
            if (entry.participants !== participants || entry.waiters.has(rank)) {
                reject(new Error("inconsistent race schedule"));
                return;
            }
            const timeout = setTimeout(() => {
                pendingGates.delete(gate);
                reject(new Error("race schedule timed out"));
            }, 5_000);
            entry.waiters.set(rank, { rank, resolve, timeout });
            pendingGates.set(gate, entry);
            if (entry.waiters.size !== participants) {
                return;
            }
            pendingGates.delete(gate);
            const releaseOrder = [...entry.waiters.values()].sort((left, right) => left.rank - right.rank);
            for (const [releaseIndex, waiter] of releaseOrder.entries()) {
                clearTimeout(waiter.timeout);
                setTimeout(waiter.resolve, releaseIndex * 50);
            }
        });
    };
}

function writeJson(response, status, body) {
    response.writeHead(status, { "content-type": "application/json; charset=utf-8" });
    response.end(JSON.stringify(body));
}

async function readJson(request) {
    const chunks = [];
    let length = 0;
    for await (const chunk of request) {
        length += chunk.length;
        if (length > 64 * 1024) {
            throw new Error("request too large");
        }
        chunks.push(chunk);
    }
    return chunks.length === 0 ? {} : JSON.parse(Buffer.concat(chunks).toString("utf8"));
}

function authenticate(request, issuerKeyring) {
    const authorization = request.headers.authorization;
    if (typeof authorization !== "string" || !authorization.startsWith("Bearer ")) {
        return { accepted: false, invalidToken: true };
    }
    return verifyAccessToken(authorization.slice("Bearer ".length), issuerKeyring);
}

function writeAuthenticationFailure(response, authentication) {
    writeJson(
        response,
        401,
        { errcode: authentication.invalidVersion ? "EC_TOKEN_VERSION_INVALID" : "EC_TOKEN_INVALID" },
    );
}

function writeAdapterResult(response, result, successBody) {
    if (result.accepted) {
        writeJson(response, result.httpStatus ?? 200, successBody(result));
        return;
    }
    if (result.genericRefusal) {
        writeJson(response, 401, { errcode: "EC_ACCOUNT_STATE_INVALID" });
        return;
    }
    const body = { errcode: result.errcode };
    if (result.error !== undefined) {
        body.error = result.error;
    }
    if (result.reauthentication !== undefined) {
        body.reauthentication = result.reauthentication;
    }
    writeJson(response, result.httpStatus ?? 401, body);
}

// Refusal renderer for the teardown endpoints (revoke_device / logout_all /
// account-terminate): preserves the optional errorBody (CAS race retry
// contract) and carries the §4.3.3 reauthentication field when the adapter
// surfaces one (idle-expired refusal).
function writeTeardownRefusal(response, result) {
    const body = result.errorBody ?? { errcode: result.errcode };
    writeJson(
        response,
        result.httpStatus,
        result.reauthentication === undefined ? body : { ...body, reauthentication: result.reauthentication },
    );
}

export function createAccountAccessAuthorityServer({
    pool,
    issuerKeyring,
    splitAuthority,
    roomContext,
    streamRegistry = createEposyncStreamRegistry(),
    revocationRaceTestMode = process.env.M2_REVOCATION_RACE_TEST_MODE === "1",
    configurationSnapshot = loadTypedConfigurationSnapshot(),
    configurationMutationProbe = process.env.M2_CONFIGURATION_MUTATION_PROBE === "1",
    healthTimeoutMs = Number(process.env.M2_HEALTH_TIMEOUT_MS ?? 2000),
}) {
    if (typeof issuerKeyring?.active?.kid !== "string"
        || issuerKeyring.active.kid.length === 0
        || !Buffer.isBuffer(issuerKeyring.active.secret)
        || issuerKeyring.active.secret.length !== 32
        || !Array.isArray(issuerKeyring.verifyOnly)) {
        throw new TypeError("issuerKeyring must contain one active key");
    }
    let configuration = createTypedConfigurationReadFacade(configurationSnapshot, {
        mutationProbe: configurationMutationProbe,
    });
    const waitForRevocationRaceTurn = createRaceWaiter(revocationRaceTestMode);
    let activeAccountCreations = 0;
    const effectiveRoomContext = roomContext ?? splitAuthority?.roomContext;
    const isCoordinated = Boolean(splitAuthority);
    const splitProfile = splitAuthority
        ? validateSplitDeploymentProfile({
            profile: splitAuthority.deploymentProfile,
            bindAddress: splitAuthority.bindAddress,
            publicIngress: splitAuthority.publicIngress,
            allowLegacyBearerRevoke: splitAuthority.allowLegacyBearerRevoke,
        })
        : null;
    const withSplitAdmission = (work) => (isCoordinated ? admitBusiness(pool, work) : work());

    async function checkPendingSplitIntent(accountId, deviceId) {
        if (!isCoordinated) return null;
        const { rows } = await admitBusiness(pool, () => pool.query(`
            SELECT kind, device_id FROM authority_intents
            WHERE account_id = $1 AND (device_id IS NULL OR device_id = $2) AND confirmation IS NULL
            ORDER BY (device_id IS NOT NULL) DESC LIMIT 1
        `, [accountId, deviceId]));
        if (rows.length === 0) return null;
        return rows[0].kind === "revoke_device" && rows[0].device_id === deviceId
            ? { status: 401, body: { errcode: "EC_DEVICE_REVOKED" } }
            : { status: 403, body: { errcode: "EC_TOKEN_OBSOLETE" } };
    }

    function writeSplitTransitionError(response, error) {
        if (error?.status && error?.errcode) {
            return writeJson(response, error.status, {
                errcode: error.errcode,
                ...(error.errorFields ?? {}),
            });
        }
        if (error?.message === "missing invalidation permission") {
            return writeJson(response, 403, { errcode: "EC_INTERNAL_SCOPE_REQUIRED" });
        }
        if (error?.message === "invalid transition request") {
            return writeJson(response, 400, { errcode: "EC_INVALID_REQUEST" });
        }
        if (error?.message === "authorization refused") {
            return writeJson(response, 403, { errcode: "EC_TOKEN_OBSOLETE" });
        }
        return writeJson(response, 503, { errcode: "EC_IDENTITY_UNAVAILABLE" });
    }

    const server = createServer(async (request, response) => {
        const activeConfigurationSnapshot = configurationSnapshot;
        try {
            const url = new URL(request.url, "http://127.0.0.1");
            if (request.method === "GET" && url.pathname === "/health") {
                const databaseReady = await probeDatabaseReadiness(pool, { timeoutMs: healthTimeoutMs });
                if (!databaseReady) {
                    writeJson(response, 503, {
                        service: "m2-real-infra",
                        database_ready: false,
                    });
                    return;
                }
                writeJson(response, 200, {
                    service: "m2-real-infra",
                    database_ready: true,
                    configuration: configuration.readForHealth(),
                });
                return;
            }

            if (request.method === "GET" && url.pathname === "/configuration/v1/snapshot") {
                writeJson(response, 200, {
                    configuration: configuration.readForRuntimeEndpoint(),
                    configuration_consumers_share_snapshot: configuration.consumersShareSnapshot(),
                });
                return;
            }

            if (request.method === "POST" && url.pathname === "/ecas/v1/account/enrollment/prepare") {
                const body = await readJson(request);
                const allocation = allocateEnrollmentDevice(issuerKeyring, body.account_id, body.enrollment_resume_key);
                if (!allocation) { writeJson(response, 400, { errcode: "EC_INVALID_REQUEST" }); return; }
                const used = await pool.query("SELECT 1 FROM ecas_accounts WHERE account_id=$1", [body.account_id]);
                response.setHeader("cache-control", "no-store");
                if (used.rowCount) writeJson(response, 409, { errcode: "EC_ACCOUNT_ALREADY_EXISTS" });
                else writeJson(response, 200, allocation);
                return;
            }
            if (request.method === "POST" && url.pathname === "/ecas/v1/account/create") {
                if (activeAccountCreations >= MAX_CONCURRENT_ACCOUNT_CREATIONS) {
                    writeJson(response, 429, { errcode: "EC_ACCOUNT_CREATE_RATE_LIMITED" });
                    return;
                }
                activeAccountCreations += 1;
                try {
                    const body = await readJson(request);
                    const allocatedDevice = body.allocation_kid === undefined ? null
                        : allocateEnrollmentDevice(issuerKeyring, body.account_id, body.enrollment_resume_key, body.allocation_kid);
                    if ((body.allocation_kid === undefined) !== (body.allocated_device_id === undefined)
                        || (body.allocation_kid !== undefined && typeof body.allocated_device_id !== "string")) {
                        writeJson(response, 400, { errcode: "EC_INVALID_REQUEST" });
                        return;
                    }
                    const created = await createAccountEnrollment({
                        pool,
                        accountId: body.account_id,
                        password: body.password,
                        deviceEncryptionKeyPublic: body.device_encryption_key_public,
                        enrollmentResumeKey: body.enrollment_resume_key,
                        allocatedDevice,
                        requestedDeviceId: body.allocated_device_id,
                    });
                    if (!created.accepted) {
                        writeJson(response, created.httpStatus, { errcode: created.errcode });
                        return;
                    }
                    response.setHeader("cache-control", "no-store");
                    writeJson(response, created.httpStatus, {
                        account_id: created.accountId,
                        device_id: created.deviceId,
                        enrollment_id: created.enrollmentId,
                        totp: {
                            secret_base32: created.totpSecretBase32,
                            algorithm: "SHA256",
                            digits: 6,
                            period: 30,
                            status: "pending",
                        },
                    });
                    return;
                } finally {
                    activeAccountCreations -= 1;
                }
            }

            if (request.method === "POST" && url.pathname === "/ecas/v1/account/login") {
                const body = await readJson(request);
                const started = await beginPasswordLogin({
                    pool,
                    accountId: body.account_id,
                    password: body.password,
                    deviceId: body.device_id,
                });
                if (!started.accepted) {
                    writeJson(response, started.httpStatus, { errcode: started.errcode });
                    return;
                }
                writeJson(response, started.httpStatus, {
                    account_id: started.accountId,
                    device_id: started.deviceId,
                    login_attempt_id: started.loginAttemptId,
                    token_version: started.tokenVersion,
                });
                return;
            }

            if (request.method === "POST" && url.pathname === "/ecas/v1/account/totp/confirm") {
                const body = await readJson(request);
                const confirmed = await confirmTotpEnrollment({
                    pool,
                    enrollmentId: body.enrollment_id,
                    totpCode: body.totp_code,
                });
                if (!confirmed.accepted) {
                    writeJson(response, confirmed.httpStatus, { errcode: confirmed.errcode });
                    return;
                }
                writeJson(response, confirmed.httpStatus, {
                    account_id: confirmed.accountId,
                    device_id: confirmed.deviceId,
                    enrollment_status: "active",
                    login_attempt_id: confirmed.loginAttemptId,
                    token_version: confirmed.tokenVersion,
                });
                return;
            }

            if (request.method === "POST" && url.pathname === "/ecas/v1/account/totp/final") {
                const body = await readJson(request);
                if (typeof body.login_attempt_id !== "string"
                    || body.login_attempt_id.length === 0
                    || body.login_attempt_id.length > 256
                    || typeof body.totp_code !== "string"
                    || !/^\d{6}$/.test(body.totp_code)) {
                    writeJson(response, 401, { errcode: "EC_LOGIN_RESTART_REQUIRED" });
                    return;
                }
                const loginAttempt = await pool.query(`
                    SELECT attempt.account_id, attempt.device_id, attempt.token_version,
                           credential.secret
                    FROM ecas_password_step_attempts attempt
                    JOIN ecas_totp_credentials credential USING (account_id)
                    WHERE attempt.login_attempt_id = $1
                      AND attempt.consumed_at IS NULL
                      AND credential.enrollment_state = 'active'
                `, [body.login_attempt_id]);
                const attempt = loginAttempt.rows[0];
                if (!attempt) {
                    writeJson(response, 401, { errcode: "EC_LOGIN_RESTART_REQUIRED" });
                    return;
                }
                if (await checkPendingSplitIntent(attempt.account_id, attempt.device_id)) {
                    writeJson(response, 401, { errcode: "EC_LOGIN_RESTART_REQUIRED" });
                    return;
                }
                const submitted = await submitFinalTotp({
                    pool,
                    accountId: attempt.account_id,
                    loginAttemptId: body.login_attempt_id,
                    passwordStepVersion: BigInt(attempt.token_version),
                    totpCode: body.totp_code,
                    totpSecret: attempt.secret,
                });
                if (!submitted.accepted) {
                    writeJson(response, 401, { errcode: "EC_LOGIN_RESTART_REQUIRED" });
                    return;
                }
                const collected = await collectIssuedAccess({
                    pool,
                    accountId: attempt.account_id,
                    deviceId: attempt.device_id,
                    loginAttemptId: body.login_attempt_id,
                    passwordStepVersion: BigInt(attempt.token_version),
                    issuerKeyring,
                    consumePasswordStepAttempt: true,
                });
                if (!collected.accepted) {
                    writeJson(response, 401, { errcode: "EC_LOGIN_RESTART_REQUIRED" });
                    return;
                }
                writeJson(response, 200, {
                    token_type: "Bearer",
                    access_token: collected.accessToken,
                });
                return;
            }

            // PREVIEW DEVICE-ADD-1：新設備端未帶 bearer（尚無設備列與權杖），以密碼＋TOTP 與 link_secret 認證（device-link.mjs）。
            const newDeviceLinkHandlers = {
                "/ecas/v1/devices/link/start": (body) => startDeviceLink({ pool, body }),
                "/ecas/v1/devices/link/request": (body) => requestDeviceLink({ pool, body, securityPosture: activeConfigurationSnapshot.security_posture }),
                "/ecas/v1/devices/link/status": (body) => readDeviceLinkStatus({ pool, body }),
                "/ecas/v1/devices/link/abort": (body) => abortDeviceLink({ pool, body }),
                "/ecas/v1/devices/link/complete": (body) => completeDeviceLink({ pool, body, issuerKeyring, securityPosture: activeConfigurationSnapshot.security_posture }),
            };
            if (request.method === "POST" && Object.hasOwn(newDeviceLinkHandlers, url.pathname)) {
                response.setHeader("cache-control", "no-store");
                const result = await newDeviceLinkHandlers[url.pathname](await readJson(request));
                writeJson(response, result.httpStatus, result.responseBody);
                return;
            }

            const authentication = authenticate(request, issuerKeyring);
            if (!authentication.accepted) {
                writeAuthenticationFailure(response, authentication);
                return;
            }

            if (splitAuthority) {
                const token = request.headers.authorization.slice("Bearer ".length);
                const splitTransitions = new Map([
                    ["/ecas/v1/logout_all", "logout_all"],
                    ["/ecas/v1/account/terminate", "terminate_account"],
                ]);
                const sessionTransitionKind = request.method === "POST" && splitTransitions.get(url.pathname);
                if (sessionTransitionKind) {
                    const body = await readJson(request);
                    try {
                        const result = await splitAuthority.coordination.transitionSession(
                            token,
                            sessionTransitionKind,
                            body,
                            splitAuthority.peer,
                        );
                        streamRegistry.closeAccount(authentication.accountId);
                        writeJson(response, 200, result);
                        return;
                    } catch (error) {
                        writeSplitTransitionError(response, error);
                        return;
                    }
                }

                if (request.method === "POST" && url.pathname === "/ecas/v1/revoke_device") {
                    const body = await readJson(request);
                    if (body && typeof body === "object" && Object.hasOwn(body, "wipe")) {
                        writeJson(response, 400, { errcode: "EC_REMOTE_WIPE_UNSUPPORTED" });
                        return;
                    }
                    if (!scopeClaimAllows(authentication.scope, "eccp:device:revoke")) {
                        writeJson(response, 403, { errcode: "EC_INTERNAL_SCOPE_REQUIRED" });
                        return;
                    }
                    if (!splitProfile.legacyBearerRevokeAllowed) {
                        // Formal community_release profile: reject any request lacking §9.1 device signature;
                        // remain fail-closed until FP-4 delivers client+server §9.1 signature verification.
                        if (!body
                            || typeof body !== "object"
                            || Array.isArray(body)
                            || typeof body.signed_by_device !== "string"
                            || typeof body.signature !== "string") {
                            writeJson(response, 400, { errcode: "EC_INVALID_REQUEST" });
                            return;
                        }
                        writeJson(response, 503, { errcode: "EC_IDENTITY_UNAVAILABLE" });
                        return;
                    }
                    // PREVIEW SPEC DEVIATION (split_preview_closed only): allow legacy Bearer revoke_device
                    // across beginIntent -> M4 fence -> finalize for closed acceptance verification.
                    try {
                        const result = await splitAuthority.coordination.transitionSession(
                            token,
                            "revoke_device",
                            body,
                            splitAuthority.peer,
                        );
                        streamRegistry.closeDevice(authentication.accountId, body.target_device_id);
                        writeJson(response, 200, result);
                        return;
                    } catch (error) {
                        writeSplitTransitionError(response, error);
                        return;
                    }
                }

                const isSplitRoster = request.method === "GET" && /^\/ecas\/v1\/devices\/([^/]+)\/roster$/u.test(url.pathname);
                const isSplitEndorsement = request.method === "POST" && url.pathname === "/ecas/v1/devices/link/endorsement";
                if ((isSplitRoster || isSplitEndorsement) && !scopeClaimAllows(authentication.scope, "eccp:room:read")) {
                    writeJson(response, 403, { errcode: "EC_ROSTER_ACCESS_DENIED" });
                    return;
                }
                const pendingRefusal = await checkPendingSplitIntent(authentication.accountId, authentication.deviceId);
                if (pendingRefusal) {
                    writeJson(response, pendingRefusal.status, pendingRefusal.body);
                    return;
                }
            }

            // PREVIEW DEVICE-ADD-1：既有設備端（設備清單、待核准清單、認領、核准、拒絕）；即時授權經 AUTHZ-1 readLiveAuthority。
            const deviceLinkHandlers = {
                "GET /ecas/v1/devices": () => listAccountDevices({ pool, authentication }),
                "GET /ecas/v1/devices/link/requests": () => listDeviceLinkRequests({ pool, authentication }),
                "POST /ecas/v1/devices/link/endorsement": (body) => withSplitAdmission(() => readPairEndorsement({
                    pool,
                    authentication,
                    body,
                    roomContext: effectiveRoomContext,
                    coordinated: isCoordinated,
                })),
                "POST /ecas/v1/devices/link/claim": (body) => claimDeviceLink({ pool, authentication, body }),
                "POST /ecas/v1/devices/link/approve": (body) => approveDeviceLink({ pool, authentication, body }),
                "POST /ecas/v1/devices/link/reject": (body) => rejectDeviceLink({ pool, authentication, body }),
            };
            const deviceLinkRoute = `${request.method} ${url.pathname}`;
            if (Object.hasOwn(deviceLinkHandlers, deviceLinkRoute)) {
                response.setHeader("cache-control", "no-store");
                const result = await deviceLinkHandlers[deviceLinkRoute](request.method === "POST" ? await readJson(request) : undefined);
                writeJson(response, result.httpStatus, result.responseBody);
                return;
            }

            // PREVIEW：本地 roster；沿用 JWT 邊界，不觸發聯邦轉發。
            const rosterMatch = /^\/ecas\/v1\/devices\/([^/]+)\/roster$/u.exec(url.pathname);
            if (request.method === "GET" && rosterMatch) {
                response.setHeader("cache-control", "no-store");
                const targetAccountId = decodeURIComponent(rosterMatch[1]);
                const result = await withSplitAdmission(() => readDeviceRoster({
                    pool,
                    accountId: authentication.accountId,
                    deviceId: authentication.deviceId,
                    embeddedAuthorityVersion: authentication.tokenVersion,
                    targetAccountId,
                    maxFanoutDevicesPerAccount: activeConfigurationSnapshot.max_fanout_devices_per_account,
                    roomContext: effectiveRoomContext,
                    coordinated: isCoordinated,
                }));
                writeJson(response, result.httpStatus, result.responseBody);
                return;
            }

            if (request.method === "GET" && url.pathname === "/ecas/v1/prekeys/status") {
                const result = await getEposyncPreKeyStatus({
                    pool,
                    accountId: authentication.accountId,
                    deviceId: authentication.deviceId,
                    embeddedAuthorityVersion: authentication.tokenVersion,
                    queryEntries: [...url.searchParams.entries()],
                });
                writeJson(response, result.httpStatus, result.responseBody);
                return;
            }

            if (request.method === "POST" && url.pathname === "/ecas/v1/prekeys/upload") {
                const body = await readJson(request);
                const result = await uploadEposyncPreKeys({
                    pool,
                    accountId: authentication.accountId,
                    deviceId: authentication.deviceId,
                    embeddedAuthorityVersion: authentication.tokenVersion,
                    body,
                    securityPosture: activeConfigurationSnapshot.security_posture,
                });
                writeJson(response, result.httpStatus, result.responseBody);
                return;
            }

            const preKeyBundlePrefix = "/ecas/v1/prekeys/bundle/";
            if (request.method === "GET" && url.pathname.startsWith(preKeyBundlePrefix)) {
                const result = await claimEposyncPreKeyBundle({
                    pool,
                    accountId: authentication.accountId,
                    deviceId: authentication.deviceId,
                    embeddedAuthorityVersion: authentication.tokenVersion,
                    responderDeviceId: url.pathname.slice(preKeyBundlePrefix.length),
                    queryEntries: [...url.searchParams.entries()],
                    governanceProfile: activeConfigurationSnapshot.governance_profile,
                    securityPosture: activeConfigurationSnapshot.security_posture,
                });
                writeJson(response, result.httpStatus, result.responseBody);
                return;
            }

            if (request.method === "POST" && url.pathname === "/ecas/v1/logout_all") {
                await readJson(request);
                const result = await logoutAllAccountSessions({
                    pool,
                    accountId: authentication.accountId,
                    deviceId: authentication.deviceId,
                    embeddedAuthorityVersion: authentication.tokenVersion,
                    beforeCompareAndCommit: () => waitForRevocationRaceTurn(request),
                });
                if (!result.accepted) {
                    writeTeardownRefusal(response, result);
                    return;
                }
                streamRegistry.closeAccount(authentication.accountId);
                writeJson(response, result.httpStatus, result.responseBody);
                return;
            }

            if (request.method === "POST" && url.pathname === "/ecas/v1/account/terminate") {
                await readJson(request);
                const result = await terminateAccount({
                    pool,
                    accountId: authentication.accountId,
                    deviceId: authentication.deviceId,
                    embeddedAuthorityVersion: authentication.tokenVersion,
                    beforeCompareAndCommit: () => waitForRevocationRaceTurn(request),
                });
                if (!result.accepted) {
                    writeTeardownRefusal(response, result);
                    return;
                }
                streamRegistry.closeAccount(authentication.accountId);
                writeJson(response, result.httpStatus, result.responseBody);
                return;
            }

            if (request.method === "POST" && url.pathname === "/ecas/v1/account/idle_timeout") {
                const body = await readJson(request);
                const result = await changeIdleWindow({
                    pool,
                    accountId: authentication.accountId,
                    deviceId: authentication.deviceId,
                    embeddedAuthorityVersion: authentication.tokenVersion,
                    requestedDays: body.device_idle_timeout_days,
                    currentPassword: body.current_password,
                });
                writeAdapterResult(response, result, ({ committedDays }) => ({
                    device_idle_timeout_days: committedDays,
                }));
                return;
            }

            if (request.method === "GET" && url.pathname === "/ecas/v1/account/protected") {
                await waitForRevocationRaceTurn(request);
                const includeIdentity = url.searchParams.get("identity") === "1";
                const result = await admitAccessRequest({
                    pool,
                    accountId: authentication.accountId,
                    deviceId: authentication.deviceId,
                    embeddedAuthorityVersion: authentication.tokenVersion,
                    materializeProtectedResponse: async () => includeIdentity
                        ? {
                            ok: true,
                            account_id: authentication.accountId,
                            device_id: authentication.deviceId,
                            // Minimal viable v1 scope claim carried through for
                            // downstream silo enforcement (token-scopes.mjs).
                            scope: authentication.scope ?? "",
                        }
                        : { ok: true },
                });
                writeAdapterResult(response, result, ({ protectedResponse }) => protectedResponse);
                return;
            }

            if (request.method === "POST" && url.pathname === "/ecas/v1/revoke_device") {
                const body = await readJson(request);
                if (Object.hasOwn(body, "wipe")) {
                    writeJson(response, 400, { errcode: "EC_REMOTE_WIPE_UNSUPPORTED" });
                    return;
                }
                const result = await revokeEposyncDevice({
                    pool,
                    accountId: authentication.accountId,
                    initiatorDeviceId: authentication.deviceId,
                    embeddedAuthorityVersion: authentication.tokenVersion,
                    requestId: body.request_id,
                    targetDeviceId: body.target_device_id,
                    beforeCompareAndCommit: (attemptIndex) => waitForRevocationRaceTurn(request, attemptIndex),
                });
                if (!result.accepted) {
                    writeTeardownRefusal(response, result);
                    return;
                }
                if (result.committedDeviceRevocation) {
                    streamRegistry.closeDevice(authentication.accountId, body.target_device_id);
                }
                writeJson(response, result.httpStatus, result.responseBody);
                return;
            }

            if (request.method === "GET" && url.pathname === "/eposync/v1/stream") {
                const roomId = url.searchParams.get("room_id");
                if (!roomId) {
                    writeJson(response, 400, { errcode: "EC_ROOM_ID_REQUIRED" });
                    return;
                }
                const writer=splitAuthority?.eposyncWriter;
                const token=request.headers.authorization.slice(7);
                if (isCoordinated && !writer) {
                    writeJson(response,503,{errcode:"EC_IDENTITY_UNAVAILABLE"});
                    return;
                }
                let roomAuthority;
                if (writer) {
                    try {roomAuthority=await writer.roomAuthority(token,roomId);}
                    catch {writeJson(response,503,{errcode:"EC_IDENTITY_UNAVAILABLE"});return;}
                }
                const result = await admitEposyncStream({
                    pool,
                    roomAuthority,
                    accountId: authentication.accountId,
                    deviceId: authentication.deviceId,
                    embeddedAuthorityVersion: authentication.tokenVersion,
                    roomId,
                    requestedCursor: url.searchParams.get("since"),
                });
                if (!result.accepted) {
                    writeAdapterResult(response, result, () => ({}));
                    return;
                }
                response.writeHead(200, {
                    "cache-control": "no-cache",
                    "connection": "keep-alive",
                    "content-type": "text/event-stream; charset=utf-8",
                    "x-accel-buffering": "no",
                });
                response.flushHeaders();
                let closed = false;
                let eventPollBusy = false;
                let eventPollTimer;
                let heartbeatBusy = false;
                let heartbeatTimer;
                let lastDeliveredSequence = result.afterSequence;
                let unregister = () => {};
                const closeStream = () => {
                    if (closed) {
                        return;
                    }
                    closed = true;
                    clearInterval(eventPollTimer);
                    clearInterval(heartbeatTimer);
                    unregister();
                    response.end();
                };
                const deliverEvent = async (event) => {
                    if (closed || !authenticate(request, issuerKeyring).accepted || response.writableNeedDrain) {
                        closeStream();
                        return false;
                    }
                    if (writer) {
                        try {
                            await writer.deliver({token,event,sink:response});
                            lastDeliveredSequence=BigInt(event.sequence);
                            return true;
                        } catch {
                            closeStream();
                            return false;
                        }
                    }
                    const authority = await recheckEposyncStreamAuthority({
                        pool, roomId,
                        accountId: authentication.accountId,
                        deviceId: authentication.deviceId,
                        embeddedAuthorityVersion: authentication.tokenVersion,
                    });
                    if (closed) {
                        return false;
                    }
                    if (!authority.accepted) {
                        closeStream();
                        return false;
                    }
                    const payload = {
                        event_id: event.event_id,
                        room_id: event.room_id,
                        ...JSON.parse(event.payload_json),
                    };
                    const cursor = await issueEposyncCursor({ pool, roomId, sequence: event.sequence });
                    if (closed) return false;
                    const frame = `id: ${cursor}\ndata: ${JSON.stringify(payload)}\n\n`;
                    if (response.writableLength + Buffer.byteLength(frame) > 1024 * 1024) {
                        closeStream();
                        return false;
                    }
                    response.write(frame);
                    lastDeliveredSequence = BigInt(event.sequence);
                    await recheckEposyncStreamAuthority({
                        pool, roomId, accountId: authentication.accountId, deviceId: authentication.deviceId,
                        embeddedAuthorityVersion: authentication.tokenVersion, recordActivity: true,
                    });
                    return true;
                };
                unregister = streamRegistry.register({
                    accountId: authentication.accountId,
                    deviceId: authentication.deviceId,
                    close: closeStream,
                });
                response.once("close", closeStream);
                heartbeatTimer = setInterval(async () => {
                    if (closed || heartbeatBusy) {
                        return;
                    }
                    heartbeatBusy = true;
                    try {
                        if (!authenticate(request, issuerKeyring).accepted || response.writableNeedDrain) {
                            closeStream();
                            return;
                        }
                        const fresh=await writer?.roomAuthority(token,roomId);
                        if (writer && roomId.startsWith("osr_") && (!fresh.epoch || fresh.epoch!==roomAuthority.epoch)) {
                            closeStream();
                            return;
                        }
                        const authority = await recheckEposyncStreamAuthority({
                            pool, roomId:fresh?.epoch?null:roomId,
                            accountId: authentication.accountId,
                            deviceId: authentication.deviceId,
                            embeddedAuthorityVersion: authentication.tokenVersion,
                        });
                        if (!authority.accepted) {
                            closeStream();
                            return;
                        }
                        if (closed) {
                            return;
                        }
                        response.write(": ping\n\n");
                    } catch {
                        closeStream();
                    } finally {
                        heartbeatBusy = false;
                    }
                }, 15_000);
                for (const event of result.events) {
                    if (!await deliverEvent(event)) {
                        return;
                    }
                }
                if (closed) return;
                eventPollTimer = setInterval(async () => {
                    if (closed || eventPollBusy) {
                        return;
                    }
                    eventPollBusy = true;
                    try {
                        if (closed) {
                            return;
                        }
                        const events = await readEposyncEventsAfter({
                            pool,
                            roomId,
                            afterSequence: lastDeliveredSequence,
                        });
                        for (const event of events) {
                            if (!await deliverEvent(event)) {
                                return;
                            }
                        }
                    } catch {
                        closeStream();
                    } finally {
                        eventPollBusy = false;
                    }
                }, EPOSYNC_EVENT_POLL_MS);
                return;
            }

            writeJson(response, 404, { errcode: "EC_NOT_FOUND" });
        } catch(error) {
            if (!response.headersSent) {
                if (error?.code === "EC_IDENTITY_UNAVAILABLE") return writeJson(response, 503, { errcode: error.code });
                writeJson(response, 400, { errcode: "EC_INVALID_REQUEST" });
            } else {
                response.destroy();
            }
        }
    });
    if (splitProfile) {
        const originalListen = server.listen.bind(server);
        server.listen = (...args) => {
            const hostArg = typeof args[0] === "object" && args[0] !== null
                ? args[0].host
                : typeof args[1] === "string"
                    ? args[1]
                    : undefined;
            if (splitProfile.profile === SPLIT_DEPLOYMENT_PROFILES.SPLIT_PREVIEW_CLOSED
                && (hostArg === undefined || !isLoopbackBindAddress(hostArg))) {
                throw Object.assign(
                    new Error("EC_PREVIEW_PUBLIC_INGRESS_FORBIDDEN: split_preview_closed requires explicit loopback bind"),
                    { code: "EC_PREVIEW_PUBLIC_INGRESS_FORBIDDEN" },
                );
            }
            return originalListen(...args);
        };
    }
    server.reloadConfiguration = (options) => {
        const candidate = loadTypedConfigurationSnapshot(options);
        const candidateFacade = createTypedConfigurationReadFacade(candidate, { mutationProbe: configurationMutationProbe });
        // PREVIEW：所有可失敗工作先完成，之後同一同步區段發布完整快照。
        configurationSnapshot = candidate;
        configuration = candidateFacade;
    };
    return server;
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
    const databaseUrl = process.env.M2_AAA_DATABASE_URL;
    const instanceId = process.env.M2_AAA_POSTGRES_INSTANCE_ID;
    let issuerKeyring;
    let configurationSnapshot;
    try {
        issuerKeyring = readIssuerKeyringFromEnvironment(process.env);
    } catch (error) {
        process.stderr.write(`EC_ISSUER_KEYRING_INVALID: ${error.message}\n`);
        process.exitCode = 1;
    }
    try {
        configurationSnapshot = loadTypedConfigurationSnapshot();
    } catch (error) {
        process.stderr.write(`${error.message}\n`);
        process.exitCode = 1;
    }
    if (issuerKeyring && configurationSnapshot) {
        const pool = createDatabasePool({ databaseUrl, instanceId });
        await runMigrations(pool);
        const server = createAccountAccessAuthorityServer({
            pool,
            issuerKeyring,
            configurationSnapshot,
        });
        installTypedConfigurationReloadHandler(server);
        server.on("close", () => pool.end());
        server.listen(
            Number(process.env.M2_AAA_PORT ?? 0),
            process.env.M2_AAA_BIND_ADDR ?? "127.0.0.1",
            () => {
            process.stdout.write(`${JSON.stringify({ listening: true, port: server.address().port })}\n`);
            },
        );
    }
}
