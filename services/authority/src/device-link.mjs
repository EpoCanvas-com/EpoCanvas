// PREVIEW DEVICE-ADD-1（ALPHA-1-DEVICE-ADD-1-20261107）：§16 Path A／§16.1 場景 A 新增第二台以後的設備（ECAS 端）。
// 流程：新設備以密碼（start）＋TOTP（request）重新認證並送出自有公鑰與首批 PreKey → pending（不在 device_registrations）
// → 既有設備認領（claim，ECAS 雙向中轉兩端 Device Encryption 公鑰，兩端顯示 SAS12）→ 既有設備在 Worker 內以 OOB 碼加密
// RK seed 為 ETV1 並以 Device Identity Key 簽核准（approve）→ 新設備取 ETV1、匯入 RK、回金鑰確認標籤（complete）→ 同一交易
// 插入 active 設備列＋身分＋SPK／OPK＋權杖。ECAS 只看得到公鑰、ETV1 密文與雜湊，看不到 OOB 碼、RK 或任何私鑰。
// - 規格：ECCP L12574-L12600、L12688-L12730、L12784-L12799、L12829-L12858、L398-L412、L17944-L17990、L8489-L8492。
// - PREVIEW 自定（規格無）：核准簽章域分離 RFC 8785 preimage、金鑰確認承諾、10 分鐘期限、±300 秒核准戳記；見 REPORTS 設計段。
// - bearer 端點的帳號／版本／設備／閒置判定一律經 AUTHZ-1 readLiveAuthority；所有拒絕都在狀態變更之前（交易回滾）。
// - 錯誤碼只用規格或既有實作已有者；建議新增碼登記於 STRICT-COMPLETION-BACKLOG。不構成任何 Phase／批次完成證據；未簽發；無 secure 宣稱。
import { createHash, createPublicKey, randomBytes, randomUUID, timingSafeEqual, verify } from "node:crypto";

import { parseUuidV7 } from "../../../shared/eccp/eccp-identifiers.mjs";
import { readLiveAuthority } from "./local-authorization.mjs";
import { canonicalizeJcsBytes } from "../../../shared/eccp/rfc8785-jcs.mjs";
import { submitFinalTotp } from "./account-access-authority.mjs";
import { buildTranscript112, checkEtv1ScenarioAContext, ETV1_A_FIXED_OCTETS, ETV1_A_MAX_CIPHERTEXT_OCTETS, parseEtv1ScenarioA } from "./etv1-scenario-a.mjs";
import { insertInitialDevicePreKeys, validateInitialDevicePreKeys } from "./eposync-prekey.mjs";
import { verifyPasswordStep } from "./password-verifier.mjs";
import { ownerSessionScopeClaim } from "./token-scopes.mjs";
import { issueAccessToken } from "./token-wire.mjs";

export const DEVICE_LINK_TTL_SECONDS = 600;
export const DEVICE_LINK_APPROVE_DOMAIN = "ECCP-DEVICE-LINK-APPROVE-PREVIEW-v1";
export const DEVICE_LINK_COMMIT_DOMAIN = "ECCP-DEVICE-LINK-COMMIT-PREVIEW-v1";
/** 所有者裁決（2026-11-05）第 3 條：時鐘容差取固定保守上限 300 秒。 */
const APPROVAL_SKEW_MS = 300_000n;
const ED25519_SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");
const UUID_V4 = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/u;
const TERMINAL_STATES = new Set(["completed", "rejected", "aborted"]);
const LINK_COLUMNS = `
    link_id, account_id, new_device_id, token_version, state, transfer_request_id::text AS transfer_request_id,
    link_secret_hash, new_device_encryption_key_public, new_identity_key_public, prekey_upload,
    approver_device_id, approver_device_encryption_key_public, approver_identity_key_public,
    etv1, etv1_sha256, confirmation_commitment, approval_signature, approved_at_ms,
    endorsement_signature, witness_commitment, completion_witness, completion_signature,
    floor(extract(epoch FROM created_at) * 1000)::bigint AS created_at_ms,
    floor(extract(epoch FROM expires_at) * 1000)::bigint AS expires_at_ms,
    expires_at <= clock_timestamp() AS expired,
    floor(extract(epoch FROM clock_timestamp()) * 1000)::bigint AS now_ms`;

function respond(httpStatus, responseBody) {
    return { httpStatus, responseBody };
}

function refusal(httpStatus, errcode, extra = {}) {
    return respond(httpStatus, { errcode, ...extra });
}

function isPlainObject(value) {
    if (value === null || typeof value !== "object" || Array.isArray(value)) {
        return false;
    }
    const prototype = Object.getPrototypeOf(value);
    return prototype === Object.prototype || prototype === null;
}

function hasExactFields(value, fields) {
    return isPlainObject(value)
        && Object.keys(value).length === fields.length
        && fields.every((field) => Object.hasOwn(value, field));
}

function isBoundedIdentifier(value) {
    return typeof value === "string"
        && value.length > 0
        && value === value.trim()
        && Buffer.byteLength(value, "utf8") <= 256
        && !/[\u0000-\u001f\u007f]/u.test(value);
}

/** 正規無填充 base64url，長度不符即 null。 */
function decodeBase64Url(value, { length, maxLength } = {}) {
    if (typeof value !== "string" || !/^[A-Za-z0-9_-]*$/u.test(value)) {
        return null;
    }
    const decoded = Buffer.from(value, "base64url");
    if (decoded.toString("base64url") !== value) {
        return null;
    }
    if (length !== undefined && decoded.length !== length) {
        return null;
    }
    if (maxLength !== undefined && (decoded.length === 0 || decoded.length > maxLength)) {
        return null;
    }
    return decoded;
}

function sha256(...parts) {
    const hash = createHash("sha256");
    for (const part of parts) {
        hash.update(part);
    }
    return hash.digest();
}

function sameBytes(left, right) {
    return Buffer.isBuffer(left) && Buffer.isBuffer(right) && left.length === right.length && timingSafeEqual(left, right);
}

function b64(bytes) {
    return Buffer.from(bytes).toString("base64url");
}

/** 核准簽章 preimage：UTF8(域) ‖ RFC 8785(10 欄)；欄位值一律取自伺服器紀錄，只有 ETV1、承諾與戳記來自請求本文。 */
export function buildDeviceLinkApprovalPreimage(fields) {
    return Buffer.concat([Buffer.from(DEVICE_LINK_APPROVE_DOMAIN, "utf8"), canonicalizeJcsBytes(fields)]);
}

// This signature authorizes one same-account device, conditional on a proof from the joining Worker.
function pairStatement(link, approval, commitment) {
    return {
        account_id: link.account_id, approver_device_id: link.approver_device_id, approver_identity_key: b64(link.approver_identity_key_public),
        new_device_id: link.new_device_id, new_identity_key: b64(link.new_identity_key_public), transfer_request_id: link.transfer_request_id,
        approval_signature: b64(approval), witness_commitment: b64(commitment),
    };
}

function verifyEd25519(publicKey, message, signature) {
    try {
        const key = createPublicKey({ key: Buffer.concat([ED25519_SPKI_PREFIX, publicKey]), format: "der", type: "spki" });
        return verify(null, message, key, signature);
    } catch {
        return false;
    }
}

async function transaction(pool, work) {
    const client = await pool.connect();
    try {
        await client.query("BEGIN");
        const { commit, result } = await work(client);
        await client.query(commit ? "COMMIT" : "ROLLBACK");
        return result;
    } catch (error) {
        await client.query("ROLLBACK").catch(() => {});
        throw error;
    } finally {
        client.release();
    }
}

const rollbackWith = (result) => ({ commit: false, result });

/**
 * bearer 端點閘門：先依 mvp-2 既有順序鎖帳號（FOR SHARE）與呼叫設備（FOR UPDATE，避免之後推進 last_authenticated_at 時升級鎖），
 * 再以 AUTHZ-1 readLiveAuthority 判定。閒置逾期時撤銷該設備工作階段並提交（§4.3.3 L4920-L4929）。
 */
async function liveGate(client, authentication) {
    await client.query(`
        SELECT 1
        FROM ecas_accounts AS account
        JOIN device_registrations AS device ON device.account_id = account.account_id AND device.device_id = $2
        WHERE account.account_id = $1
        FOR SHARE OF account FOR UPDATE OF device
    `, [authentication.accountId, authentication.deviceId]);
    const decision = await readLiveAuthority(client, authentication);
    if (decision.accepted) {
        return null;
    }
    if (decision.errcode === "EC_DEVICE_IDLE_EXPIRED") {
        await client.query(`
            UPDATE ecas_access_sessions SET state = 'revoked', revoked_at = clock_timestamp()
            WHERE account_id = $1 AND device_id = $2 AND state = 'active'
        `, [authentication.accountId, authentication.deviceId]);
        return { commit: true, result: refusal(401, decision.errcode, decision.errorFields) };
    }
    return rollbackWith(refusal(decision.httpStatus, decision.errcode, decision.errorFields));
}

/** 成功的已認證操作推進呼叫設備的閒置權威時間（ECCP-74-R27-IDLE-AUTHORITY-001）。 */
async function advanceIdleAuthority(client, authentication) {
    await client.query(`
        UPDATE device_registrations
        SET last_authenticated_at = GREATEST(last_authenticated_at, clock_timestamp())
        WHERE account_id = $1 AND device_id = $2
    `, [authentication.accountId, authentication.deviceId]);
}

async function lockLinkByTransfer(client, transferRequestId) {
    const result = await client.query(`SELECT ${LINK_COLUMNS} FROM ecas_device_link_requests WHERE transfer_request_id = $1 FOR UPDATE`, [transferRequestId]);
    return result.rows[0] ?? null;
}

/** 既有設備端的共用前置判定（順序固定）：不存在 → 他帳號 → 終局 → 到期。 */
function approverSideRefusal(link, authentication) {
    if (!link) {
        return refusal(404, "EC_DEVICE_NOT_FOUND");
    }
    if (link.account_id !== authentication.accountId) {
        return refusal(403, "EC_INVITEE_ACCOUNT_MISMATCH");
    }
    if (TERMINAL_STATES.has(link.state)) {
        return refusal(409, "EC_INVITE_REPLAY");
    }
    if (link.expired) {
        return refusal(410, "EC_INVITE_EXPIRED");
    }
    return null;
}

function claimView(link) {
    return {
        transfer_request_id: link.transfer_request_id,
        state: link.state,
        new_device_id: link.new_device_id,
        new_device_encryption_key_public: b64(link.new_device_encryption_key_public),
        new_identity_key_public: b64(link.new_identity_key_public),
        approver_device_id: link.approver_device_id,
        expires_at_ms: Number(link.expires_at_ms),
    };
}

function parseTransferOnly(body) {
    return hasExactFields(body, ["transfer_request_id"]) ? parseUuidV7(body.transfer_request_id) : null;
}

// ── 新設備端（未帶 bearer；以密碼＋TOTP 與 link_secret 認證）────────────────────────────────────────────────────

/** 第 1 步：密碼。只建立 password_verified 請求並指派伺服器 UUIDv4 device_id；不簽發任何權杖。 */
export async function startDeviceLink({ pool, body }) {
    const accountId = body?.account_id;
    const password = body?.password;
    if (!hasExactFields(body, ["account_id", "password"]) || !isBoundedIdentifier(accountId)
        || typeof password !== "string" || password.length === 0 || Buffer.byteLength(password, "utf8") > 1024) {
        return refusal(401, "EC_AUTHENTICATION_FAILED");
    }
    const account = (await pool.query(`
        SELECT account.token_version, password.password_hash
        FROM ecas_accounts AS account
        JOIN ecas_account_passwords AS password USING (account_id)
        JOIN ecas_totp_credentials AS credential USING (account_id)
        WHERE account.account_id = $1 AND account.account_state = 'active' AND credential.enrollment_state = 'active'
    `, [accountId])).rows[0];
    const verified = account ? await verifyPasswordStep(pool,accountId,account.password_hash,password) : false;
    if (!account || !verified) {
        return refusal(401, "EC_AUTHENTICATION_FAILED");
    }
    const linkId = randomUUID();
    const deviceId = randomUUID();
    const inserted = await pool.query(`
        INSERT INTO ecas_device_link_requests(link_id, account_id, new_device_id, token_version, state, expires_at)
        VALUES ($1, $2, $3, $4, 'password_verified', clock_timestamp() + make_interval(secs => $5::integer))
        RETURNING floor(extract(epoch FROM expires_at) * 1000)::bigint AS expires_at_ms
    `, [linkId, accountId, deviceId, account.token_version, DEVICE_LINK_TTL_SECONDS]);
    return respond(200, { link_id: linkId, device_id: deviceId, expires_at_ms: Number(inserted.rows[0].expires_at_ms) });
}

/**
 * 第 2 步：TOTP＋新設備公鑰＋首批 PreKey。重複／已撤銷金鑰與 transfer_request_id 在 TOTP 之前拒絕（不消耗 TOTP 步）；
 * TOTP 經既有 submitFinalTotp（防重放步、失敗鎖定），成功後才把請求推進為 pending 並回傳 link_secret（只存雜湊）。
 */
export async function requestDeviceLink({ pool, body, securityPosture }) {
    if (!hasExactFields(body, ["link_id", "totp_code", "transfer_request_id", "device_encryption_key_public", "prekeys"])) {
        return refusal(400, "EC_INVALID_REQUEST");
    }
    const transferRequestId = parseUuidV7(body.transfer_request_id);
    const deviceKey = decodeBase64Url(body.device_encryption_key_public, { length: 32 });
    if (typeof body.link_id !== "string" || !UUID_V4.test(body.link_id) || typeof body.totp_code !== "string"
        || !/^\d{6}$/u.test(body.totp_code) || transferRequestId === null || deviceKey === null) {
        return refusal(400, "EC_INVALID_REQUEST");
    }
    const link = (await pool.query(`SELECT ${LINK_COLUMNS} FROM ecas_device_link_requests WHERE link_id = $1`, [body.link_id])).rows[0];
    if (!link || link.state !== "password_verified" || link.expired) {
        return refusal(401, "EC_LOGIN_RESTART_REQUIRED");
    }
    const preKeys = validateInitialDevicePreKeys(body.prekeys, { securityPosture, nowMs: BigInt(link.now_ms) });
    if (!preKeys.accepted) {
        return respond(preKeys.httpStatus, preKeys.responseBody);
    }
    if (preKeys.value.deviceId !== link.new_device_id) {
        return refusal(403, "EC_DEVICE_BINDING_INVALID");
    }
    const identityKey = preKeys.value.identityKey;
    const conflict = (await pool.query(`
        SELECT
            (SELECT state FROM device_registrations WHERE device_encryption_key_public = $1) AS key_device_state,
            EXISTS (SELECT 1 FROM ecas_device_link_requests WHERE new_device_encryption_key_public = $1) AS key_linked,
            EXISTS (SELECT 1 FROM ecas_device_link_requests WHERE transfer_request_id = $2) AS transfer_used,
            (SELECT device.state FROM x3dh_device_identities AS identity
               JOIN device_registrations AS device USING (account_id, device_id)
              WHERE identity.identity_key_public = $3) AS identity_device_state,
            EXISTS (SELECT 1 FROM ecas_device_link_requests WHERE new_identity_key_public = $3) AS identity_linked
    `, [deviceKey, transferRequestId, identityKey])).rows[0];
    // §9.1 L8489-L8492、§23.4.9 規則 4、L8528「No reactivation」：已撤銷設備的公鑰不得再用於新的金鑰傳輸。
    if (conflict.key_device_state === "revoked" || conflict.identity_device_state === "revoked") {
        return refusal(409, "EC_DEVICE_REVOKED");
    }
    if (conflict.key_device_state !== null || conflict.key_linked || conflict.transfer_used) {
        return refusal(409, "EC_IDEMPOTENCY_CONFLICT");
    }
    if (conflict.identity_device_state !== null || conflict.identity_linked) {
        return refusal(400, "EC_X3DH_METADATA_MISMATCH");
    }

    const credential = (await pool.query(`
        SELECT secret FROM ecas_totp_credentials WHERE account_id = $1 AND enrollment_state = 'active'
    `, [link.account_id])).rows[0];
    if (!credential) {
        return refusal(401, "EC_LOGIN_RESTART_REQUIRED");
    }
    const submitted = await submitFinalTotp({
        pool,
        accountId: link.account_id,
        loginAttemptId: `link-${link.link_id}`,
        passwordStepVersion: BigInt(link.token_version),
        totpCode: body.totp_code,
        totpSecret: credential.secret,
    });
    if (!submitted.accepted) {
        return refusal(401, "EC_LOGIN_RESTART_REQUIRED");
    }

    const linkSecret = randomBytes(32);
    try {
        return await transaction(pool, async (client) => {
            const locked = (await client.query(`
                SELECT state, expires_at <= clock_timestamp() AS expired FROM ecas_device_link_requests WHERE link_id = $1 FOR UPDATE
            `, [link.link_id])).rows[0];
            if (!locked || locked.state !== "password_verified" || locked.expired) {
                return rollbackWith(refusal(401, "EC_LOGIN_RESTART_REQUIRED"));
            }
            await client.query(`
                UPDATE ecas_device_link_requests
                SET state = 'pending', transfer_request_id = $2, link_secret_hash = $3,
                    new_device_encryption_key_public = $4, new_identity_key_public = $5, prekey_upload = $6
                WHERE link_id = $1
            `, [link.link_id, transferRequestId, sha256(linkSecret), deviceKey, identityKey, JSON.stringify(body.prekeys)]);
            return {
                commit: true,
                result: respond(201, {
                    transfer_request_id: transferRequestId,
                    device_id: link.new_device_id,
                    link_secret: b64(linkSecret),
                    expires_at_ms: Number(link.expires_at_ms),
                }),
            };
        });
    } catch (error) {
        if (error?.code === "23505") {
            return refusal(409, "EC_IDEMPOTENCY_CONFLICT");
        }
        throw error;
    } finally {
        linkSecret.fill(0);
    }
}

/** link_secret 與 transfer_request_id 本文驗證；不合格者與查無、秘密不符同樣回 401（不區分，避免列舉）。 */
function parseNewDeviceCredential(body, extraFields = []) {
    if (!hasExactFields(body, ["transfer_request_id", "link_secret", ...extraFields])) {
        return null;
    }
    const transferRequestId = parseUuidV7(body.transfer_request_id);
    const secret = decodeBase64Url(body.link_secret, { length: 32 });
    return transferRequestId === null || secret === null ? null : { transferRequestId, secretHash: sha256(secret) };
}

/** 新設備輪詢：claimed 後交出核准設備公鑰（算 SAS12 與 ECDH），approved 後交出 ETV1 原位元組。不改任何狀態。 */
export async function readDeviceLinkStatus({ pool, body }) {
    const credential = parseNewDeviceCredential(body);
    const link = credential === null ? null
        : (await pool.query(`SELECT ${LINK_COLUMNS} FROM ecas_device_link_requests WHERE transfer_request_id = $1`, [credential.transferRequestId])).rows[0];
    if (!link || !sameBytes(Buffer.from(link.link_secret_hash), credential.secretHash)) {
        return refusal(401, "EC_LOGIN_RESTART_REQUIRED");
    }
    const state = !TERMINAL_STATES.has(link.state) && link.expired ? "expired" : link.state;
    const view = { transfer_request_id: link.transfer_request_id, state, device_id: link.new_device_id, expires_at_ms: Number(link.expires_at_ms) };
    if (state === "claimed" || state === "approved") {
        view.approver_device_id = link.approver_device_id;
        view.approver_device_encryption_key_public = b64(link.approver_device_encryption_key_public);
        view.approver_identity_key_public = b64(link.approver_identity_key_public);
    }
    if (state === "approved") {
        view.etv1 = b64(link.etv1);
        view.approved_at_ms = Number(link.approved_at_ms);
        view.approval_signature = b64(link.approval_signature);
        if (link.endorsement_signature) view.endorsement_signature = b64(link.endorsement_signature);
    }
    return respond(200, view);
}

/** 新設備中止（例如 ETV1 認證失敗＝配對碼不符）：終局 aborted 並清除封套。 */
export async function abortDeviceLink({ pool, body }) {
    const credential = parseNewDeviceCredential(body);
    if (credential === null) {
        return refusal(401, "EC_LOGIN_RESTART_REQUIRED");
    }
    return transaction(pool, async (client) => {
        const link = await lockLinkByTransfer(client, credential.transferRequestId);
        if (!link || !sameBytes(Buffer.from(link.link_secret_hash), credential.secretHash)) {
            return rollbackWith(refusal(401, "EC_LOGIN_RESTART_REQUIRED"));
        }
        if (TERMINAL_STATES.has(link.state)) {
            return rollbackWith(refusal(409, "EC_INVITE_REPLAY"));
        }
        await client.query(`
            UPDATE ecas_device_link_requests SET state = 'aborted', etv1 = NULL, ended_at = clock_timestamp() WHERE link_id = $1
        `, [link.link_id]);
        return { commit: true, result: respond(200, { transfer_request_id: link.transfer_request_id, state: "aborted" }) };
    });
}

/**
 * 最後一步：新設備提交金鑰確認標籤。同一交易：帳號鎖（與 logout_all／權杖發行同序）→ 請求鎖 → 判定 → 插入 active 設備列、
 * 身分、SPK、OPK → 實體化 TOTP 步建立的發行列 → 簽發綁定新 device_id 的權杖 → 請求 completed 並清除 ETV1。
 */
export async function completeDeviceLink({ pool, body, issuerKeyring, securityPosture }) {
    const extended = isPlainObject(body) && Object.hasOwn(body, "completion_signature");
    const credential = parseNewDeviceCredential(body, extended ? ["confirmation_tag", "completion_signature"] : ["confirmation_tag"]);
    const tag = credential === null ? null : decodeBase64Url(body.confirmation_tag, { length: 32 });
    if (credential === null || tag === null) {
        return refusal(400, "EC_INVALID_REQUEST");
    }
    const owner = (await pool.query("SELECT account_id FROM ecas_device_link_requests WHERE transfer_request_id = $1", [credential.transferRequestId])).rows[0];
    if (!owner) {
        return refusal(401, "EC_LOGIN_RESTART_REQUIRED");
    }
    try {
        return await transaction(pool, async (client) => {
            const account = (await client.query(`
                SELECT account_state, token_version FROM ecas_accounts WHERE account_id = $1 FOR UPDATE
            `, [owner.account_id])).rows[0];
            const link = await lockLinkByTransfer(client, credential.transferRequestId);
            if (!link || !sameBytes(Buffer.from(link.link_secret_hash), credential.secretHash)) {
                return rollbackWith(refusal(401, "EC_LOGIN_RESTART_REQUIRED"));
            }
            if (TERMINAL_STATES.has(link.state)) {
                return rollbackWith(refusal(409, "EC_INVITE_REPLAY"));
            }
            if (link.expired) {
                return rollbackWith(refusal(410, "EC_INVITE_EXPIRED"));
            }
            if (link.state !== "approved") {
                return rollbackWith(refusal(409, "EC_INVITE_REDEMPTION_PENDING"));
            }
            if (!account || account.account_state !== "active" || BigInt(account.token_version) !== BigInt(link.token_version)) {
                return rollbackWith(refusal(401, "EC_LOGIN_RESTART_REQUIRED"));
            }
            const approver = (await client.query(`
                SELECT state FROM device_registrations WHERE account_id = $1 AND device_id = $2 FOR SHARE
            `, [link.account_id, link.approver_device_id])).rows[0];
            if (approver?.state !== "active") {
                return rollbackWith(refusal(409, "EC_DEVICE_REVOKED"));
            }
            if (!sameBytes(sha256(Buffer.from(DEVICE_LINK_COMMIT_DOMAIN, "utf8"), tag), Buffer.from(link.confirmation_commitment))) {
                return rollbackWith(refusal(403, "EC_ETV1_AEAD_AUTH_FAILED"));
            }
            let witness = null;
            let completion = null;
            if (extended) {
                completion = decodeBase64Url(body.completion_signature, { length: 64 });
                if (!completion || !link.endorsement_signature) return rollbackWith(refusal(400, "EC_INVITE_SIGNATURE_INVALID"));
                witness = sha256(Buffer.from("ECCP-PAIR-WITNESS-PREVIEW-v1"), tag, link.approval_signature);
                const preimage = Buffer.concat([Buffer.from("ECCP-PAIR-COMPLETE-PREVIEW-v1"), link.endorsement_signature, witness]);
                if (!sameBytes(sha256(witness), link.witness_commitment) || !verifyEd25519(link.new_identity_key_public, preimage, completion))
                    return rollbackWith(refusal(400, "EC_INVITE_SIGNATURE_INVALID"));
            }
            const preKeys = validateInitialDevicePreKeys(link.prekey_upload, { securityPosture, nowMs: BigInt(link.now_ms) });
            if (!preKeys.accepted) {
                return rollbackWith(respond(preKeys.httpStatus, preKeys.responseBody));
            }
            const issuance = await client.query(`
                UPDATE account_access_issuances SET materialized_at = clock_timestamp()
                WHERE account_id = $1 AND login_attempt_id = $2 AND token_version = $3 AND materialized_at IS NULL
            `, [link.account_id, `link-${link.link_id}`, link.token_version]);
            if (issuance.rowCount !== 1) {
                return rollbackWith(refusal(401, "EC_LOGIN_RESTART_REQUIRED"));
            }
            await client.query(`
                INSERT INTO device_registrations(account_id, device_id, device_encryption_key_public, state)
                VALUES ($1, $2, $3, 'active')
            `, [link.account_id, link.new_device_id, link.new_device_encryption_key_public]);
            await insertInitialDevicePreKeys(client, { accountId: link.account_id, deviceId: link.new_device_id, value: preKeys.value });
            await client.query(`
                UPDATE ecas_device_link_requests SET state = 'completed', etv1 = NULL, ended_at = clock_timestamp(),
                    completion_witness = $2, completion_signature = $3 WHERE link_id = $1
            `, [link.link_id, witness, completion]);
            const accessToken = issueAccessToken({
                accountId: link.account_id,
                deviceId: link.new_device_id,
                tokenVersion: BigInt(link.token_version),
                issuerKeyring,
                expiresAtSeconds: Math.floor(Date.now() / 1000) + 3600,
                scope: await ownerSessionScopeClaim(client),
            });
            return {
                commit: true,
                result: respond(200, { token_type: "Bearer", access_token: accessToken, account_id: link.account_id, device_id: link.new_device_id }),
            };
        });
    } catch (error) {
        if (error?.code === "23505") {
            return refusal(409, "EC_IDEMPOTENCY_CONFLICT");
        }
        throw error;
    }
}

// ── 既有設備端（bearer；AUTHZ-1 即時授權）─────────────────────────────────────────────────────────────────

async function selectCompletedPairEndorsement(client, targetAccountId, targetDeviceId, coordinated) {
    const pendingClause = coordinated
        ? `AND NOT EXISTS (
               SELECT 1 FROM authority_intents p
               WHERE p.account_id = l.account_id
                 AND (p.device_id IS NULL OR p.device_id = l.approver_device_id OR p.device_id = l.new_device_id)
                 AND p.confirmation IS NULL
           )`
        : "";
    return (await client.query(`SELECT l.account_id,l.transfer_request_id,l.approver_device_id,l.approver_identity_key_public,
            l.new_device_id,l.new_identity_key_public,l.approval_signature,l.witness_commitment,l.endorsement_signature,
            l.completion_witness,l.completion_signature FROM ecas_device_link_requests l
        JOIN ecas_accounts account ON account.account_id=l.account_id AND account.account_state='active'
        JOIN device_registrations a ON a.account_id=l.account_id AND a.device_id=l.approver_device_id
        JOIN device_registrations b ON b.account_id=l.account_id AND b.device_id=l.new_device_id
        JOIN x3dh_device_identities ia ON ia.account_id=a.account_id AND ia.device_id=a.device_id
        JOIN x3dh_device_identities ib ON ib.account_id=b.account_id AND ib.device_id=b.device_id
        WHERE l.account_id=$1 AND l.new_device_id=$2 AND l.state='completed' AND l.completion_signature IS NOT NULL
          AND a.state='active' AND a.revoked_at IS NULL AND b.state='active' AND b.revoked_at IS NULL
          AND ia.identity_key_public=l.approver_identity_key_public AND ib.identity_key_public=l.new_identity_key_public
          ${pendingClause}
        FOR SHARE OF account,a,b,ia,ib`, [targetAccountId, targetDeviceId])).rows[0];
}

async function callerPendingRefusal(client, authentication, coordinated) {
    if (!coordinated) return null;
    const pending = await client.query(`
        SELECT 1 FROM authority_intents
        WHERE account_id = $1 AND (device_id IS NULL OR device_id = $2) AND confirmation IS NULL
        LIMIT 1
    `, [authentication.accountId, authentication.deviceId]);
    return pending.rowCount > 0 ? rollbackWith(refusal(403, "EC_TOKEN_OBSOLETE")) : null;
}

function formatEndorsementBody(row) {
    return {
        ...pairStatement(row, row.approval_signature, row.witness_commitment),
        endorsement_signature: b64(row.endorsement_signature),
        completion_witness: b64(row.completion_witness),
        completion_signature: b64(row.completion_signature),
    };
}

function roomContextUnavailable() {
    return Object.assign(new Error("room context unavailable"), {
        status: 503,
        code: "EC_IDENTITY_UNAVAILABLE",
    });
}

export async function readPairEndorsement({ pool, authentication, body, roomContext, coordinated = false }) {
    if (!hasExactFields(body, ["account_id", "device_id", "opaque_room_ref"])
        || !isBoundedIdentifier(body.account_id) || !isBoundedIdentifier(body.device_id))
        return refusal(400, "EC_INVALID_REQUEST");
    const raw = typeof body.opaque_room_ref === "string" && body.opaque_room_ref.startsWith("osr_")
        ? decodeBase64Url(body.opaque_room_ref.slice(4), { length: 32 }) : null;
    if (body.opaque_room_ref !== null && (!raw || "osr_" + raw.toString("base64url") !== body.opaque_room_ref)) {
        return refusal(400, "EC_INVALID_REQUEST");
    }

    const firstOutcome = await transaction(pool, async (client) => {
        const denied = await liveGate(client, authentication);
        if (denied) return denied;
        const pendingDenied = await callerPendingRefusal(client, authentication, coordinated);
        if (pendingDenied) return pendingDenied;
        if (body.account_id === authentication.accountId) {
            const row = await selectCompletedPairEndorsement(client, body.account_id, body.device_id, coordinated);
            if (!row) return rollbackWith(refusal(404, "EC_DEVICE_NOT_FOUND"));
            await advanceIdleAuthority(client, authentication);
            return { commit: true, result: respond(200, formatEndorsementBody(row)) };
        }
        return { commit: false, result: null };
    });
    if (firstOutcome !== null) {
        return firstOutcome;
    }
    if (!raw) {
        return refusal(403, "EC_ROSTER_ACCESS_DENIED");
    }
    if (!roomContext) {
        throw roomContextUnavailable();
    }
    let permitted;
    if (typeof roomContext.endorsementContext === "function") {
        const contextResult = await roomContext.endorsementContext(authentication.accountId, body.account_id, body.opaque_room_ref);
        if (typeof contextResult?.permitted !== "boolean") throw roomContextUnavailable();
        permitted = contextResult.permitted;
    } else if (typeof roomContext.endorsement === "function") {
        const directPermitted = await roomContext.endorsement(authentication.accountId, body.account_id, body.opaque_room_ref);
        if (typeof directPermitted !== "boolean") throw roomContextUnavailable();
        permitted = directPermitted;
    } else {
        throw roomContextUnavailable();
    }
    if (!permitted) {
        return refusal(403, "EC_ROSTER_ACCESS_DENIED");
    }

    return transaction(pool, async (client) => {
        const denied = await liveGate(client, authentication);
        if (denied) return denied;
        const pendingDenied = await callerPendingRefusal(client, authentication, coordinated);
        if (pendingDenied) return pendingDenied;
        const row = await selectCompletedPairEndorsement(client, body.account_id, body.device_id, coordinated);
        if (!row) return rollbackWith(refusal(404, "EC_DEVICE_NOT_FOUND"));
        await advanceIdleAuthority(client, authentication);
        return { commit: true, result: respond(200, formatEndorsementBody(row)) };
    });
}

/** 設定頁設備清單：本帳號全部設備（含已撤銷），current 標記呼叫設備。 */
export async function listAccountDevices({ pool, authentication }) {
    return transaction(pool, async (client) => {
        const refused = await liveGate(client, authentication);
        if (refused) {
            return refused;
        }
        const devices = (await client.query(`
            SELECT device_id, state,
                   floor(extract(epoch FROM registered_at) * 1000)::bigint AS registered_at_ms,
                   floor(extract(epoch FROM last_authenticated_at) * 1000)::bigint AS last_authenticated_at_ms,
                   floor(extract(epoch FROM revoked_at) * 1000)::bigint AS revoked_at_ms
            FROM device_registrations
            WHERE account_id = $1
            ORDER BY registered_at, device_id COLLATE "C"
        `, [authentication.accountId])).rows;
        await advanceIdleAuthority(client, authentication);
        return {
            commit: true,
            result: respond(200, {
                devices: devices.map((device) => ({
                    device_id: device.device_id,
                    state: device.state,
                    current: device.device_id === authentication.deviceId,
                    registered_at_ms: Number(device.registered_at_ms),
                    last_authenticated_at_ms: Number(device.last_authenticated_at_ms),
                    revoked_at_ms: device.revoked_at_ms === null ? null : Number(device.revoked_at_ms),
                })),
            }),
        };
    });
}

/** 核准方清單：未到期、已過密碼＋TOTP 的請求（含終局，供舊設備顯示結果）；認領前不暴露新設備公鑰。 */
export async function listDeviceLinkRequests({ pool, authentication }) {
    return transaction(pool, async (client) => {
        const refused = await liveGate(client, authentication);
        if (refused) {
            return refused;
        }
        const rows = (await client.query(`
            SELECT ${LINK_COLUMNS}
            FROM ecas_device_link_requests
            WHERE account_id = $1 AND state <> 'password_verified' AND expires_at > clock_timestamp()
            ORDER BY created_at, link_id
        `, [authentication.accountId])).rows;
        await advanceIdleAuthority(client, authentication);
        return {
            commit: true,
            result: respond(200, {
                requests: rows.map((link) => ({
                    transfer_request_id: link.transfer_request_id,
                    state: link.state,
                    new_device_id: link.new_device_id,
                    approver_device_id: link.approver_device_id,
                    ...(link.completion_signature ? { paired: true } : {}),
                    created_at_ms: Number(link.created_at_ms),
                    expires_at_ms: Number(link.expires_at_ms),
                })),
            }),
        };
    });
}

/** 認領：鎖定由此設備比對 SAS；ECAS 中轉雙方公鑰（§16.1 場景 A 步驟 2）。同一設備重送為冪等。 */
export async function claimDeviceLink({ pool, authentication, body }) {
    const transferRequestId = parseTransferOnly(body);
    if (transferRequestId === null) {
        return refusal(400, "EC_INVALID_REQUEST");
    }
    return transaction(pool, async (client) => {
        const refused = await liveGate(client, authentication);
        if (refused) {
            return refused;
        }
        const link = await lockLinkByTransfer(client, transferRequestId);
        const early = approverSideRefusal(link, authentication);
        if (early) {
            return rollbackWith(early);
        }
        if (link.state !== "pending") {
            if (link.state === "claimed" && link.approver_device_id === authentication.deviceId) {
                await advanceIdleAuthority(client, authentication);
                return { commit: true, result: respond(200, claimView(link)) };
            }
            return rollbackWith(refusal(409, "EC_INVITE_REPLAY"));
        }
        const approver = (await client.query(`
            SELECT device.device_encryption_key_public, identity.identity_key_public
            FROM device_registrations AS device
            LEFT JOIN x3dh_device_identities AS identity USING (account_id, device_id)
            WHERE device.account_id = $1 AND device.device_id = $2
        `, [authentication.accountId, authentication.deviceId])).rows[0];
        // transcript_112 以原始 UUIDv4 編碼 device_id（L12708-L12714）；核准簽章需已登記的 Device Identity 公鑰。
        if (!approver?.identity_key_public || !UUID_V4.test(authentication.deviceId)) {
            return rollbackWith(refusal(403, "EC_DEVICE_BINDING_INVALID"));
        }
        const updated = (await client.query(`
            UPDATE ecas_device_link_requests
            SET state = 'claimed', approver_device_id = $2, approver_device_encryption_key_public = $3,
                approver_identity_key_public = $4, claimed_at = clock_timestamp()
            WHERE link_id = $1
            RETURNING ${LINK_COLUMNS}
        `, [link.link_id, authentication.deviceId, approver.device_encryption_key_public, approver.identity_key_public])).rows[0];
        await advanceIdleAuthority(client, authentication);
        return { commit: true, result: respond(200, claimView(updated)) };
    });
}

/**
 * 核准：ETV1 結構（第 1 階段）→ 上下文（第 2 階段，transcript 由伺服器紀錄重建）→ 戳記新鮮度 → 認領設備 Ed25519 簽章。
 * 完全相同的重送回原結果；同一請求換內容重送 409 EC_IDEMPOTENCY_CONFLICT。
 */
export async function approveDeviceLink({ pool, authentication, body }) {
    const extended = isPlainObject(body) && Object.hasOwn(body, "endorsement_signature");
    const optional = extended ? ["endorsement_signature", "witness_commitment"] : [];
    if (!hasExactFields(body, ["transfer_request_id", "approved_at_ms", "confirmation_commitment", "etv1", "approval_signature", ...optional])) {
        return refusal(400, "EC_INVALID_REQUEST");
    }
    const transferRequestId = parseUuidV7(body.transfer_request_id);
    const commitment = decodeBase64Url(body.confirmation_commitment, { length: 32 });
    const signature = decodeBase64Url(body.approval_signature, { length: 64 });
    const endorsement = decodeBase64Url(body.endorsement_signature, { length: 64 });
    const witnessCommitment = decodeBase64Url(body.witness_commitment, { length: 32 });
    if (extended && (!endorsement || !witnessCommitment)) return refusal(400, "EC_INVALID_REQUEST");
    const etv1 = decodeBase64Url(body.etv1, { maxLength: ETV1_A_FIXED_OCTETS + ETV1_A_MAX_CIPHERTEXT_OCTETS + 1 });
    if (transferRequestId === null || commitment === null || signature === null || etv1 === null
        || !Number.isSafeInteger(body.approved_at_ms) || body.approved_at_ms < 0) {
        return refusal(400, "EC_INVALID_REQUEST");
    }
    const etv1Hash = sha256(etv1);
    return transaction(pool, async (client) => {
        const refused = await liveGate(client, authentication);
        if (refused) {
            return refused;
        }
        const link = await lockLinkByTransfer(client, transferRequestId);
        const early = approverSideRefusal(link, authentication);
        if (early) {
            return rollbackWith(early);
        }
        if (link.state === "pending") {
            return rollbackWith(refusal(409, "EC_INVITE_REDEMPTION_PENDING"));
        }
        if (link.approver_device_id !== authentication.deviceId) {
            return rollbackWith(refusal(409, "EC_INVITE_REPLAY"));
        }
        if (link.state === "approved") {
            const exact = sameBytes(Buffer.from(link.etv1_sha256), etv1Hash)
                && sameBytes(Buffer.from(link.approval_signature), signature)
                && sameBytes(Buffer.from(link.confirmation_commitment), commitment)
                && BigInt(link.approved_at_ms) === BigInt(body.approved_at_ms)
                && (extended ? sameBytes(link.endorsement_signature, endorsement) && sameBytes(link.witness_commitment, witnessCommitment)
                    : link.endorsement_signature === null);
            if (!exact) {
                return rollbackWith(refusal(409, "EC_IDEMPOTENCY_CONFLICT"));
            }
            await advanceIdleAuthority(client, authentication);
            return { commit: true, result: respond(200, { transfer_request_id: link.transfer_request_id, state: "approved" }) };
        }
        const parsed = parseEtv1ScenarioA(etv1);
        if (!parsed.accepted) {
            return rollbackWith(refusal(400, parsed.errcode));
        }
        const expectedTranscript = buildTranscript112({
            transferRequestId: link.transfer_request_id,
            oldDeviceId: link.approver_device_id,
            newDeviceId: link.new_device_id,
            oldDek: Buffer.from(link.approver_device_encryption_key_public),
            newDek: Buffer.from(link.new_device_encryption_key_public),
        });
        const context = checkEtv1ScenarioAContext(parsed, expectedTranscript);
        if (!context.accepted) {
            return rollbackWith(refusal(400, context.errcode));
        }
        const skew = BigInt(link.now_ms) - BigInt(body.approved_at_ms);
        if (skew > APPROVAL_SKEW_MS || skew < -APPROVAL_SKEW_MS) {
            return rollbackWith(refusal(409, "EC_INVITE_REPLAY"));
        }
        const preimage = buildDeviceLinkApprovalPreimage({
            account_id: link.account_id,
            approver_device_id: link.approver_device_id,
            new_device_id: link.new_device_id,
            transfer_request_id: link.transfer_request_id,
            approver_device_encryption_key_public: b64(link.approver_device_encryption_key_public),
            new_device_encryption_key_public: b64(link.new_device_encryption_key_public),
            new_identity_key_public: b64(link.new_identity_key_public),
            etv1_sha256: b64(etv1Hash),
            confirmation_commitment: b64(commitment),
            approved_at_ms: body.approved_at_ms,
        });
        if (!verifyEd25519(Buffer.from(link.approver_identity_key_public), preimage, signature)) {
            return rollbackWith(refusal(400, "EC_INVITE_SIGNATURE_INVALID"));
        }
        if (extended) {
            const statement = pairStatement(link, signature, witnessCommitment);
            const signed = Buffer.concat([Buffer.from("ECCP-PAIR-DEVICE-ENDORSEMENT-PREVIEW-v1"), canonicalizeJcsBytes(statement)]);
            if (!verifyEd25519(link.approver_identity_key_public, signed, endorsement))
                return rollbackWith(refusal(400, "EC_INVITE_SIGNATURE_INVALID"));
        }
        await client.query(`
            UPDATE ecas_device_link_requests
            SET state = 'approved', etv1 = $2, etv1_sha256 = $3, confirmation_commitment = $4, approval_signature = $5,
                approved_at_ms = $6, approved_at = clock_timestamp(), endorsement_signature = $7, witness_commitment = $8
            WHERE link_id = $1
        `, [link.link_id, etv1, etv1Hash, commitment, signature, body.approved_at_ms, endorsement, witnessCommitment]);
        await advanceIdleAuthority(client, authentication);
        return { commit: true, result: respond(200, { transfer_request_id: link.transfer_request_id, state: "approved" }) };
    });
}

/** 拒絕：本帳號任一 active 設備可拒絕未完成的請求；終局 rejected 並清除封套。 */
export async function rejectDeviceLink({ pool, authentication, body }) {
    const transferRequestId = parseTransferOnly(body);
    if (transferRequestId === null) {
        return refusal(400, "EC_INVALID_REQUEST");
    }
    return transaction(pool, async (client) => {
        const refused = await liveGate(client, authentication);
        if (refused) {
            return refused;
        }
        const link = await lockLinkByTransfer(client, transferRequestId);
        const early = approverSideRefusal(link, authentication);
        if (early) {
            return rollbackWith(early);
        }
        await client.query(`
            UPDATE ecas_device_link_requests SET state = 'rejected', etv1 = NULL, ended_at = clock_timestamp() WHERE link_id = $1
        `, [link.link_id]);
        await advanceIdleAuthority(client, authentication);
        return { commit: true, result: respond(200, { transfer_request_id: link.transfer_request_id, state: "rejected" }) };
    });
}
