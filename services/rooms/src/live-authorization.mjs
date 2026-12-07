// PREVIEW AUTHZ-1（ALPHA-1-AUTHZ-1-20261107）A2：mvp-4 唯一的 bearer 驗證與即時授權判定。
// 每個受保護請求、SSE 初次連線、SSE 每批信封與每次重新授權都經這裡：JWT 簽章與 exp（§4.3.1 L4426-L4432）→ 帳號狀態與
// live token_version（§4.3.1 L4433-L4436、§4.3.2 L4512）→ 設備 active 且未撤銷（§9.1 L8554）→ 閒置（§4.3.3 L4920-L4929）。
// 帳號／設備狀態只經 authority-reader.mjs 讀取（HARDEN-1 單一讀取介面）；處理器交易內以同一 readLiveAuthority 複查，
// 使授權與受保護寫入／回應具體化在同一交易內（§4.3.2 L4535）。判定順序與 mvp-2 既有順序一致（帳號狀態 → 版本 → 設備 → 閒置）。
// 錯誤碼只用規格已登記者：403 EC_TOKEN_OBSOLETE、401 EC_TOKEN_VERSION_INVALID、401 EC_DEVICE_REVOKED、401 EC_DEVICE_IDLE_EXPIRED；
// 401 EC_ACCESS_TOKEN_INVALID 借用 SHBF 段（L4730-L4731）；EC_ACCOUNT_STATE_INVALID、EC_DEVICE_BINDING_INVALID 規格未登記（既有碼，
// 建議新增登記於 STRICT-COMPLETION-BACKLOG）。不構成任何 Phase／批次／profile 完成證據；未簽發；無 secure 宣稱。
import { verifyAccessToken } from "../../../services/authority/src/token-wire.mjs";
import { readAccountAuthority, readDeviceAuthority } from "./authority-reader.mjs";

/**
 * @typedef {{ accepted: true, accountId: string, deviceId: string, tokenVersion: bigint }} Authentication
 * @typedef {{ accepted: false, httpStatus: number, errcode: string, errorFields?: Record<string, string> }} Refusal
 */

/** @returns {Refusal} */
function refusal(httpStatus, errcode, errorFields) {
    return errorFields ? { accepted: false, httpStatus, errcode, errorFields } : { accepted: false, httpStatus, errcode };
}

/**
 * Authorization 標頭 → 已驗證的權杖宣告；缺少、格式錯、簽章錯或已過 exp 一律 401。
 * @param {unknown} authorization
 * @param {unknown} issuerKeyring
 * @returns {Authentication | Refusal}
 */
export function authenticateBearer(authorization, issuerKeyring) {
    if (typeof authorization !== "string" || !authorization.startsWith("Bearer ")) {
        return refusal(401, "EC_ACCESS_TOKEN_INVALID");
    }
    const verified = verifyAccessToken(authorization.slice("Bearer ".length), issuerKeyring);
    if (!verified.accepted) {
        return refusal(401, verified.invalidVersion ? "EC_TOKEN_VERSION_INVALID" : "EC_ACCESS_TOKEN_INVALID");
    }
    return verified;
}

/**
 * 即時授權判定（交易內 FOR SHARE 讀取帳號列與設備列；不快取）。
 * @param {{ query: Function }} client
 * @param {Authentication} authentication
 * @returns {Promise<{ accepted: true } | Refusal>}
 */
export async function readLiveAuthority(client, authentication) {
    const account = await readAccountAuthority(client, authentication.accountId);
    if (!account || account.accountState !== "active") {
        return refusal(401, "EC_ACCOUNT_STATE_INVALID");
    }
    if (authentication.tokenVersion < account.tokenVersion) {
        return refusal(403, "EC_TOKEN_OBSOLETE");
    }
    if (authentication.tokenVersion !== account.tokenVersion) {
        return refusal(401, "EC_TOKEN_VERSION_INVALID");
    }
    const device = await readDeviceAuthority(client, authentication.accountId, authentication.deviceId);
    if (!device) {
        return refusal(401, "EC_DEVICE_BINDING_INVALID");
    }
    if (device.state === "revoked") {
        return refusal(401, "EC_DEVICE_REVOKED");
    }
    if (device.state !== "active") {
        return refusal(401, "EC_DEVICE_BINDING_INVALID");
    }
    if (device.idleExpired) {
        return refusal(401, "EC_DEVICE_IDLE_EXPIRED", { reauthentication: "password_totp" });
    }
    return { accepted: true };
}

/**
 * PREVIEW DEVICE-ADD-1：寄往某設備路由前判定「收件設備」仍為 active（§9.1 L8513-L8514 撤銷後拒收寄往該端點的新信封）。
 * 與呼叫者授權分開：這裡判定的是收件端點，不是請求者；設備狀態同樣只經 authority-reader 讀取（交易內 FOR SHARE）。
 * @param {{ query: Function }} client
 * @param {string} accountId
 * @param {string} deviceId
 * @returns {Promise<boolean>}
 */
export async function isDeviceActive(client, accountId, deviceId) {
    const device = await readDeviceAuthority(client, accountId, deviceId);
    return device?.state === "active";
}

/**
 * 路由閘門：在任何解析或受保護行為之前，以單一短交易做即時授權判定。
 * @param {{ connect: Function }} pool
 * @param {Authentication} authentication
 */
export async function authorizeLiveRequest(pool, authentication) {
    const client = await pool.connect();
    try {
        await client.query("BEGIN");
        const decision = await readLiveAuthority(client, authentication);
        await client.query("COMMIT");
        return decision;
    } catch (error) {
        await client.query("ROLLBACK").catch(() => {});
        throw error;
    } finally {
        client.release();
    }
}

/**
 * 拒絕的回應本文（HTTP 拒絕與 SSE 終止幀共用）：只有 errcode 與規格欄位。
 * @param {Refusal} decision
 */
export function refusalBody(decision) {
    return { errcode: decision.errcode, ...(decision.errorFields ?? {}) };
}
