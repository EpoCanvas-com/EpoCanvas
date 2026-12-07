// PREVIEW B-04 [ALPHA-1-B04-INVITE-ROOM-20261102]：盲路由濫用控制與房間層級（room_tier）守衛。
// ECCP §23.1 :17012-17056：每收件「設備」每 UTC 日入站上限（standard 50 MB／elevated 20 MB）→
//   429 { errcode: EC_BLIND_TRAFFIC_EXCEEDED, retry_after: <至 UTC 午夜秒數> }；
//   單則載荷上限（standard 64 KB／elevated 32 KB）→ 413 { errcode: EC_PAYLOAD_TOO_LARGE, max_bytes }。
// 「MB／KB」取十進位保守讀法（較小值），與 B-03c 之 64000 一致；待所有者確認。

const DAY_MS = 24 * 60 * 60 * 1000;

const BLIND_ROUTING_LIMITS = Object.freeze({
    standard: Object.freeze({ dailyInboundBytesPerDevice: 50_000_000, maxPayloadBytes: 64_000 }),
    elevated: Object.freeze({ dailyInboundBytesPerDevice: 20_000_000, maxPayloadBytes: 32_000 }),
});

// 規格未給邀請簽發數值（§11／§23.1 皆無）；取 :8620 durable bucket capacity 16 為最接近先例，
// 只允許調低、不允許調高；計算方式沿用 §23.1 的 UTC 日窗口。待所有者確認。
export const DEFAULT_INVITE_ISSUE_DAILY_CAP = 16;

/**
 * @param {unknown} posture
 * @returns {{dailyInboundBytesPerDevice: number, maxPayloadBytes: number}}
 */
export function resolveBlindRoutingLimits(posture = "standard") {
    if (typeof posture !== "string" || !Object.hasOwn(BLIND_ROUTING_LIMITS, posture)) {
        throw new TypeError("blindRoutingPosture must be 'standard' or 'elevated'");
    }
    return { ...BLIND_ROUTING_LIMITS[posture] };
}

/**
 * 日上限只能調低（測試或保守部署），不能高於 posture 規格值。
 * @param {{dailyInboundBytesPerDevice: number}} limits
 * @param {unknown} override
 */
export function resolveBlindTrafficDailyCap(limits, override) {
    if (override === undefined) {
        return limits.dailyInboundBytesPerDevice;
    }
    if (!Number.isSafeInteger(override) || override < 1 || override > limits.dailyInboundBytesPerDevice) {
        throw new TypeError("blindTrafficDailyCapBytes must be an integer in 1..posture daily cap");
    }
    return override;
}

/** @param {unknown} value */
export function resolveInviteIssueDailyCap(value) {
    if (value === undefined) {
        return DEFAULT_INVITE_ISSUE_DAILY_CAP;
    }
    if (!Number.isInteger(value) || value < 1 || value > DEFAULT_INVITE_ISSUE_DAILY_CAP) {
        throw new TypeError(`inviteIssueDailyCapPerAccount must be an integer in 1..${DEFAULT_INVITE_ISSUE_DAILY_CAP}`);
    }
    return value;
}

/** @param {number} nowMs */
export function utcDay(nowMs) {
    return Math.floor(nowMs / DAY_MS);
}

/** @param {number} nowMs */
export function secondsUntilUtcMidnight(nowMs) {
    return Math.max(1, Math.ceil(((utcDay(nowMs) + 1) * DAY_MS - nowMs) / 1000));
}

/**
 * 在呼叫端的 SERIALIZABLE 交易內累加計數；回傳累加後的值。超限時由呼叫端整筆 ROLLBACK。
 * @param {{query: Function}} client
 */
async function addToCounter(client, { kind, accountId, deviceId = "", day, amount }) {
    const result = await client.query(`
        INSERT INTO sovereign_quota_counters(quota_kind, account_id, device_id, utc_day, used)
        VALUES ($1, $2, $3, $4, $5)
        ON CONFLICT (quota_kind, account_id, device_id, utc_day)
        DO UPDATE SET used = sovereign_quota_counters.used + EXCLUDED.used
        RETURNING used::text AS used
    `, [kind, accountId, deviceId, day, amount]);
    return BigInt(result.rows[0].used);
}

/**
 * @param {{query: Function}} client
 * @param {{accountId: string, nowMs: number, cap: number}} options
 */
export async function chargeInviteIssue(client, { accountId, nowMs, cap }) {
    const used = await addToCounter(client, { kind: "invite_issue", accountId, day: utcDay(nowMs), amount: 1 });
    if (used > BigInt(cap)) {
        const retryAfter = secondsUntilUtcMidnight(nowMs);
        return {
            accepted: false,
            httpStatus: 429,
            errcode: "EC_RATE_LIMITED",
            errorFields: { retry_after: retryAfter },
            retryAfterSeconds: retryAfter,
            rollback: true,
        };
    }
    return null;
}

/**
 * 依 (account, device) 排序逐一累加，避免交易間鎖順序反轉；任一設備超限即整筆拒絕。
 * @param {{query: Function}} client
 * @param {{targets: Array<{accountId: string, deviceId: string, bytes: number}>, nowMs: number, capBytes: number}} options
 */
export async function chargeBlindInbound(client, { targets, nowMs, capBytes }) {
    const day = utcDay(nowMs);
    const ordered = [...targets].sort((left, right) => (
        left.accountId === right.accountId
            ? (left.deviceId < right.deviceId ? -1 : left.deviceId > right.deviceId ? 1 : 0)
            : (left.accountId < right.accountId ? -1 : 1)
    ));
    for (const target of ordered) {
        const used = await addToCounter(client, {
            kind: "blind_inbound_bytes",
            accountId: target.accountId,
            deviceId: target.deviceId,
            day,
            amount: target.bytes,
        });
        if (used > BigInt(capBytes)) {
            const retryAfter = secondsUntilUtcMidnight(nowMs);
            return {
                accepted: false,
                httpStatus: 429,
                errcode: "EC_BLIND_TRAFFIC_EXCEEDED",
                errorFields: { retry_after: retryAfter },
                retryAfterSeconds: retryAfter,
                rollback: true,
            };
        }
    }
    return null;
}

// 層級守衛（P2-1.B1 Sovereign 子集，§13.2）：盲路由只接受 Sovereign 載荷。帶 Public 層級識別
// （room_tier≠sovereign、invite_kind≠sovereign_counterpart）或 Public 專屬欄位（§13.1 的 room_id、prk_epoch）
// 的請求在觸及資料庫前即拒絕。規格無專屬錯誤碼：用已登記之 EC_INVALID_REQUEST（:4729），建議新增 EC_ROOM_TIER_MISMATCH。
const PUBLIC_ONLY_FIELDS = Object.freeze(["room_id", "prk_epoch"]);

/** @param {unknown} value */
function foreignTierFieldOf(value) {
    if (value === null || typeof value !== "object" || Array.isArray(value)) {
        return null;
    }
    if (Object.hasOwn(value, "room_tier") && value.room_tier !== "sovereign") {
        return "room_tier";
    }
    if (Object.hasOwn(value, "invite_kind") && value.invite_kind !== "sovereign_counterpart") {
        return "invite_kind";
    }
    for (const field of PUBLIC_ONLY_FIELDS) {
        if (Object.hasOwn(value, field)) {
            return field;
        }
    }
    return null;
}

/**
 * @param {unknown} body
 * @returns {string | null} 第一個跨層欄位名稱；無則 null。
 */
export function findForeignTierField(body) {
    const topLevel = foreignTierFieldOf(body);
    if (topLevel !== null) {
        return topLevel;
    }
    if (body !== null && typeof body === "object" && Array.isArray(body.envelopes)) {
        for (const envelope of body.envelopes) {
            const nested = foreignTierFieldOf(envelope);
            if (nested !== null) {
                return nested;
            }
        }
    }
    return null;
}
