import { createHash, randomBytes, randomUUID, timingSafeEqual } from "node:crypto";

import { chargeInviteIssue } from "./blind-route-guard.mjs";

// PREVIEW B-04 [ALPHA-1-B04-INVITE-ROOM-20261102]：Sovereign 房間 counterpart 邀請（ECCP §11）。
// - 簽發：伺服器 CSPRNG token `si1.<jti uuid-v4>.<32 位元組 base64url>`，只存 SHA-256 雜湊。
//   規格 §11.1 :9548-9569 之 EdDSA JWT（admin Identity Key 簽）未實作，登記 BACKLOG。
// - 兌換：POST /linear-silo/v1/invites/redeem（:9574），步驟順序 :9576-9581，收據狀態機 :9622-9644。
// - token 不得寫入日誌或錯誤訊息；所有拒絕只回 errcode。

const INVITE_TOKEN_DOMAIN = "ECCP-LINEAR-SILO-SOVEREIGN-INVITE-TOKEN-v1";
const REDEEM_REQUEST_DOMAIN = "ECCP-LINEAR-SILO-SOVEREIGN-INVITE-REDEEM-v1";
const TOKEN_PATTERN = /^si1\.([0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12})\.([A-Za-z0-9_-]{43})$/u;
const UUID_V4_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/u;
const DEFAULT_TTL_SECONDS = 24 * 60 * 60;
const MIN_TTL_SECONDS = 60 * 60;
const MAX_TTL_SECONDS = 7 * 24 * 60 * 60;
// 「configured redemption-retention deadline」（:9612-9613）規格無數值；取 24h（等於預設 exp）。
const REDEMPTION_RETENTION_MS = 24 * 60 * 60 * 1000;
const REDEEM_AUDIENCE = "/linear-silo/v1/invites/redeem";

function refusal(httpStatus, errcode, extra = {}) {
    return { accepted: false, httpStatus, errcode, rollback: true, ...extra };
}

function isPlainObject(value) {
    return value !== null && typeof value === "object" && !Array.isArray(value);
}

function isBoundedText(value, max = 256) {
    return typeof value === "string"
        && value.length > 0
        && value === value.trim()
        && Buffer.byteLength(value, "utf8") <= max
        && !/[\u0000-\u001f\u007f]/u.test(value);
}

function canonicalize(value) {
    if (value === null || typeof value !== "object") {
        return JSON.stringify(value);
    }
    if (Array.isArray(value)) {
        return `[${value.map((item) => canonicalize(item)).join(",")}]`;
    }
    return `{${Object.keys(value).sort().map((key) => `${JSON.stringify(key)}:${canonicalize(value[key])}`).join(",")}}`;
}

function hashToken(token) {
    return createHash("sha256").update(INVITE_TOKEN_DOMAIN, "utf8").update(token, "utf8").digest();
}

/** @returns {{jti: string, token: string} | null} */
function parseInviteToken(token) {
    if (typeof token !== "string" || token.length > 128) {
        return null;
    }
    const match = TOKEN_PATTERN.exec(token);
    if (!match) {
        return null;
    }
    const secret = Buffer.from(match[2], "base64url");
    if (secret.length !== 32 || secret.toString("base64url") !== match[2]) {
        return null;
    }
    return { jti: match[1], token };
}

export async function findRoomInvite(client, token) {
    const parsed = parseInviteToken(token);
    if (!parsed) return null;
    return (await client.query(`SELECT opaque_room_ref, issuer_account_id, issuer_device_id, invitee_account_id,
        status, expires_at_ms FROM sovereign_invites WHERE jti=$1 AND token_hash=$2`,
    [parsed.jti, hashToken(parsed.token)])).rows[0] ?? null;
}

function receiptResponse(row, roomReferenceOf) {
    const raw = Buffer.from(row.opaque_room_ref);
    return {
        invite_redemption_jti: row.jti,
        opaque_room_ref: `osr_${raw.toString("base64url")}`,
        room_reference: roomReferenceOf(raw),
        invitee_account_id: row.invitee_account_id,
        status: row.status,
        redeemed_at_ms: Number(row.redeemed_at_ms),
        expires_at_ms: Number(row.expires_at_ms),
    };
}

async function lockRoomWithCounterpart(client, roomRaw) {
    const result = await client.query(`
        SELECT room.state, room.creator_account_id, room.counterpart_account_id,
               member.membership_state AS counterpart_state
        FROM sovereign_rooms AS room
        JOIN sovereign_room_members AS member
          ON member.opaque_room_ref = room.opaque_room_ref AND member.role = 'counterpart'
        WHERE room.opaque_room_ref = $1
        FOR UPDATE OF room
    `, [roomRaw]);
    return result.rows[0] ?? null;
}

/**
 * POST /linear-silo/v1/rooms/{ref}/invites（端點路徑規格未定，PREVIEW 自定）。
 */
export async function issueSovereignInvite({ runSerializable, readLiveAuthority, ...options }) {
    return runSerializable(async client => {
        const authority = await readLiveAuthority(client, options.authentication);
        if (!authority.accepted) return { ...authority, rollback: true };
        return issueInviteOnClient(client, options);
    });
}

export async function issueInviteOnClient(client, { authentication, roomRaw, body, nowMs, issueDailyCap, roomReferenceOf }) {
    if (!isPlainObject(body)
        || Object.keys(body).some((key) => !["invitee_account_id", "ttl_seconds", "max_uses"].includes(key))) {
        return refusal(400, "EC_INVALID_REQUEST");
    }
    if (Object.hasOwn(body, "max_uses") && body.max_uses !== 1) {
        return refusal(400, "EC_SOVEREIGN_INVITE_USE_COUNT_INVALID");
    }
    const ttlSeconds = body.ttl_seconds ?? DEFAULT_TTL_SECONDS;
    if (!isBoundedText(body.invitee_account_id)
        || !Number.isInteger(ttlSeconds) || ttlSeconds < MIN_TTL_SECONDS || ttlSeconds > MAX_TTL_SECONDS) {
        return refusal(400, "EC_INVALID_REQUEST");
    }
        const room = await lockRoomWithCounterpart(client, roomRaw);
        if (!room || room.creator_account_id !== authentication.accountId) {
            return refusal(403, "EC_ROSTER_ACCESS_DENIED");
        }
        if (room.state !== "initializing" || room.counterpart_state !== "pending") {
            return refusal(409, "EC_SOVEREIGN_MEMBER_SLOT_FILLED");
        }
        if (body.invitee_account_id !== room.counterpart_account_id) {
            return refusal(403, "EC_INVITEE_ACCOUNT_MISMATCH");
        }
        const pendingReceipt = await client.query(`
            SELECT 1 FROM sovereign_invite_redemptions
            WHERE opaque_room_ref = $1 AND status = 'authorized_pending' AND expires_at_ms > $2
        `, [roomRaw, nowMs]);
        if (pendingReceipt.rowCount !== 0) {
            return refusal(409, "EC_INVITE_REDEMPTION_PENDING");
        }
        const limited = await chargeInviteIssue(client, { accountId: authentication.accountId, nowMs, cap: issueDailyCap });
        if (limited) {
            return limited;
        }
        await client.query(`
            UPDATE sovereign_invites SET status = 'revoked', revoked_at_ms = $2
            WHERE opaque_room_ref = $1 AND status = 'issued'
        `, [roomRaw, nowMs]);
        const jti = randomUUID();
        const token = `si1.${jti}.${randomBytes(32).toString("base64url")}`;
        const expiresAtMs = nowMs + ttlSeconds * 1000;
        await client.query(`
            INSERT INTO sovereign_invites(
                jti, token_hash, opaque_room_ref, issuer_account_id, issuer_device_id,
                invitee_account_id, max_uses, uses_remaining, status, issued_at_ms, expires_at_ms
            ) VALUES ($1, $2, $3, $4, $5, $6, 1, 1, 'issued', $7, $8)
        `, [
            jti, hashToken(token), roomRaw, authentication.accountId, authentication.deviceId,
            room.counterpart_account_id, nowMs, expiresAtMs,
        ]);
        return {
            accepted: true,
            httpStatus: 201,
            responseBody: {
                invite_token: token,
                jti,
                room_reference: roomReferenceOf(roomRaw),
                invitee_account_id: room.counterpart_account_id,
                max_uses: 1,
                issued_at_ms: nowMs,
                expires_at_ms: expiresAtMs,
                aud: REDEEM_AUDIENCE,
            },
        };
}

/**
 * POST /linear-silo/v1/invites/redeem（§11.2）。精確重試＝同帳號、同 Idempotency-Key、同 body。
 */
export async function redeemSovereignInvite({ runSerializable, readLiveAuthority, ...options }) {
    return runSerializable(async client => {
        const authority = await readLiveAuthority(client, options.authentication);
        if (!authority.accepted) return { ...authority, rollback: true };
        return redeemInviteOnClient(client, options);
    });
}

export async function redeemInviteOnClient(client, { authentication, body, idempotencyKey, nowMs, roomReferenceOf }) {
    if (!isPlainObject(body) || Object.keys(body).length !== 1 || typeof body.invite_token !== "string") {
        return refusal(400, "EC_INVALID_REQUEST");
    }
    const requestHash = createHash("sha256")
        .update(REDEEM_REQUEST_DOMAIN, "utf8")
        .update(canonicalize(body), "utf8")
        .digest();
    const parsed = parseInviteToken(body.invite_token);
        const prior = await client.query(`
            SELECT jti::text AS jti, opaque_room_ref, invitee_account_id, status, redeemed_at_ms, expires_at_ms, request_hash
            FROM sovereign_invite_redemptions
            WHERE invitee_account_id = $1 AND redeem_idempotency_key = $2
        `, [authentication.accountId, idempotencyKey]);
        if (prior.rowCount !== 0) {
            if (!Buffer.from(prior.rows[0].request_hash).equals(requestHash)) {
                return refusal(409, "EC_IDEMPOTENCY_CONFLICT");
            }
            return { accepted: true, httpStatus: 200, responseBody: receiptResponse(prior.rows[0], roomReferenceOf), rollback: true };
        }
        if (!parsed) {
            return refusal(400, "EC_INVITE_SIGNATURE_INVALID");
        }
        const inviteResult = await client.query(`
            SELECT jti::text AS jti, token_hash, opaque_room_ref, invitee_account_id, max_uses, status,
                   expires_at_ms::text AS expires_at_ms
            FROM sovereign_invites
            WHERE jti = $1
            FOR UPDATE
        `, [parsed.jti]);
        const invite = inviteResult.rows[0];
        if (!invite || !timingSafeEqual(Buffer.from(invite.token_hash), hashToken(parsed.token))) {
            return refusal(400, "EC_INVITE_SIGNATURE_INVALID");
        }
        // 撤銷（含被新簽發取代）無 Sovereign 專屬碼：用最接近之 EC_INVITE_EXPIRED（410，客戶端須取得新邀請），
        // 建議新增 EC_SOVEREIGN_INVITE_REVOKED；不借用 Public 專屬之 EC_PUBLIC_INVITE_REVOKED（層級隔離）。
        if (invite.status === "revoked" || BigInt(nowMs) >= BigInt(invite.expires_at_ms)) {
            return refusal(410, "EC_INVITE_EXPIRED");
        }
        if (invite.status === "redeemed") {
            return refusal(409, "EC_INVITE_REPLAY");
        }
        if (invite.max_uses !== 1) {
            return refusal(400, "EC_SOVEREIGN_INVITE_USE_COUNT_INVALID");
        }
        if (authentication.accountId !== invite.invitee_account_id) {
            return refusal(403, "EC_INVITEE_ACCOUNT_MISMATCH");
        }
        const room = await lockRoomWithCounterpart(client, invite.opaque_room_ref);
        if (!room || room.state !== "initializing" || room.counterpart_state !== "pending"
            || room.counterpart_account_id !== invite.invitee_account_id) {
            return refusal(409, "EC_SOVEREIGN_MEMBER_SLOT_FILLED");
        }
        await client.query(
            "INSERT INTO sovereign_invite_consumed_nonces(jti, consumed_at_ms) VALUES ($1, $2)",
            [invite.jti, nowMs],
        );
        await client.query(`
            UPDATE sovereign_invites SET status = 'redeemed', uses_remaining = 0, redeemed_at_ms = $2
            WHERE jti = $1 AND status = 'issued'
        `, [invite.jti, nowMs]);
        const expiresAtMs = BigInt(invite.expires_at_ms) < BigInt(nowMs + REDEMPTION_RETENTION_MS)
            ? BigInt(invite.expires_at_ms)
            : BigInt(nowMs + REDEMPTION_RETENTION_MS);
        const inserted = await client.query(`
            INSERT INTO sovereign_invite_redemptions(
                jti, opaque_room_ref, invitee_account_id, redeem_idempotency_key, request_hash,
                status, redeemed_at_ms, expires_at_ms
            ) VALUES ($1, $2, $3, $4, $5, 'authorized_pending', $6, $7)
            RETURNING jti::text AS jti, opaque_room_ref, invitee_account_id, status, redeemed_at_ms, expires_at_ms
        `, [invite.jti, invite.opaque_room_ref, invite.invitee_account_id, idempotencyKey, requestHash, nowMs, expiresAtMs.toString()]);
        return { accepted: true, httpStatus: 200, responseBody: receiptResponse(inserted.rows[0], roomReferenceOf) };
}

/**
 * POST /linear-silo/v1/invites/{jti}/revoke（端點路徑規格未定；:9659 為 ChronoSpect 面板撤銷，PREVIEW 改由簽發者呼叫）。
 */
export async function revokeSovereignInvite({ authentication, jti, nowMs, runSerializable, readLiveAuthority }) {
    if (typeof jti !== "string" || !UUID_V4_PATTERN.test(jti)) {
        return refusal(403, "EC_ROSTER_ACCESS_DENIED");
    }
    return runSerializable(async (client) => {
        const authority = await readLiveAuthority(client, authentication);
        if (!authority.accepted) {
            return { ...authority, rollback: true };
        }
        const inviteResult = await client.query(`
            SELECT invite.jti::text AS jti, invite.issuer_account_id, invite.status,
                   invite.expires_at_ms::text AS expires_at_ms, invite.revoked_at_ms::text AS revoked_at_ms,
                   receipt.status AS receipt_status, receipt.expires_at_ms::text AS receipt_expires_at_ms
            FROM sovereign_invites AS invite
            LEFT JOIN sovereign_invite_redemptions AS receipt USING (jti)
            WHERE invite.jti = $1
            FOR UPDATE OF invite
        `, [jti]);
        const invite = inviteResult.rows[0];
        if (!invite || invite.issuer_account_id !== authentication.accountId) {
            return refusal(403, "EC_ROSTER_ACCESS_DENIED");
        }
        const revokedBody = (revokedAtMs) => ({ jti: invite.jti, status: "revoked", revoked_at_ms: Number(revokedAtMs) });
        if (invite.status === "revoked") {
            return { accepted: true, httpStatus: 200, responseBody: revokedBody(invite.revoked_at_ms), rollback: true };
        }
        if (invite.status === "redeemed") {
            if (invite.receipt_status === "consumed") {
                return refusal(409, "EC_INVITE_REPLAY");
            }
            if (invite.receipt_status === "expired_pending" || BigInt(nowMs) >= BigInt(invite.receipt_expires_at_ms)) {
                return refusal(410, "EC_INVITE_EXPIRED");
            }
            return refusal(409, "EC_INVITE_REDEMPTION_PENDING");
        }
        if (BigInt(nowMs) >= BigInt(invite.expires_at_ms)) {
            return refusal(410, "EC_INVITE_EXPIRED");
        }
        await client.query(
            "UPDATE sovereign_invites SET status = 'revoked', revoked_at_ms = $2 WHERE jti = $1 AND status = 'issued'",
            [invite.jti, nowMs],
        );
        return { accepted: true, httpStatus: 200, responseBody: revokedBody(nowMs) };
    });
}

/**
 * /accept 交易內（成員與房態檢查之後、任何成員／房態變更之前）驗證並消耗收據（§23.4.4 :17555）。
 * PREVIEW 保守讀法：invite_redemption_jti 必填（規格 :17520 允許 null）。
 */
export async function consumeAcceptReceipt(client, { inviteRedemptionJti, roomRaw, accountId, nowMs, acceptIdempotencyKey }) {
    if (typeof inviteRedemptionJti !== "string" || !UUID_V4_PATTERN.test(inviteRedemptionJti)) {
        return refusal(400, "EC_INVITE_SIGNATURE_INVALID");
    }
    const receiptResult = await client.query(`
        SELECT opaque_room_ref, invitee_account_id, status, expires_at_ms::text AS expires_at_ms
        FROM sovereign_invite_redemptions
        WHERE jti = $1
        FOR UPDATE
    `, [inviteRedemptionJti]);
    const receipt = receiptResult.rows[0];
    if (!receipt) {
        return refusal(400, "EC_INVITE_SIGNATURE_INVALID");
    }
    if (!Buffer.from(receipt.opaque_room_ref).equals(roomRaw)) {
        return refusal(409, "EC_IDEMPOTENCY_CONFLICT");
    }
    if (receipt.invitee_account_id !== accountId) {
        return refusal(403, "EC_INVITEE_ACCOUNT_MISMATCH");
    }
    if (receipt.status === "expired_pending"
        || (receipt.status === "authorized_pending" && BigInt(nowMs) >= BigInt(receipt.expires_at_ms))) {
        return refusal(410, "EC_INVITE_EXPIRED");
    }
    if (receipt.status !== "authorized_pending") {
        return refusal(409, "EC_INVITE_REPLAY");
    }
    await client.query(`
        UPDATE sovereign_invite_redemptions
        SET status = 'consumed', consumed_at_ms = $2, accept_idempotency_key = $3
        WHERE jti = $1 AND status = 'authorized_pending'
    `, [inviteRedemptionJti, nowMs, acceptIdempotencyKey]);
    return null;
}

/**
 * 維護作業：逾期 authorized_pending → expired_pending（:9612-9615、:9639-9644）。單一 UPDATE 以列鎖與 /accept 序列化：
 * /accept 先提交則此處重新評估 WHERE 後略過該列。roomRefs 可限定範圍（測試只處理自己的資料）。
 */
export async function expireSovereignInviteReceipts({ pool, nowMs, roomRefs = null }) {
    const result = await pool.query(`
        UPDATE sovereign_invite_redemptions
        SET status = 'expired_pending'
        WHERE status = 'authorized_pending'
          AND expires_at_ms <= $1
          AND ($2::bytea[] IS NULL OR opaque_room_ref = ANY($2::bytea[]))
        RETURNING jti
    `, [nowMs, roomRefs]);
    return { expired: result.rowCount };
}
