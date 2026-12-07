import { createCipheriv, createDecipheriv, createHash, createHmac, randomBytes, randomUUID, timingSafeEqual } from "node:crypto";
import { createServer } from "node:http";
import { EventEmitter } from "node:events";
import { envelopeNotification } from "../../../shared/internal/eposync-event.mjs";
import { streamSplitEnvelopes } from "./split-envelope-stream.mjs";
import { subscribeAuthorityChange } from "../../../services/authority/src/authority-change-events.mjs";
import { probeDatabaseReadiness } from "../../../services/authority/src/database.mjs";
import { createTypedConfigurationReadFacade, loadTypedConfigurationSnapshot } from "../../../services/authority/src/typed-configuration.mjs";
import { setTimeout as delay } from "node:timers/promises";

import { deriveLogRedactionKey, insertAuditOutbox, roomLogRef } from "./linear-silo-audit-outbox.mjs";
import { buildSovereignAcceptPreimage, verifySovereignAcceptSignature } from "./sovereign-accept-signature.mjs";
import { acknowledgeEnvelopeOnClient, acknowledgeFanoutEnvelope } from "./envelope-ack.mjs";
import { getReceipts, getReceiptsOnClient, invalidReceipt, postReceipt, postReceiptOnClient, readSignedReceipt, receiptPreimage } from "./x3dh-acceptance.mjs";
import { roomDevicePins } from "./room-device-pins.mjs";
import { leaseEnvelopes, maintainEnvelopeLifecycle, maintainEnvelopesInTransaction, validEnvelopeExpiry } from "./envelope-lifecycle.mjs";
import { accessHandshake, listHandshakeTasks, checkHandshakeAccept } from "./handshake-escrow.mjs";
import { discoveryReads } from "./split-room-discovery.mjs";
import { validateRoomPrekeyIssue, matchesRoomPrekeyBinding } from "./room-prekey-binding.mjs";
import { BusinessRefusal } from "./authority-coordination.mjs";
import { classifyM4Operation, operationScopes } from "../../../shared/internal/authority-coordination.mjs";
import { createSplitRoomWrites, issuedBundle, splitFanoutAdapter, memberOperation } from "./split-room-writes.mjs";
import {
    fanoutDeviceChannel,
    readFanoutEnvelopesAfter,
    resolveFanoutDeviceCap,
    sendSovereignFanout,
} from "./sovereign-fanout.mjs";
import {
    chargeBlindInbound,
    findForeignTierField,
    resolveBlindRoutingLimits,
    resolveBlindTrafficDailyCap,
    resolveInviteIssueDailyCap,
} from "./blind-route-guard.mjs";
import {
    consumeAcceptReceipt,
    issueSovereignInvite,
    redeemSovereignInvite,
    revokeSovereignInvite,
} from "./sovereign-invite.mjs";
import {
    readDeviceIdentityForShare,
    readPrekeyBundleIssueForShare,
} from "./authority-reader.mjs";
import { isMessageId, newUuidV7, parseUuidV7 } from "./eccp-identifiers.mjs";
import { authenticateBearer, authorizeLiveRequest, isDeviceActive, readLiveAuthority, refusalBody } from "./live-authorization.mjs";

// UUID 文字形式（v1–v8）；只用於 prekey_bundle_id 的既有檢查。Idempotency-Key 一律走 parseUuidV7（HARDEN-1 H4）。
const UUID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/iu;
const ROOM_REF_PATTERN = /^osr_([A-Za-z0-9_-]{43})@([A-Za-z0-9.-]{1,255})$/u;
const MAX_BODY_BYTES = 1536 * 1024;
// SERIALIZABLE 衝突（40001/40P01）屬可重試；上限放寬並加 jitter 退避，避免並發請求同步重撞。
const MAX_SERIALIZABLE_RETRIES = 12;
const SERIALIZABLE_BACKOFF_BASE_MS = 8;
const CURSOR_DOMAIN = Buffer.from("ECCP-LINEAR-SILO-CURSOR-v1", "utf8");
// PREVIEW AUTHZ-1 A3：SSE 長連線重新授權間隔與終止幀（事件型別為 PREVIEW 讀法，規格 §8 未定義；無 id、不推進游標）。
const DEFAULT_STREAM_REAUTHORIZE_INTERVAL_MS = 15_000;
const MIN_STREAM_REAUTHORIZE_INTERVAL_MS = 50;
const MAX_STREAM_REAUTHORIZE_INTERVAL_MS = 30_000;
const STREAM_TERMINATED_EVENT = "ec.stream.terminated";

const ROOMS_PATH = "/linear-silo/v1/rooms";
const ROOM_PREFIX = "/linear-silo/v1/rooms/";
const INVITE_PREFIX = "/linear-silo/v1/invites/";
const ENVELOPE_PREFIX = "/linear-silo/v1/envelopes/";
const HANDSHAKE_PATH = /^\/linear-silo\/v1\/rooms\/([^/]+)\/handshake$/u;
const RECEIPT_PATH = /^\/linear-silo\/v1\/rooms\/([^/]+)\/x3dh\/receipts$/u;
const RECOVER_PATH = /^\/linear-silo\/v1\/rooms\/([^/]+)\/route\/recover$/u;
const DEVICE_PINS_PATH = /^\/linear-silo\/v1\/rooms\/([^/]+)\/device-pins$/u;

/**
 * PREVIEW AUTHZ-1 A2：mvp-4 唯一路由表，依序比對（順序即既有分派優先序）。access 為 "public" 的只有 /health；其餘一律
 * "live"：先驗 bearer、再經 authorizeLiveRequest 才分派。match 只看路徑結構、不解碼參數。新增路由只能加在這裡
 * （test/authz1-route-guard 以靜態與執行期守衛把關）。
 */
export const SOVEREIGN_ROUTES = Object.freeze([
    { name: "rooms.device-pins.read", access: "live", method: "GET", match: path => DEVICE_PINS_PATH.test(path) },
    { name: "rooms.device-pins.publish", access: "live", method: "POST", match: path => DEVICE_PINS_PATH.test(path) },
    { name: "rooms.receipts.post", access: "live", method: "POST", match: (path) => RECEIPT_PATH.test(path) },
    { name: "rooms.receipts.get", access: "live", method: "GET", match: (path) => RECEIPT_PATH.test(path) },
    { name: "health", access: "public", method: "GET", match: (path) => path === "/health" },
    { name: "rooms.handshakes.list", access: "live", method: "GET", match: (path) => path === `${ROOM_PREFIX}handshakes` },
    { name: "rooms.handshake.read", access: "live", method: "GET", match: (path) => HANDSHAKE_PATH.test(path) },
    { name: "rooms.handshake.deposit", access: "live", method: "POST", match: (path) => HANDSHAKE_PATH.test(path) },
    { name: "rooms.route.recover", access: "live", method: "POST", match: (path) => RECOVER_PATH.test(path) },
    { name: "rooms.list", access: "live", method: "GET", match: (path) => path === ROOMS_PATH },
    { name: "rooms.create", access: "live", method: "POST", match: (path) => path === ROOMS_PATH },
    { name: "invites.redeem", access: "live", method: "POST", match: (path) => path === `${INVITE_PREFIX}redeem` },
    { name: "invites.revoke", access: "live", method: "POST", match: (path) => path.startsWith(INVITE_PREFIX) && path.endsWith("/revoke") },
    { name: "rooms.invites.issue", access: "live", method: "POST", match: (path) => path.startsWith(ROOM_PREFIX) && path.endsWith("/invites") },
    { name: "rooms.accept", access: "live", method: "POST", match: (path) => path.startsWith(ROOM_PREFIX) && path.endsWith("/accept") },
    { name: "rooms.depart", access: "live", method: "POST", match: (path) => path.startsWith(ROOM_PREFIX) && path.endsWith("/depart") },
    { name: "rooms.fanout", access: "live", method: "POST", match: (path) => path.startsWith(ROOM_PREFIX) && path.endsWith("/fanout") },
    { name: "rooms.route.issue", access: "live", method: "POST", match: (path) => path.startsWith(ROOM_PREFIX) && path.endsWith("/route") },
    { name: "envelopes.ack", access: "live", method: "POST", match: (path) => path.startsWith(ENVELOPE_PREFIX) && path.endsWith("/ack") },
    { name: "envelopes.stream", access: "live", method: "GET", match: (path) => path.startsWith(ENVELOPE_PREFIX) && path.endsWith("/stream") },
    { name: "envelopes.send", access: "live", method: "POST", match: (path) => path.startsWith(ENVELOPE_PREFIX) },
    { name: "envelopes.fetch", access: "live", method: "GET", match: (path) => path.startsWith(ENVELOPE_PREFIX) },
].map((route) => Object.freeze(route)));

function writeJson(response, status, body, headers = {}) {
    response.writeHead(status, { "content-type": "application/json; charset=utf-8", ...headers });
    response.end(JSON.stringify(body));
}

// PREVIEW B-04：統一輸出結果；拒絕只帶 errcode 與規格欄位（retry_after／max_bytes），429 另附 Retry-After。
function writeResult(response, result, defaultStatus) {
    const status = result.httpStatus ?? (result.accepted ? defaultStatus : 400);
    const headers = result.retryAfterSeconds ? { "retry-after": String(result.retryAfterSeconds) } : {};
    writeJson(response, status, result.accepted ? result.responseBody : { errcode: result.errcode, ...(result.errorFields ?? {}) }, headers);
}

// PREVIEW FU1：固定長度由 HTTP 框架判定；分塊傳輸只觀察第一個資料塊，不累積本文。
async function hasRouteRequestBody(request) {
    if (!request.headers["transfer-encoding"]) {
        return Number(request.headers["content-length"] ?? 0) > 0;
    }
    for await (const chunk of request.iterator({ destroyOnReturn: false })) {
        if (chunk.length > 0) return true;
    }
    return false;
}

async function readJson(request) {
    const chunks = [];
    let length = 0;
    for await (const chunk of request) {
        length += chunk.length;
        if (length > MAX_BODY_BYTES) {
            const error = new Error("request too large");
            error.code = "REQUEST_TOO_LARGE";
            throw error;
        }
        chunks.push(chunk);
    }
    if (chunks.length === 0) {
        return {};
    }
    return JSON.parse(Buffer.concat(chunks).toString("utf8"));
}

function canonicalize(value) {
    if (Array.isArray(value)) {
        return `[${value.map((entry) => canonicalize(entry)).join(",")}]`;
    }
    if (value !== null && typeof value === "object") {
        return `{${Object.keys(value).sort().map((key) => (
            `${JSON.stringify(key)}:${canonicalize(value[key])}`
        )).join(",")}}`;
    }
    return JSON.stringify(value);
}

function hashRequest(body) {
    return createHash("sha256").update(canonicalize(body), "utf8").digest();
}

function hashEnvelopeRequest(routeHash, body) {
    return createHash("sha256")
        .update(routeHash)
        .update(canonicalize(body), "utf8")
        .digest();
}

function parseIdempotencyKey(value) {
    // PREVIEW HARDEN-1 H4：§23.4.2 L17157 <uuid-v7>；版本位與變體位皆檢查，其他一律 null → 400 EC_INVALID_REQUEST。
    return parseUuidV7(value);
}

function decodeCanonicalBase64Url(value, { length, minLength, maxLength } = {}) {
    if (typeof value !== "string" || value.length === 0) {
        return null;
    }
    const decoded = Buffer.from(value, "base64url");
    if (decoded.toString("base64url") !== value
        || (length !== undefined && decoded.length !== length)
        || (minLength !== undefined && decoded.length < minLength)
        || (maxLength !== undefined && decoded.length > maxLength)) {
        return null;
    }
    return decoded;
}

function exactSecret(value, name) {
    const key = value === undefined || value === null ? null : Buffer.from(value);
    if (!key || key.length !== 32) {
        throw new TypeError(`${name} must be exactly 32 bytes`);
    }
    return key;
}

// PREVIEW ROUTE-1：route hash 金鑰（§23.4.5 server_route_key）與封裝金鑰環皆必填，與 Access Token 簽發密鑰完全分離；
// 任兩把相同即拒絕（§23.4.7 :17907 route HMAC keys 分開存放）。不再由 issuerKeyring 派生。
function resolveRouteKeys(issuerKeyring, routeKey, routeWrapKeyring) {
    const hashKey = exactSecret(routeKey, "routeKey");
    const active = routeWrapKeyring?.active;
    const previous = routeWrapKeyring?.previous;
    if (!active || !Array.isArray(previous)) {
        throw new TypeError("routeWrapKeyring.active and routeWrapKeyring.previous are required");
    }
    const byKid = new Map();
    for (const entry of [active, ...previous]) {
        if (typeof entry?.kid !== "string" || !/^[A-Za-z0-9._-]{1,128}$/u.test(entry.kid) || byKid.has(entry.kid)) {
            throw new TypeError("routeWrapKeyring kid must be unique safe ASCII (1-128)");
        }
        byKid.set(entry.kid, exactSecret(entry.secret, "routeWrapKeyring secret"));
    }
    const issuerSecrets = [issuerKeyring?.active, ...(issuerKeyring?.verifyOnly ?? [])]
        .filter((entry) => entry?.secret).map((entry) => Buffer.from(entry.secret));
    const all = [hashKey, ...byKid.values(), ...issuerSecrets];
    for (let i = 0; i < all.length; i += 1) {
        for (let j = i + 1; j < all.length; j += 1) {
            if (all[i].equals(all[j])) {
                throw new TypeError("route keys must be distinct from each other and from the issuer keyring");
            }
        }
    }
    return { routeKey: hashKey, wrapKeyring: { activeKid: active.kid, byKid } };
}

function hashRouteToken(routeToken, routeKey) {
    return createHmac("sha256", routeKey).update(routeToken).digest();
}

// PREVIEW B-04c：建房／接受回應的 route token 以 AES-256-GCM 包裝存入 replay 列，精確重放回原 token；
// 資料庫不存明文（§23.4.5 只存 HMAC）。規格要求的 RTK1（§23.4.13，加密給 counterpart 設備）延後，見 BACKLOG。
// PREVIEW ROUTE-1：封裝改用獨立金鑰環（記錄 kid）；AAD 末尾綁 kid。
const ROUTE_TOKEN_WRAP_DOMAIN = "ECCP-PREVIEW-ROUTE-TOKEN-REPLAY-WRAP-v1";

function routeTokenWrapAad(operationKind, actorAccountId, idempotencyKey, kid) {
    return Buffer.from(`${ROUTE_TOKEN_WRAP_DOMAIN}\u0000${operationKind}\u0000${actorAccountId}\u0000${idempotencyKey}\u0000${kid}`, "utf8");
}

/** 每台設備路由的封裝 AAD：操作種類固定 device_route，綁帳號、設備、房間與 kid。 */
function deviceRouteWrapAad({ accountId, deviceId, roomRaw }, kid) {
    return routeTokenWrapAad("device_route", accountId, `${deviceId}\u0000${Buffer.from(roomRaw).toString("hex")}`, kid);
}

function wrapRouteToken(wrapKeyring, aadFor, routeToken) {
    const kid = wrapKeyring.activeKid;
    const key = createHmac("sha256", wrapKeyring.byKid.get(kid)).update(ROUTE_TOKEN_WRAP_DOMAIN, "utf8").digest();
    const nonce = randomBytes(12);
    const cipher = createCipheriv("aes-256-gcm", key, nonce);
    cipher.setAAD(aadFor(kid));
    const ciphertext = Buffer.concat([cipher.update(routeToken), cipher.final()]);
    return { kid, wrap: Buffer.concat([nonce, ciphertext, cipher.getAuthTag()]) };
}

/** kid 不在金鑰環、長度不符或 GCM 驗證失敗一律回 null，由呼叫端轉成受控錯誤（不拋出）。 */
function unwrapRouteToken(wrapKeyring, aadFor, kid, wrapped) {
    const secret = typeof kid === "string" ? wrapKeyring.byKid.get(kid) : undefined;
    const bytes = Buffer.from(wrapped ?? []);
    if (!secret || bytes.length !== 60) {
        return null;
    }
    try {
        const key = createHmac("sha256", secret).update(ROUTE_TOKEN_WRAP_DOMAIN, "utf8").digest();
        const decipher = createDecipheriv("aes-256-gcm", key, bytes.subarray(0, 12));
        decipher.setAAD(aadFor(kid));
        decipher.setAuthTag(bytes.subarray(44, 60));
        return Buffer.concat([decipher.update(bytes.subarray(12, 44)), decipher.final()]);
    } catch {
        return null;
    }
}

const replayInconsistent = () => ({ ...validationError("EC_SOVEREIGN_REPLAY_INCONSISTENT", 409), rollback: true });

/** 精確重放：若 replay 列帶包裝 token，解包後以 field 名併回回應；解不開即 §23.4.8 L17918 受控失敗。 */
function replayWithRouteToken(replay, { routeKeys, field, operationKind, actorAccountId, idempotencyKey }, httpStatus) {
    if (!replay.routeTokenWrap) {
        return { ...replay, httpStatus };
    }
    const token = unwrapRouteToken(routeKeys.wrapKeyring, (kid) => routeTokenWrapAad(operationKind, actorAccountId, idempotencyKey, kid),
        replay.routeTokenWrapKid, replay.routeTokenWrap);
    if (token === null) {
        return replayInconsistent();
    }
    return { ...replay, httpStatus, responseBody: { ...replay.responseBody, [field]: token.toString("base64url") } };
}

/** 同一交易內寫 active 路由列與其封裝紀錄；所有簽發路徑（建房、accept、第二台以後設備）共用。 */
async function insertActiveRoute(client, { routeKeys, roomRaw, accountId, deviceId }) {
    const routeToken = randomBytes(32);
    const routeHash = hashRouteToken(routeToken, routeKeys.routeKey);
    await client.query(`
        INSERT INTO sovereign_device_routes(
            route_token_hash, opaque_room_ref, account_id, device_id,
            route_state, created_at_ms
        ) VALUES ($1, $2, $3, $4, 'active',
            floor(extract(epoch FROM clock_timestamp()) * 1000)::bigint)
    `, [routeHash, roomRaw, accountId, deviceId]);
    await insertRouteWrap(client, { routeKeys, routeHash, roomRaw, accountId, deviceId, routeToken });
    return routeToken;
}

async function insertRouteWrap(client, { routeKeys, routeHash, roomRaw, accountId, deviceId, routeToken }) {
    const sealed = wrapRouteToken(routeKeys.wrapKeyring, (kid) => deviceRouteWrapAad({ accountId, deviceId, roomRaw }, kid), routeToken);
    await client.query(`
        INSERT INTO sovereign_route_token_wraps(
            route_token_hash, opaque_room_ref, account_id, device_id, wrap_kid, wrap, created_at_ms
        ) VALUES ($1, $2, $3, $4, $5, $6, floor(extract(epoch FROM clock_timestamp()) * 1000)::bigint)
    `, [routeHash, roomRaw, accountId, deviceId, sealed.kid, sealed.wrap]);
}

function homeServerOf(accountId, homeServerDomain) {
    const separator = accountId.lastIndexOf("#");
    return separator >= 0 ? accountId.slice(separator + 1) : homeServerDomain;
}

function encodeCursor(routeHash, sequence, routeKey) {
    const encodedSequence = Buffer.alloc(8);
    encodedSequence.writeBigUInt64BE(BigInt(sequence));
    const authenticator = createHmac("sha256", routeKey)
        .update(CURSOR_DOMAIN)
        .update(routeHash)
        .update(encodedSequence)
        .digest()
        .subarray(0, 16);
    return Buffer.concat([encodedSequence, authenticator]).toString("base64url");
}

function decodeCursor(value, routeHash, routeKey) {
    if (value === null) {
        return 0n;
    }
    const decoded = decodeCanonicalBase64Url(value, { length: 24 });
    if (decoded === null) {
        return null;
    }
    const encodedSequence = decoded.subarray(0, 8);
    const expected = createHmac("sha256", routeKey)
        .update(CURSOR_DOMAIN)
        .update(routeHash)
        .update(encodedSequence)
        .digest()
        .subarray(0, 16);
    return timingSafeEqual(decoded.subarray(8), expected)
        ? encodedSequence.readBigUInt64BE()
        : null;
}

function decodeRoomReference(value, homeServerDomain) {
    if (typeof value !== "string") {
        return null;
    }
    const match = ROOM_REF_PATTERN.exec(value);
    if (!match || match[2] !== homeServerDomain) {
        return null;
    }
    const raw = Buffer.from(match[1], "base64url");
    if (raw.length !== 32 || raw.toString("base64url") !== match[1]) {
        return null;
    }
    return { raw, canonical: value };
}

function encodeRoomReference(raw, homeServerDomain) {
    return `osr_${raw.toString("base64url")}@${homeServerDomain}`;
}

function validationError(errcode, httpStatus = 400) {
    return { accepted: false, httpStatus, errcode };
}

function roomResponse({ raw, homeServerDomain, state, membershipEpoch, createdAtMs }) {
    const opaqueRoomRef = `osr_${raw.toString("base64url")}`;
    return {
        opaque_room_ref: opaqueRoomRef,
        room_reference: `${opaqueRoomRef}@${homeServerDomain}`,
        room_state: state,
        membership_epoch: membershipEpoch,
        created_at_ms: createdAtMs,
    };
}

async function readReplay(client, actorAccountId, idempotencyKey, operationKind, requestHash) {
    const result = await client.query(`
        SELECT operation_kind, request_hash, state, response_body, route_token_wrap, route_token_wrap_kid
        FROM sovereign_operation_replays
        WHERE actor_account_id = $1 AND idempotency_key = $2
        FOR UPDATE
    `, [actorAccountId, idempotencyKey]);
    const replay = result.rows[0];
    if (!replay) {
        return null;
    }
    if (replay.operation_kind !== operationKind
        || !Buffer.from(replay.request_hash).equals(requestHash)) {
        return validationError("EC_IDEMPOTENCY_CONFLICT", 409);
    }
    if (replay.state === "committed" && replay.response_body !== null) {
        return { accepted: true, replay: true, responseBody: replay.response_body, routeTokenWrap: replay.route_token_wrap, routeTokenWrapKid: replay.route_token_wrap_kid };
    }
    return validationError("EC_REPLAY_IN_PROGRESS", 409);
}

async function insertReplay(client, { actorAccountId, idempotencyKey, operationKind, requestHash, expiresAtMs }) {
    await client.query(`
        INSERT INTO sovereign_operation_replays(
            actor_account_id, idempotency_key, operation_kind, request_hash,
            state, expires_at_ms
        ) VALUES ($1, $2, $3, $4, 'pending', $5)
        ON CONFLICT (actor_account_id, idempotency_key) DO NOTHING
    `, [actorAccountId, idempotencyKey, operationKind, requestHash, expiresAtMs]);
}

async function commitReplay(client, { actorAccountId, idempotencyKey, responseBody, responseHash, routeTokenWrap = null }) {
    await client.query(`
        UPDATE sovereign_operation_replays
        SET state = 'committed', response_body = $3, response_hash_32 = $4, route_token_wrap = $5, route_token_wrap_kid = $6
        WHERE actor_account_id = $1 AND idempotency_key = $2
    `, [actorAccountId, idempotencyKey, responseBody, responseHash, routeTokenWrap?.wrap ?? null, routeTokenWrap?.kid ?? null]);
}

function timestampWithinSkew(value) {
    return Number.isSafeInteger(value) && Math.abs(Date.now() - value) <= 60_000;
}

function isBoundedText(value, max = 256) {
    return typeof value === "string"
        && value.length > 0
        && value === value.trim()
        && Buffer.byteLength(value, "utf8") <= max
        && !/[\u0000-\u001f\u007f]/u.test(value);
}

function validateCreateBody(body, authentication) {
    if (body === null || typeof body !== "object" || Array.isArray(body)) {
        return validationError("EC_INVALID_REQUEST");
    }
    if (body.creator_account_id !== authentication.accountId
        || body.creator_device_id !== authentication.deviceId
        || !isBoundedText(body.counterpart_account_id)
        || body.counterpart_account_id === authentication.accountId
        || !isBoundedText(body.creator_account_id)
        || !isBoundedText(body.creator_device_id)
        || (!Object.hasOwn(body, "prekey_binding") && body.counterpart_prekey_bundle_id != null)
        || !timestampWithinSkew(body.created_at_ms)
        || typeof body.request_nonce !== "string") {
        return validationError("EC_INVALID_REQUEST");
    }
    const nonce = Buffer.from(body.request_nonce, "base64url");
    if (nonce.length !== 32 || nonce.toString("base64url") !== body.request_nonce) {
        return validationError("EC_INVALID_REQUEST");
    }
    return { accepted: true };
}

function validateAcceptBody(body, authentication) {
    if (body === null || typeof body !== "object" || Array.isArray(body)
        || body.counterpart_account_id !== authentication.accountId
        || body.counterpart_device_id !== authentication.deviceId
        || !isBoundedText(body.counterpart_account_id)
        || !isBoundedText(body.counterpart_device_id)
        || !isBoundedText(body.prekey_bundle_id)
        || !timestampWithinSkew(body.accepted_at_ms)
        || typeof body.x3dh_initial_message_hash !== "string"
        || typeof body.jti !== "string"
        || !isBoundedText(body.device_signature, 512)) {
        return validationError("EC_INVALID_REQUEST");
    }
    for (const field of ["x3dh_initial_message_hash", "jti"]) {
        const decoded = Buffer.from(body[field], "base64url");
        if (decoded.length !== 32 || decoded.toString("base64url") !== body[field]) {
            return validationError("EC_INVALID_REQUEST");
        }
    }
    if (body.invite_redemption_jti !== null && body.invite_redemption_jti !== undefined
        && !isBoundedText(body.invite_redemption_jti)) {
        return validationError("EC_INVALID_REQUEST");
    }
    // PREVIEW B-04c：簽章欄位必須是正規無填充 base64url 的 64 位元組 Ed25519 簽章（§23.4.4 :17537-17539、:17916）。
    const deviceSignature = decodeCanonicalBase64Url(body.device_signature, { length: 64 });
    if (deviceSignature === null) {
        return validationError("EC_SOVEREIGN_ACCEPTANCE_INVALID");
    }
    return { accepted: true, deviceSignature };
}

function validateEnvelopeBody(body, authentication, maxPayloadBytes) {
    if (body === null || typeof body !== "object" || Array.isArray(body)
        || body.sender_account_id !== authentication.accountId
        || body.sender_device_id !== authentication.deviceId
        || !isBoundedText(body.sender_account_id)
        || !isBoundedText(body.sender_device_id)
        || !timestampWithinSkew(body.created_at_ms)) {
        return validationError("EC_ENVELOPE_INVALID");
    }
    // PREVIEW HARDEN-1 H5：message_id 必須是 16 octets 的 22 字元正規 base64url（L1344、L1549）；格式錯誤 → 400 EC_INVALID_REQUEST（L4729）。
    if (!isMessageId(body.message_id)) {
        return validationError("EC_INVALID_REQUEST");
    }
    const header = decodeCanonicalBase64Url(body.header, { length: 41 });
    const ciphertext = decodeCanonicalBase64Url(body.ciphertext, { minLength: 1, maxLength: 1024 * 1024 });
    const tag = decodeCanonicalBase64Url(body.tag, { length: 16 });
    if (header === null || ciphertext === null || tag === null) {
        return validationError("EC_ENVELOPE_INVALID");
    }
    if (ciphertext.length > maxPayloadBytes) {
        // PREVIEW B-04：§23.1 :17050-17056 單則載荷上限 → 413 { errcode, max_bytes }。
        return { ...validationError("EC_PAYLOAD_TOO_LARGE", 413), errorFields: { max_bytes: maxPayloadBytes } };
    }
    return { accepted: true, header, ciphertext, tag };
}

// PREVIEW REPRO-1（ALPHA-1-REPRO-TESTS-20261102，Astra F08）：測試期交易觀測。只有建構伺服器時明確傳入
// transactionObserver 才會註冊（以 pool 為鍵）；預設無觀測、行為不變。事件只含操作名、嘗試序號、SQLSTATE、
// constraint 名與帳號對雜湊（不含帳號、權杖、金鑰或房間參考）。觀測函式可回傳 Promise 作為確定性併發閘門。
const transactionObservers = new WeakMap();
const backendDiagnostics = new WeakSet();

function observeTransaction(pool, event, pid) {
    const observer = transactionObservers.get(pool);
    if (observer === undefined) return;
    return observer(pid !== undefined && backendDiagnostics.has(pool) ? { ...event, pid } : event);
}

function pairDigest(left, right) {
    const [low, high] = [left, right].sort();
    return createHash("sha256").update(`${low}\u0000${high}`, "utf8").digest("hex").slice(0, 12);
}

function statementLabel(text) {
    // 去敏：只取 SQL 常數文字前綴（參數另以 $n 傳入，不在文字中），不含帳號、權杖、金鑰或房間參考。
    return typeof text === "string" ? text.replace(/\s+/gu, " ").trim().slice(0, 56) : "-";
}

function trackedClient(pool, client, tracker) {
    if (!transactionObservers.has(pool)) {
        return client;
    }
    // PREVIEW HARDEN-1：僅在測試明確注入觀測器時記錄「最後執行的語句標籤」，供定位 40001 由哪個語句觸發。
    return new Proxy(client, {
        get(target, property) {
            if (property === "query") {
                return (text, values) => {
                    tracker.statement = statementLabel(text);
                    return target.query(text, values);
                };
            }
            const value = Reflect.get(target, property);
            return typeof value === "function" ? value.bind(target) : value;
        },
    });
}

async function withSerializable(pool, operation, maxRetries = MAX_SERIALIZABLE_RETRIES, label = "serializable", { exclusiveLockKey = null } = {}) {
    let lastError;
    for (let attempt = 0; attempt < maxRetries; attempt += 1) {
        const client = await pool.connect();
        const tracker = { statement: "BEGIN" };
        let locked = false;
        try {
            if (exclusiveLockKey !== null) {
                // PREVIEW HARDEN-1 H3：在 BEGIN 之前（快照建立之前）取得 session 級 advisory lock，使同類交易彼此不重疊。
                // 交易級鎖（BEGIN 後的 pg_advisory_xact_lock）無效：SERIALIZABLE 快照在第一個語句開始時就已建立，
                // 等鎖的交易仍與持鎖交易並行，SSI 照樣判定讀寫相依。
                tracker.statement = "pg_advisory_lock";
                if (backendDiagnostics.has(pool)) {
                    await observeTransaction(pool, { kind: "lock_request", label, attempt, pid: client.processID });
                }
                await client.query("SELECT pg_advisory_lock($1::int, $2::int)", exclusiveLockKey);
                locked = true;
                tracker.statement = "BEGIN";
            }
            await client.query("BEGIN ISOLATION LEVEL SERIALIZABLE");
            // PREVIEW REPRO-1（F08 已定位）：全新或很小的資料表上規劃器會選循序掃描，SERIALIZABLE 因而對整張表加
            // relation 級 SIRead 鎖，使彼此無關的交易（不同帳號對）互判讀寫衝突、40001 連續重試直到耗盡。
            // 依 PostgreSQL 文件對 SSI 的建議引導改用索引掃描（只影響本交易的查詢計畫，不改語意或隔離等級）。
            await client.query("SET LOCAL enable_seqscan = off");
            const result = await operation(trackedClient(pool, client, tracker), attempt);
            tracker.statement = result?.rollback ? "ROLLBACK" : "COMMIT";
            if (result?.rollback) {
                await client.query("ROLLBACK");
            } else {
                await client.query("COMMIT");
            }
            await observeTransaction(pool, { kind: "attempt_end", label, attempt, outcome: result?.rollback ? "rollback" : "commit", sqlstate: null });
            return result;
        } catch (error) {
            lastError = error;
            // Preserve detection-time metadata without awaiting diagnostics or querying the failed session.
            if (backendDiagnostics.has(pool) && (error?.code === "40001" || error?.code === "40P01")) {
                void Promise.resolve().then(() => observeTransaction(pool, {
                    kind: "rollback_started", label, attempt, pid: client.processID,
                    sqlstate: error.code, statement: tracker.statement,
                })).catch(() => {});
            }
            await client.query("ROLLBACK").catch(() => {});
            const retriable = error?.code === "40001" || error?.code === "40P01";
            const reason = typeof error?.detail === "string" && error.detail.startsWith("Reason code: ")
                ? error.detail.slice("Reason code: ".length, 96)
                : null;
            await observeTransaction(pool, {
                kind: "attempt_end", label, attempt, outcome: retriable ? "retry" : "error",
                sqlstate: typeof error?.code === "string" ? error.code : null,
                statement: tracker.statement,
                reason,
            }, client.processID);
            if (!retriable) {
                throw error;
            }
        } finally {
            let unlockError;
            if (locked) {
                unlockError = await client.query("SELECT pg_advisory_unlock($1::int, $2::int)", exclusiveLockKey)
                    .then(() => undefined, (error) => error);
            }
            // 解鎖失敗時銷毀此連線（session 結束即釋放 advisory lock），不讓帶鎖連線回到連線池。
            client.release(unlockError);
        }
        if (attempt + 1 < maxRetries) {
            // 僅在可重試衝突後才會走到這裡（成功與其他錯誤已在上方 return/throw）。
            await delay(Math.ceil(Math.random() * SERIALIZABLE_BACKOFF_BASE_MS * (attempt + 1)));
        }
    }
    await observeTransaction(pool, { kind: "retry_exhausted", label, attempts: maxRetries, sqlstate: lastError?.code ?? null });
    throw lastError;
}

function withSerializableAs(label, options) {
    return (pool, operation) => withSerializable(pool, operation, MAX_SERIALIZABLE_RETRIES, label, options);
}

// PREVIEW HARDEN-1 H3（REPRO-1 F08 剩餘）：全新庫上不同帳號對的建房交易在小索引上共用同一頁，SIRead 頁級述詞鎖
// 使彼此無關的交易互判讀寫相依（觀測：sovereign_operation_replays_pkey 等索引頁；觸發語句分散於 UPDATE replays、
// INSERT rooms／members／audit outbox 與 COMMIT），只能靠 40001 重試、偶爾耗盡回 503。以帳號對為鍵的鎖擋不住跨帳號對
// 的頁級衝突，故 createRoom 以單一 session 級 advisory lock（BEGIN 之前取得）使建房交易彼此不重疊；仍是 SERIALIZABLE
// 單一交易（§23.4.2 L17197），pair-unique、冪等與錯誤碼不變。代價：同一資料庫上建房改為逐筆執行（PREVIEW 已知限制）。
const CREATE_ROOM_LOCK_KEY = Object.freeze([0x4c53494c, 1]);

async function roomCreateFacts(identity, authentication, body) {
    const invalid = () => new BusinessRefusal(403, "EC_SOVEREIGN_ACCEPTANCE_INVALID");
    if (!validateCreateBody(body, authentication).accepted || findForeignTierField(body) !== null) {
        throw new BusinessRefusal(400, "EC_INVALID_REQUEST");
    }
    let issue;
    if (Object.hasOwn(body, "prekey_binding")) {
        if (body.prekey_binding !== "bound" || !parseUuidV7(body.counterpart_prekey_bundle_id)) throw invalid();
        let r;
        try { r = await identity.issuedBundle(body.counterpart_prekey_bundle_id); }
        catch (error) { if (error.code === "EC_NOT_FOUND") throw invalid(); throw error; }
        if (r.result_http_status !== 200 || r.initiator_account_id !== authentication.accountId ||
            r.initiator_device_id !== authentication.deviceId || r.responder_account_id !== body.counterpart_account_id) throw invalid();
        issue = { resultHttpStatus: r.result_http_status, initiatorAccountId: r.initiator_account_id,
            initiatorDeviceId: r.initiator_device_id, responderAccountId: r.responder_account_id,
            responderDeviceId: r.responder_device_id, identityKeyPublic: Buffer.from(r.identity_key_public, "base64url") };
    }
    let device;
    const dependencies = [[body.counterpart_account_id, null, "account"]];
    const selected = body.counterpart_device_id ?? issue?.responderDeviceId;
    if (selected || Object.hasOwn(body, "counterpart_device_id") || Object.hasOwn(body, "counterpart_identity_key")) {
        const denied = () => new BusinessRefusal(403, "EC_DEVICE_BINDING_INVALID");
        if (!isBoundedText(selected) || (issue && selected !== issue.responderDeviceId)) throw denied();
        let d;
        try { d = await identity.device(body.counterpart_account_id, selected); }
        catch (error) { if (error.status === 404) throw denied(); throw error; }
        if (d.revoked || d.state !== "active") throw denied();
        device = { state: d.state, notRevoked: true, identityKeyPublic: Buffer.from(d.device_identity_key_public, "base64url") };
        if (issue && !device.identityKeyPublic.equals(issue.identityKeyPublic)) throw invalid();
        if (Object.hasOwn(body, "counterpart_device_id") || Object.hasOwn(body, "counterpart_identity_key")) {
            if (body.counterpart_device_id !== selected || body.counterpart_identity_key !== d.device_identity_key_public) throw denied();
        }
        dependencies.push([body.counterpart_account_id, selected, "passive"]);
    }
    return { dependencies, issue, device };
}

export function createSplitRoomCreateAdapter({ pool, identityClient, routeKey, routeWrapKeyring, homeServerDomain }) {
    const routeKeys = resolveRouteKeys(undefined, routeKey, routeWrapKeyring);
    const actor = claims => ({ accountId: claims.account_id, deviceId: claims.device_id });
    return {
        security: { operation_id: "room.create", kind: "write", dependencies: "transactional",
            request_binding: "canonical-digest", idempotency: "logical-request", response: "short-lived", activity: "commit" },
        enableSeqscanOff: true,
        async beforeBegin(lock, pid) {
            await observeTransaction(pool, { kind: "lock_request", label: "create_room", attempt: 0 }, pid);
            await lock(...CREATE_ROOM_LOCK_KEY);
        },
        async authorize(client, claims, request) {
            const { dependencies } = await roomCreateFacts(identityClient, actor(claims), request.body);
            // Replays and handoffs must still belong to a current joined member of this pair.
            const existing = await client.query(`SELECT r.state, m.membership_state,
                m.membership_epoch=r.membership_epoch AND r.membership_epoch=1 AS current
                FROM sovereign_rooms r LEFT JOIN sovereign_room_members m ON m.opaque_room_ref=r.opaque_room_ref AND m.account_id=$1
                WHERE LEAST(r.creator_account_id,r.counterpart_account_id)=LEAST($1::text,$2::text)
                  AND GREATEST(r.creator_account_id,r.counterpart_account_id)=GREATEST($1::text,$2::text)`,
                [claims.account_id, request.body.counterpart_account_id]);
            const row = existing.rows[0];
            if (row && (!["initializing", "active"].includes(row.state) || row.membership_state !== "joined" || !row.current)) {
                throw new BusinessRefusal(409, "EC_SOVEREIGN_ROOM_NOT_ACTIVE");
            }
            return dependencies;
        },
        async execute(client, claims, request) {
            const authentication = actor(claims);
            const facts = await roomCreateFacts(identityClient, authentication, request.body);
            const result = await insertSovereignRoom(client, { pool, authentication, body: request.body,
                idempotencyKey: request.id, homeServerDomain, routeKeys }, () => facts.device, () => facts.issue);
            if (!result.accepted) throw new BusinessRefusal(result.httpStatus, result.errcode);
            return Buffer.from(JSON.stringify(result.responseBody));
        },
    };
}

async function departOnClient(client,{raw,authentication,body,key},routeKey) {
    if (!Number.isSafeInteger(body.departed_at_ms)) return validationError("EC_SOVEREIGN_DEPART_INVALID",400);
    if (body.account_id !== authentication.accountId || body.device_id !== authentication.deviceId)
        return validationError("EC_SOVEREIGN_DEPART_FORBIDDEN", 403);
    const hash = createHash("sha256").update(raw).update(JSON.stringify([body.account_id, body.device_id, body.departed_at_ms])).digest();
    const room = (await client.query("SELECT state FROM sovereign_rooms WHERE opaque_room_ref=$1 FOR UPDATE", [raw])).rows[0];
    const member = (await client.query("SELECT membership_state FROM sovereign_room_members WHERE opaque_room_ref=$1 AND account_id=$2 FOR UPDATE", [raw, authentication.accountId])).rows[0];
    if (!member) return validationError("EC_SOVEREIGN_DEPART_FORBIDDEN", 403);
    const replay = (await client.query("SELECT request_hash,response_body FROM sovereign_depart_replays WHERE account_id=$1 AND idempotency_key=$2", [authentication.accountId, key])).rows[0];
    if (replay) return Buffer.from(replay.request_hash).equals(hash)
        ? { accepted: true, httpStatus: 200, responseBody: replay.response_body } : validationError("EC_IDEMPOTENCY_CONFLICT", 409);
    const ts = Number((await client.query("SELECT floor(extract(epoch FROM clock_timestamp())*1000)::bigint AS t")).rows[0].t);
    if (room?.state !== "active" || member.membership_state !== "joined" || Math.abs(ts - body.departed_at_ms) > 60000)
        return validationError("EC_SOVEREIGN_DEPART_INVALID", 409);
    await client.query("UPDATE sovereign_room_members SET membership_state='departed',ended_at_ms=$3 WHERE opaque_room_ref=$1 AND account_id=$2 AND membership_state='joined'", [raw, authentication.accountId, ts]);
    const responseBody = { state: "departed", departed_at_ms: ts };
    await client.query("INSERT INTO sovereign_depart_replays(account_id,idempotency_key,request_hash,response_body) VALUES ($1,$2,$3,$4)", [authentication.accountId, key, hash, responseBody]);
    const ref = roomLogRef(deriveLogRedactionKey(routeKey), raw);
    await insertAuditOutbox(client, { eventType: "SOVEREIGN_ROOM_SUSPENDED", actor: authentication.accountId, subject: ref,
        metadata: { room_log_ref: ref, cause: "member_departed", suspended_at_ms: ts }, occurredAtMs: ts });
    return { accepted: true, httpStatus: 200, responseBody };
}

export function createSplitRoomOperations(options) {
    const operations = createSplitRoomWrites({...options, issueDailyCap:resolveInviteIssueDailyCap(options.inviteIssueDailyCapPerAccount),
        maxPayloadBytes:resolveBlindRoutingLimits(options.blindRoutingPosture).maxPayloadBytes});
    const routeKeys = resolveRouteKeys(undefined,options.routeKey,options.routeWrapKeyring);
    for (const [name,adapter] of discoveryReads(options,listRoomsOnClient,encodeRoomReference)) operations.set(name,adapter);
    const routeArgs = args => ({...args,parsed:{raw:args.raw,canonical:encodeRoomReference(args.raw,options.homeServerDomain)},routeKeys,hasRequestBody:false});
    operations.set("room.depart",memberOperation(options,"room.depart",(client,args)=>departOnClient(client,args,routeKeys.routeKey)));
    for (const op of ["room.device_pins.read","room.device_pins.publish"]) {
        operations.set(op,memberOperation(options,op,null,op.endsWith(".read")?"read":"write"));
    }
    operations.set("room.route.issue",memberOperation(options,"room.route.issue",(c,a)=>issueRouteOnClient(c,routeArgs(a))));
    operations.set("room.route.recover",memberOperation(options,"room.route.recover",(c,a)=>recoverRouteOnClient(c,routeArgs(a)),"stateful-read"));
    const receiptAad = (id,kid) => routeTokenWrapAad("x3dh_receipt_jti",id,"PREVIEW",kid);
    const deviceKey = (devices,account,device) => {
        const row = devices.find(d=>d.account_id===account && d.device_id===device);
        return row && {state:"active",notRevoked:true,identityKeyPublic:Buffer.from(row.identity_key,"base64url")};
    };
    const readReceipt=(client,args)=>
        getReceiptsOnClient(client,{...args,params:new URLSearchParams(args.request.params),split:true,
            unseal:row=>unwrapRouteToken(routeKeys.wrapKeyring,kid=>receiptAad(row.receipt_id,kid),row.wrap_kid,row.wrap)});
    operations.set("room.x3dh_receipt.read",memberOperation(options,"room.x3dh_receipt.read",readReceipt,"read"));
    operations.set("room.x3dh_receipt.post",memberOperation(options,"room.x3dh_receipt.post",(client,args)=>{
        const {request,material,body}=args;
        const signed={body,requestHash:Buffer.from(request.wireHash,"base64url"),preimage:receiptPreimage(body)};
        return postReceiptOnClient(client,{...args,signed,routeKey:routeKeys.routeKey,cap:request.cap,
            seal:(id,bytes)=>wrapRouteToken(routeKeys.wrapKeyring,kid=>receiptAad(id,kid),bytes)},{
            device:(_,account,id)=>deviceKey(material.devices,account,id),
            issue:(_,id)=>id===material.bundleId ? material.bundle : null,
            roster:(_,account)=>material.roster.filter(d=>d.account_id===account),
        });
    }));
    const sendTarget=async (db,caller,request)=>{
        const {rows:[route]}=await db.query(`SELECT opaque_room_ref,account_id,device_id FROM sovereign_device_routes
            WHERE route_token_hash=$1 AND route_state='active'`,[Buffer.from(request.routeHash,"base64url")]);
        if (!route) throw new BusinessRefusal(404,"EC_ROUTE_TOKEN_INVALID");
        return {room:route.opaque_room_ref.toString("base64url"),target:[route.account_id,route.device_id,"passive"]};
    };
    operations.set("envelope.send",memberOperation(options,"envelope.send",(client,args)=>sendEnvelopeOnClient(client,{
        ...args,routeHash:Buffer.from(args.request.routeHash,"base64url"),routeKey:routeKeys.routeKey,
        maxPayloadBytes:args.request.maxBytes,blindTrafficCapBytes:args.request.dailyBytes,idempotencyKey:args.key,
    },args.material),"write",sendTarget));
    const fetchOwner=async (db,caller,request)=>{
        const result=await authorizeRouteOwner(db,Buffer.from(request.routeHash,"base64url"),caller);
        if (!result.accepted) throw new BusinessRefusal(result.httpStatus,result.errcode);
        return result.owner.roomRaw.toString("base64url");
    };
    operations.set("envelope.fetch",memberOperation(options,"envelope.fetch",async(client,{authentication,raw,request})=>{
        const routeHash=Buffer.from(request.routeHash,"base64url");
        const envelopes=await readRouteEnvelopes(client,{routeHash,owner:{...authentication,roomRaw:raw},
            afterSequence:BigInt(request.after),routeKey:routeKeys.routeKey,coordinated:true});
        return {accepted:true,responseBody:{envelopes,next_cursor:envelopes.at(-1)?.cursor??request.since}};
    },"stateful-read",fetchOwner));
    operations.set("room.x3dh_receipt.stream",memberOperation(options,"room.x3dh_receipt.stream",async(client,args)=>{
        const result=await readReceipt(client,args);
        if (!result.accepted) return result;
        const receipt=result.responseBody.receipts[0];
        if (receipt?.receipt_seq!==args.request.sequence) throw new BusinessRefusal(204,"EC_NOT_FOUND");
        return {accepted:true,responseBody:Buffer.from(`event: ec.x3dh.acceptance\ndata: ${JSON.stringify({type:"ec.x3dh.acceptance",...receipt})}\n\n`)};
    },"read",fetchOwner));
    operations.set("envelope.stream",memberOperation(options,"envelope.stream",async(client,{authentication,raw,request})=>{
        const routeHash=Buffer.from(request.routeHash,"base64url");
        const envelopes=await readRouteEnvelopes(client,{routeHash,owner:{...authentication,roomRaw:raw},
            afterSequence:BigInt(request.after),routeKey:routeKeys.routeKey,coordinated:true,envelopeId:request.envelopeId});
        if (!envelopes.length) throw new BusinessRefusal(204,"EC_NOT_FOUND");
        const frames=envelopes.map(envelope=>`id: ${envelope.cursor}\ndata: ${JSON.stringify({type:"ec.msg.encrypted",...envelope})}\n\n`);
        return {accepted:true,responseBody:Buffer.from(frames.join(""))};
    },"read",fetchOwner));
    const ackOwner=async (db,caller,request)=>{
        const {rows:[envelope]}=await db.query(`SELECT opaque_room_ref FROM sovereign_fanout_envelopes
            WHERE envelope_id=$1 AND target_account_id=$2 AND target_device_id=$3
            UNION ALL SELECT e.opaque_room_ref FROM sovereign_envelopes e JOIN sovereign_device_routes d
            ON d.route_token_hash=e.recipient_route_hash WHERE e.envelope_id=$1 AND d.account_id=$2 AND d.device_id=$3`,
            [request.envelopeId,caller.accountId,caller.deviceId]);
        if (!envelope) throw new BusinessRefusal(404,"EC_ENVELOPE_ACK_INVALID");
        return envelope.opaque_room_ref.toString("base64url");
    };
    operations.set("envelope.ack",memberOperation(options,"envelope.ack",(client,args)=>acknowledgeEnvelopeOnClient(client,{
        ...args,envelopeId:args.request.envelopeId,routeKey:routeKeys.routeKey,
        readDeviceIdentityForShare:(_,account,id)=>deviceKey(args.devices,account,id),
    }),"write",ackOwner));
    operations.set("room.create", createSplitRoomCreateAdapter(options));
    operations.set("room.accept", createSplitRoomAcceptAdapter(options));
    for (const op of ["envelope.fanout","envelope.fanout.initial"]) operations.set(op,splitFanoutAdapter(options,op));
    return operations;
}

export async function createSovereignRoom(options) {
    const {pool, authentication, body, exclusiveLock = true} = options;
    const valid = validateCreateBody(body, authentication);
    if (!valid.accepted) return valid;
    return withSerializableAs("create_room", { exclusiveLockKey: exclusiveLock ? CREATE_ROOM_LOCK_KEY : null })(pool, async client => {
        const authority = await readLiveAuthority(client, authentication);
        if (!authority.accepted) return { ...authority, rollback: true };
        return insertSovereignRoom(client, options);
    });
}

async function insertSovereignRoom(client, { pool, authentication, body, idempotencyKey, homeServerDomain, routeKeys },
    deviceIdentity = readDeviceIdentityForShare, prekeyIssue = readPrekeyBundleIssueForShare) {
    const routeKey = routeKeys.routeKey;
    const requestHash = hashRequest(body);
    const replayContext = {
        routeKeys, field: "creator_route_token", operationKind: "create_room",
        actorAccountId: authentication.accountId, idempotencyKey,
    };
    const replay = await readReplay(client, authentication.accountId, idempotencyKey, "create_room", requestHash);
    if (replay) {
        return replay.replay ? replayWithRouteToken(replay, replayContext, 201) : { ...replay, rollback: true };
    }
    // PREVIEW REGRESS-1：只有明示 bound 的請求啟用建房時綁定；舊流程會在建房後另領接受 bundle。
    // 嚴格請求的模式、UUID 或發行紀錄無效一律拒絕，不能退回 unbound_preview。
    // PREVIEW 2-A：在配置房參考前核對帶外公鑰；實際領束仍由發起端獨立比對。
    const selected = body.counterpart_device_id;
    if (Object.hasOwn(body, "counterpart_device_id") || Object.hasOwn(body, "counterpart_identity_key")) {
        const trusted = decodeCanonicalBase64Url(body.counterpart_identity_key, { length: 32 });
        const device = isBoundedText(selected) && await deviceIdentity(client, body.counterpart_account_id, selected);
        if (!trusted || !device || device.state !== "active" || !device.notRevoked || !device.identityKeyPublic.equals(trusted)) {
            return { ...validationError("EC_DEVICE_BINDING_INVALID", 403), rollback: true };
        }
    }
    let binding = null;
    if (Object.hasOwn(body, "prekey_binding")) {
        if (body.prekey_binding !== "bound" || !parseUuidV7(body.counterpart_prekey_bundle_id)) return { ...validationError("EC_SOVEREIGN_ACCEPTANCE_INVALID", 403), rollback: true };
        const issue = await prekeyIssue(client, body.counterpart_prekey_bundle_id);
        const target = issue ? await deviceIdentity(client, issue.responderAccountId, issue.responderDeviceId) : null;
        const consumed = await client.query(`SELECT 1 FROM sovereign_accept_prekey_consumptions WHERE prekey_bundle_id=$1
            UNION ALL SELECT 1 FROM sovereign_handshake_retry_bindings WHERE prekey_bundle_id=$1`, [body.counterpart_prekey_bundle_id]);
        binding = validateRoomPrekeyIssue({ bundleId: body.counterpart_prekey_bundle_id, issue,
            creatorAccountId: authentication.accountId, creatorDeviceId: authentication.deviceId,
            counterpartAccountId: body.counterpart_account_id, targetDevice: target, consumed: consumed.rowCount !== 0 });
        if (!binding || (selected && selected !== binding.counterpart_device_id)) return { ...validationError("EC_SOVEREIGN_ACCEPTANCE_INVALID", 403), rollback: true };
    }
    const nowMs = BigInt(body.created_at_ms);
    const expiresAtMs = Number(nowMs) + 48 * 60 * 60 * 1000;
    await insertReplay(client, {
        actorAccountId: authentication.accountId,
        idempotencyKey,
        operationKind: "create_room",
        requestHash,
        expiresAtMs,
    });
    const insertedReplay = await readReplay(client, authentication.accountId, idempotencyKey, "create_room", requestHash);
    if (insertedReplay?.replay) {
        return replayWithRouteToken(insertedReplay, replayContext, 201);
    }
    let raw;
    let room = null;
    const pair = pairDigest(authentication.accountId, body.counterpart_account_id);
    // 測試期閘門：此時本交易快照已建立（上方已讀權限與重放列），尚未嘗試寫入房間列。
    await observeTransaction(pool, { kind: "room_insert_ready", label: "create_room", pair }, client.processID);
    for (let attempt = 0; attempt < 3; attempt += 1) {
        raw = randomBytes(32);
        await client.query("SAVEPOINT room_insert_attempt");
        try {
            const inserted = await client.query(`
                INSERT INTO sovereign_rooms(
                    opaque_room_ref, creator_account_id, counterpart_account_id,
                    state, membership_epoch, created_at_ms,
                    counterpart_prekey_bundle_id, creator_device_id, counterpart_device_id, selected_counterpart_device_id
                ) VALUES ($1, $2, $3, 'initializing', 1, $4, $5, $6, $7, $8)
                RETURNING opaque_room_ref, state, membership_epoch, created_at_ms, counterpart_prekey_bundle_id
            `, [raw, authentication.accountId, body.counterpart_account_id, body.created_at_ms,
                binding?.counterpart_prekey_bundle_id ?? null, binding?.creator_device_id ?? null, binding?.counterpart_device_id ?? null, selected ?? null]);
            room = inserted.rows[0];
            await client.query("RELEASE SAVEPOINT room_insert_attempt");
            break;
        } catch (error) {
            if (error?.code !== "23505") {
                throw error;
            }
            await client.query("ROLLBACK TO SAVEPOINT room_insert_attempt");
            if (["sovereign_rooms_account_pair_unique", "sovereign_rooms_prekey_bundle_unique"].includes(error.constraint)) {
                const existing = await client.query(`
                    SELECT opaque_room_ref, state, membership_epoch, created_at_ms,
                           creator_account_id, counterpart_account_id, counterpart_prekey_bundle_id, creator_device_id, counterpart_device_id, selected_counterpart_device_id
                    FROM sovereign_rooms
                    WHERE state <> 'purged' AND LEAST(creator_account_id, counterpart_account_id) = LEAST($1, $2)
                      AND GREATEST(creator_account_id, counterpart_account_id) = GREATEST($1, $2)
                    FOR UPDATE
                `, [authentication.accountId, body.counterpart_account_id]);
                room = existing.rows[0] ?? null;
                await observeTransaction(pool, {
                    kind: "unique_violation", label: "create_room", pair,
                    constraint: error.constraint, existingVisible: room !== null,
                });
                if (room === null) {
                    if (error.constraint === "sovereign_rooms_prekey_bundle_unique") return { ...validationError("EC_IDEMPOTENCY_CONFLICT", 409), rollback: true };
                    // PREVIEW REPRO-1（F08 已定位）：衝突的房間由並發交易在本交易快照之後提交，舊快照看不到它。
                    // 這是序列化衝突而非參考產生失敗（:17149 該碼只限 CSPRNG 唯一性重試）；整筆以 40001 交回
                    // withSerializable 用新快照重試，新快照必可見已提交的房間並回傳該房間。
                    const conflict = new Error("pair-unique conflict with a room committed after this snapshot");
                    conflict.code = "40001";
                    throw conflict;
                }
                if ((selected ?? null) !== room.selected_counterpart_device_id || (selected && room.creator_account_id !== authentication.accountId)) {
                    return { ...validationError("EC_IDEMPOTENCY_CONFLICT", 409), rollback: true };
                }
                if (binding ? matchesRoomPrekeyBinding(room, { bundleId: binding.counterpart_prekey_bundle_id,
                    counterpartAccountId: body.counterpart_account_id, counterpartDeviceId: binding.counterpart_device_id,
                    creatorDeviceId: authentication.deviceId }) !== true : room.counterpart_prekey_bundle_id !== null) {
                    return { ...validationError("EC_IDEMPOTENCY_CONFLICT", 409), rollback: true };
                }
                await client.query("RELEASE SAVEPOINT room_insert_attempt");
                break;
            }
            await observeTransaction(pool, { kind: "unique_violation", label: "create_room", pair, constraint: error.constraint ?? null, existingVisible: null });
            await client.query("RELEASE SAVEPOINT room_insert_attempt");
        }
    }
    if (!room) {
        return validationError("EC_ROOM_REF_GENERATION_FAILED", 503);
    }
    let creatorRouteToken = null;
    if (room.state === "initializing" && room.opaque_room_ref.equals(raw)) {
        await client.query(`
            INSERT INTO sovereign_room_members(
                opaque_room_ref, account_id, role, membership_state,
                membership_epoch, joined_at_ms, source_proof_hash
            ) VALUES
                ($1, $2, 'creator', 'joined', 1, $4, $3),
                ($1, $5, 'counterpart', 'pending', 1, NULL, $3)
        `, [room.opaque_room_ref, authentication.accountId, requestHash, body.created_at_ms, body.counterpart_account_id]);
        // PREVIEW B-04c：§23.4.2 :17197 同一交易建立 creator route 並寫入本地 SOVEREIGN_ROOM_CREATED outbox。
        creatorRouteToken = await insertActiveRoute(client, {
            routeKeys, roomRaw: room.opaque_room_ref, accountId: authentication.accountId, deviceId: authentication.deviceId,
        });
        const logRef = roomLogRef(deriveLogRedactionKey(routeKey), room.opaque_room_ref);
        await insertAuditOutbox(client, {
            eventType: "SOVEREIGN_ROOM_CREATED",
            actor: authentication.accountId,
            subject: logRef,
            metadata: {
                room_log_ref: logRef,
                creator_account_id: authentication.accountId,
                counterpart_home_server: homeServerOf(body.counterpart_account_id, homeServerDomain),
                created_at_ms: Number(room.created_at_ms),
            },
            occurredAtMs: Number(room.created_at_ms),
        });
    }
    const responseBody = roomResponse({
        raw: room.opaque_room_ref,
        homeServerDomain,
        state: room.state,
        membershipEpoch: Number(room.membership_epoch),
        createdAtMs: Number(room.created_at_ms),
    });
    responseBody.prekey_binding = room.counterpart_prekey_bundle_id === null ? "unbound_preview" : "bound";
    if (room.state === "initializing") {
        responseBody.counterpart_route_status = "pending_prekey_acceptance";
    }
    await commitReplay(client, {
        actorAccountId: authentication.accountId,
        idempotencyKey,
        responseBody,
        responseHash: createHash("sha256").update(canonicalize(responseBody), "utf8").digest(),
        routeTokenWrap: creatorRouteToken === null ? null : wrapRouteToken(
            routeKeys.wrapKeyring, (kid) => routeTokenWrapAad("create_room", authentication.accountId, idempotencyKey, kid), creatorRouteToken,
        ),
    });
    // 收斂到他請求已建立的同一對房間時，不另發 route token（原 token 只回給建立它的請求）。
    return {
        accepted: true,
        httpStatus: 201,
        responseBody: creatorRouteToken === null
            ? responseBody
            : { ...responseBody, creator_route_token: creatorRouteToken.toString("base64url") },
    };
}

export async function acceptSovereignRoom(options) {
    return withSerializableAs("accept_room")(options.pool, async client => {
        const authority = await readLiveAuthority(client, options.authentication);
        if (!authority.accepted) return { ...authority, rollback: true };
        return acceptRoomOnClient(client, options);
    });
}

async function acceptRoomOnClient(client, { authentication, body, idempotencyKey, roomReference, homeServerDomain, routeKeys,
    nowMs = Date.now(), readDevice = readDeviceIdentityForShare, readIssue = readPrekeyBundleIssueForShare, recordIssue }) {
    const routeKey = routeKeys.routeKey;
    const parsed = decodeRoomReference(roomReference, homeServerDomain);
    if (!parsed) {
        return validationError("EC_ROOM_NOT_FOUND", 404);
    }
    const valid = validateAcceptBody(body, authentication);
    if (!valid.accepted) {
        return valid;
    }
    const requestHash = hashRequest(body);
    const replayContext = {
        routeKeys, field: "counterpart_route_token", operationKind: "accept_room",
        actorAccountId: authentication.accountId, idempotencyKey,
    };
    // PREVIEW B-04c：§23.4.4 :17554 授權拒絕一律 EC_SOVEREIGN_ACCEPTANCE_INVALID，整筆 ROLLBACK（無任何狀態變更）。
    const refuse = (httpStatus) => ({ ...validationError("EC_SOVEREIGN_ACCEPTANCE_INVALID", httpStatus), rollback: true });
        const replay = await readReplay(client, authentication.accountId, idempotencyKey, "accept_room", requestHash);
        if (replay) {
            return replay.replay ? replayWithRouteToken(replay, replayContext, 200) : { ...replay, rollback: true };
        }
        const roomResult = await client.query(`
            SELECT opaque_room_ref, state, membership_epoch, created_at_ms, creator_account_id,
                   counterpart_account_id, counterpart_prekey_bundle_id, creator_device_id, counterpart_device_id, selected_counterpart_device_id
            FROM sovereign_rooms
            WHERE opaque_room_ref = $1
            FOR UPDATE
        `, [parsed.raw]);
        const room = roomResult.rows[0];
        if (!room) {
            return { ...validationError("EC_ROOM_NOT_FOUND", 404), rollback: true };
        }
        // R15（:17545-17552）：簽者必須是 counterpart_device_id 指名的設備；該設備須登記於 counterpart_account_id、
        // active 且未撤銷，並以「該設備」登記的 Ed25519 Device Identity 公鑰驗證——在任何 prekey／成員／route／
        // 收據／房態變更之前。同帳號另一台設備的金鑰簽出的簽章亦拒絕。
        const signer = await readDevice(client, body.counterpart_account_id, body.counterpart_device_id);
        if (!signer || signer.state !== "active" || !signer.notRevoked) {
            return refuse(403);
        }
        const preimage = buildSovereignAcceptPreimage({ opaqueRoomRef: parsed.canonical, body });
        if (!verifySovereignAcceptSignature({
            preimage, signature: valid.deviceSignature, identityKeyPublic: signer.identityKeyPublic,
        })) {
            return refuse(403);
        }
        const expiresAtMs = Number(body.accepted_at_ms) + 48 * 60 * 60 * 1000;
        await insertReplay(client, {
            actorAccountId: authentication.accountId,
            idempotencyKey,
            operationKind: "accept_room",
            requestHash,
            expiresAtMs,
        });
        const memberResult = await client.query(`
            SELECT membership_state, role
            FROM sovereign_room_members
            WHERE opaque_room_ref = $1 AND account_id = $2
            FOR UPDATE
        `, [parsed.raw, authentication.accountId]);
        const member = memberResult.rows[0];
        if (!member || member.role !== "counterpart") {
            return { ...validationError("EC_SOVEREIGN_ACCEPT_FORBIDDEN", 403), rollback: true };
        }
        if (room.state !== "initializing" || member.membership_state !== "pending") {
            return { ...validationError("EC_SOVEREIGN_ACCEPT_INVALID", 409), rollback: true };
        }
        // PREVIEW B-04 建房綁定：同一 SERIALIZABLE 交易內驗證並消耗 §11.2 收據；任何拒絕整筆 ROLLBACK，
        // 成員、房態、route 皆不變（§11.2 :9617-9620、§23.4.4 :17555）。
        if (room.selected_counterpart_device_id && room.selected_counterpart_device_id !== body.counterpart_device_id) return refuse(403);
        const escrowRefusal = await checkHandshakeAccept(client, parsed.raw, body, nowMs, room.selected_counterpart_device_id !== null);
        if (escrowRefusal) return escrowRefusal;
        const receiptRefusal = await consumeAcceptReceipt(client, {
            inviteRedemptionJti: body.invite_redemption_jti ?? null,
            roomRaw: parsed.raw,
            accountId: authentication.accountId,
            nowMs,
            acceptIdempotencyKey: idempotencyKey,
        });
        if (receiptRefusal) {
            return receiptRefusal;
        }
        // prekey 所有權：bundle 須由建房者領取、responder 為指名的 counterpart 帳號＋設備，且已成功發出。
        if (!UUID_PATTERN.test(body.prekey_bundle_id)) {
            return refuse(403);
        }
        const bundle = await readIssue(client, body.prekey_bundle_id);
        if (!bundle
            || bundle.resultHttpStatus !== 200
            || bundle.responderAccountId !== body.counterpart_account_id
            || bundle.responderDeviceId !== body.counterpart_device_id
            || bundle.initiatorAccountId !== room.creator_account_id) {
            return refuse(403);
        }
        if (matchesRoomPrekeyBinding(room, { bundleId: body.prekey_bundle_id,
            counterpartAccountId: body.counterpart_account_id, counterpartDeviceId: body.counterpart_device_id,
            creatorDeviceId: bundle.initiatorDeviceId }) === false) return refuse(403);
        const creatorRoute = await client.query("SELECT 1 FROM sovereign_device_routes WHERE opaque_room_ref=$1 AND account_id=$2 AND device_id=$3 AND route_state='active' FOR SHARE",
            [parsed.raw, room.creator_account_id, bundle.initiatorDeviceId]);
        if (!creatorRoute.rowCount) return refuse(403);
        const elsewhere = await client.query(`SELECT 1 FROM sovereign_rooms WHERE counterpart_prekey_bundle_id=$1 AND opaque_room_ref<>$2
            UNION ALL SELECT 1 FROM sovereign_handshake_retry_bindings WHERE prekey_bundle_id=$1`, [body.prekey_bundle_id, parsed.raw]);
        if (elsewhere.rowCount) return refuse(409);
        // 一次性消耗：bundle、accept jti、房間三者皆唯一；任一已被使用即拒絕。
        const consumed = await client.query(`
            INSERT INTO sovereign_accept_prekey_consumptions(
                prekey_bundle_id, opaque_room_ref, counterpart_account_id, counterpart_device_id,
                accept_jti, x3dh_initial_message_hash, device_signature, accepted_at_ms
            ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
            ON CONFLICT DO NOTHING
            RETURNING prekey_bundle_id
        `, [
            body.prekey_bundle_id, parsed.raw, body.counterpart_account_id, body.counterpart_device_id,
            Buffer.from(body.jti, "base64url"), Buffer.from(body.x3dh_initial_message_hash, "base64url"),
            valid.deviceSignature, body.accepted_at_ms,
        ]);
        if (consumed.rowCount !== 1) {
            return refuse(409);
        }
        if (recordIssue) await recordIssue(client, bundle);
        const joinedAtMs = body.accepted_at_ms;
        await client.query(`
            UPDATE sovereign_room_members
            SET membership_state = 'joined', joined_at_ms = $3
            WHERE opaque_room_ref = $1 AND account_id = $2
        `, [parsed.raw, authentication.accountId, joinedAtMs]);
        const counterpartRouteToken = await insertActiveRoute(client, {
            routeKeys, roomRaw: parsed.raw, accountId: body.counterpart_account_id, deviceId: body.counterpart_device_id,
        });
        const routeAccounts = await client.query(`
            SELECT count(DISTINCT account_id)::int AS accounts
            FROM sovereign_device_routes
            WHERE opaque_room_ref = $1 AND route_state = 'active' AND account_id IN ($2, $3)
        `, [parsed.raw, room.creator_account_id, body.counterpart_account_id]);
        if (routeAccounts.rows[0].accounts !== 2) {
            return refuse(409);
        }
        const activated = await client.query(`
            UPDATE sovereign_rooms
            SET state = 'active', activated_at_ms = $2, version = version + 1,
                counterpart_prekey_bundle_id=$3, creator_device_id=$4, counterpart_device_id=$5
            WHERE opaque_room_ref = $1
            RETURNING membership_epoch
        `, [parsed.raw, joinedAtMs, body.prekey_bundle_id, bundle.initiatorDeviceId, body.counterpart_device_id]);
        const logRef = roomLogRef(deriveLogRedactionKey(routeKey), parsed.raw);
        await insertAuditOutbox(client, {
            eventType: "SOVEREIGN_ROOM_ACTIVATED",
            actor: authentication.accountId,
            subject: logRef,
            metadata: {
                room_log_ref: logRef,
                membership_epoch: Number(activated.rows[0].membership_epoch),
                activated_at_ms: joinedAtMs,
            },
            occurredAtMs: joinedAtMs,
        });
        const responseBody = {
            opaque_room_ref: `osr_${parsed.raw.toString("base64url")}`,
            room_reference: parsed.canonical,
            room_state: "active",
            membership_epoch: Number(room.membership_epoch),
            accepted_at_ms: joinedAtMs,
            counterpart_device_id: body.counterpart_device_id,
        };
        await commitReplay(client, {
            actorAccountId: authentication.accountId,
            idempotencyKey,
            responseBody,
            responseHash: createHash("sha256").update(canonicalize(responseBody), "utf8").digest(),
            routeTokenWrap: wrapRouteToken(
                routeKeys.wrapKeyring, (kid) => routeTokenWrapAad("accept_room", authentication.accountId, idempotencyKey, kid), counterpartRouteToken,
            ),
        });
        return {
            accepted: true,
            httpStatus: 200,
            responseBody: { ...responseBody, counterpart_route_token: counterpartRouteToken.toString("base64url") },
        };
}

function createSplitRoomAcceptAdapter({pool,identityClient,routeKey,routeWrapKeyring,homeServerDomain}) {
    const routeKeys = resolveRouteKeys(undefined,routeKey,routeWrapKeyring);
    const invalid = () => new BusinessRefusal(403,"EC_SOVEREIGN_ACCEPTANCE_INVALID");
    async function prepare(caller, request) {
        const body = request.body;
        const valid = validateAcceptBody(body,caller);
        if (!valid.accepted) throw new BusinessRefusal(valid.httpStatus,valid.errcode);
        if (!parseUuidV7(body.prekey_bundle_id)) throw invalid();
        try {
            const bundle = await issuedBundle(identityClient,body.prekey_bundle_id);
            if (bundle.resultHttpStatus !== 200 || bundle.responderAccountId !== caller.accountId || bundle.responderDeviceId !== caller.deviceId) throw invalid();
            const device = await identityClient.device(caller.accountId,caller.deviceId);
            if (device.revoked || bundle.identityKeyPublic.toString("base64url") !== device.device_identity_key_public) throw invalid();
            return {bundle,device};
        } catch (error) {
            if (error.status === 404) throw invalid();
            throw error;
        }
    }
    async function context(db, request, bundle) {
        const raw = Buffer.from(request.room,"base64url");
        const {rows:[room]} = await db.query(`SELECT r.state,r.membership_epoch::text AS epoch,r.counterpart_prekey_bundle_id,
            r.selected_counterpart_device_id,r.creator_device_id,r.counterpart_device_id,p.membership_state,
            h.prekey_bundle_id AS escrow_bundle,h.handshake_generation::text AS generation,h.dps_id
            FROM sovereign_rooms r JOIN sovereign_room_members p ON p.opaque_room_ref=r.opaque_room_ref
                AND p.account_id=r.counterpart_account_id AND p.membership_epoch=r.membership_epoch
            JOIN sovereign_room_members m ON m.opaque_room_ref=r.opaque_room_ref AND m.account_id=r.creator_account_id
                AND m.membership_state='joined' AND m.membership_epoch=r.membership_epoch
            JOIN sovereign_device_routes d ON d.opaque_room_ref=r.opaque_room_ref AND d.account_id=m.account_id
                AND d.device_id=$4 AND d.route_state='active'
            LEFT JOIN LATERAL (SELECT prekey_bundle_id,handshake_generation,dps_id FROM sovereign_handshake_escrows
                WHERE opaque_room_ref=r.opaque_room_ref ORDER BY handshake_generation DESC LIMIT 1) h ON true
            WHERE r.opaque_room_ref=$1 AND r.creator_account_id=$2 AND r.counterpart_account_id=$3`,
            [raw,bundle.initiatorAccountId,bundle.responderAccountId,bundle.initiatorDeviceId]);
        if (!room || !["initializing","active"].includes(room.state)
            || room.membership_state !== (room.state === "active" ? "joined" : "pending")
            || (request.epoch && request.epoch !== room.epoch)
            || (room.selected_counterpart_device_id && room.selected_counterpart_device_id !== bundle.responderDeviceId)
            || (room.counterpart_prekey_bundle_id && (room.counterpart_prekey_bundle_id !== request.body.prekey_bundle_id
                || room.creator_device_id !== bundle.initiatorDeviceId || room.counterpart_device_id !== bundle.responderDeviceId))
            || (room.escrow_bundle && (room.escrow_bundle !== request.body.prekey_bundle_id
                || room.generation !== bundle.handshakeGeneration || !room.dps_id.equals(bundle.dpsId)))) throw invalid();
        return {epoch:room.epoch,deps:[[bundle.initiatorAccountId,bundle.initiatorDeviceId,"passive"]]};
    }
    return {
        security:{operation_id:"room.accept",kind:"write",dependencies:"transactional",request_binding:"canonical-digest",
            idempotency:"logical-request",response:"short-lived",activity:"commit"},
        async candidates(caller,request) {
            const {bundle} = await prepare(caller,request);
            const {epoch,deps} = await context(pool,request,bundle);
            request.epoch ??= epoch;
            return deps;
        },
        prepare:(claims,request)=>prepare({accountId:claims.account_id,deviceId:claims.device_id},request),
        async authorize(client,claims,request,{bundle,device}) {
            const binding = claims.bindings.find(b=>b.role==="caller");
            if (String(device.key_version)!==binding?.key_version) throw invalid();
            return (await context(client,request,bundle)).deps;
        },
        async execute(client,claims,request,{bundle,device}) {
            const roomReference = encodeRoomReference(Buffer.from(request.room,"base64url"),homeServerDomain);
            const result = await acceptRoomOnClient(client,{authentication:{accountId:claims.account_id,deviceId:claims.device_id},
                body:request.body,idempotencyKey:request.id,roomReference,homeServerDomain,routeKeys,
                readDevice:()=>({state:device.state,notRevoked:!device.revoked,identityKeyPublic:bundle.identityKeyPublic}),
                readIssue:()=>bundle,
                recordIssue:db=>db.query(`INSERT INTO room_verified_bundle_issues
                    (bundle_id,initiator_account_id,initiator_device_id,responder_account_id,responder_device_id,dps_id,
                     handshake_generation,identity_key_public,spk_id,opk_id,verified_grant_id,verified_request_hash,verified_at_ms)
                    VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,floor(extract(epoch FROM clock_timestamp())*1000))`,
                    [request.body.prekey_bundle_id,bundle.initiatorAccountId,bundle.initiatorDeviceId,bundle.responderAccountId,
                        bundle.responderDeviceId,bundle.dpsId,bundle.handshakeGeneration,bundle.identityKeyPublic,bundle.spkId,
                        bundle.opkId,claims.grant_id,claims.request_hash])});
            if (!result.accepted) throw new BusinessRefusal(result.httpStatus,result.errcode,result.errorFields);
            return Buffer.from(JSON.stringify(result.responseBody));
        },
    };
}

export async function listSovereignRooms({ pool, authentication, homeServerDomain }) {
    return withSerializable(pool, async (client) => {
        const authority = await readLiveAuthority(client, authentication);
        if (!authority.accepted) {
            return { ...authority, rollback: true };
        }
        return listRoomsOnClient(client,{authentication,homeServerDomain});
    });
}

async function listRoomsOnClient(client,{authentication,homeServerDomain}) {
        const result = await client.query(`
            SELECT r.opaque_room_ref,
                   r.state,
                   r.membership_epoch,
                   r.created_at_ms,
                   counterpart.account_id AS counterpart_account_id,
                   counterpart.membership_state AS counterpart_membership_state,
                   counterpart_route.device_id AS counterpart_device_id
            FROM sovereign_rooms r
            JOIN sovereign_room_members member
              ON member.opaque_room_ref = r.opaque_room_ref
             AND member.account_id = $1
             AND member.membership_epoch = r.membership_epoch
            JOIN sovereign_room_members counterpart
              ON counterpart.opaque_room_ref = r.opaque_room_ref
             AND counterpart.account_id <> $1
             AND counterpart.membership_epoch = r.membership_epoch
            LEFT JOIN LATERAL (
                SELECT device_id
                FROM sovereign_device_routes
                WHERE opaque_room_ref = r.opaque_room_ref
                  AND account_id = counterpart.account_id
                  AND route_state = 'active'
                ORDER BY created_at_ms DESC, device_id ASC
                LIMIT 1
            ) counterpart_route ON TRUE
            WHERE member.membership_state = 'joined'
              AND counterpart.membership_state = 'joined'
              AND r.state = 'active'
            ORDER BY r.created_at_ms DESC, r.opaque_room_ref ASC
        `, [authentication.accountId]);
        const rooms = result.rows.map((row) => ({
            opaque_room_ref: `osr_${Buffer.from(row.opaque_room_ref).toString("base64url")}`,
            room_reference: encodeRoomReference(Buffer.from(row.opaque_room_ref), homeServerDomain),
            counterpart_account_id: row.counterpart_account_id,
            counterpart_device_id: row.counterpart_device_id ?? null,
            room_state: row.state,
            membership_state: "joined",
            counterpart_membership_state: row.counterpart_membership_state,
            membership_epoch: Number(row.membership_epoch),
            created_at_ms: Number(row.created_at_ms),
        }));
        return {
            accepted: true,
            httpStatus: 200,
            responseBody: { rooms },
        };
}

export async function createDeviceRoute({
    pool, authentication, roomReference, homeServerDomain, routeKeys, hasRequestBody = false,
}) {
    const parsed = decodeRoomReference(roomReference, homeServerDomain);
    if (!parsed) {
        return validationError("EC_ROOM_NOT_FOUND", 404);
    }
    return withSerializable(pool, async (client) => {
        const authority = await readLiveAuthority(client, authentication);
        if (!authority.accepted) {
            return { ...authority, rollback: true };
        }
        return issueRouteOnClient(client,{authentication,parsed,routeKeys,hasRequestBody});
    });
}

async function issueRouteOnClient(client,{authentication,parsed,routeKeys,hasRequestBody}) {
    const membership = await client.query(`
        SELECT r.state, m.membership_state
        FROM sovereign_rooms r
        JOIN sovereign_room_members m
          ON m.opaque_room_ref = r.opaque_room_ref AND m.account_id = $2
        WHERE r.opaque_room_ref = $1
        FOR UPDATE OF r, m
    `, [parsed.raw, authentication.accountId]);
    const room = membership.rows[0];
    if (!room || room.membership_state !== "joined") {
        return { ...validationError("EC_SOVEREIGN_MEMBER_FORBIDDEN", 403), rollback: true };
    }
    if (hasRequestBody) return { ...validationError("EC_INVALID_REQUEST"), rollback: true };
    if (room.state !== "active") {
        return { ...validationError("EC_SOVEREIGN_ROOM_NOT_ACTIVE", 409), rollback: true };
    }
    const existing = await client.query(`
        SELECT 1
        FROM sovereign_device_routes
        WHERE opaque_room_ref = $1 AND account_id = $2 AND device_id = $3
    `, [parsed.raw, authentication.accountId, authentication.deviceId]);
    if (existing.rowCount !== 0) {
        return { ...validationError("EC_ROUTE_ALREADY_ISSUED", 409), rollback: true };
    }
    // PREVIEW ROUTE-1：第二台以後設備的路由同樣寫入封裝紀錄，重新整理後可經 recover 冪等取回（審計 F-01）。
    const routeToken = await insertActiveRoute(client, {
        routeKeys, roomRaw: parsed.raw, accountId: authentication.accountId, deviceId: authentication.deviceId,
    });
    return {
        accepted: true,
        httpStatus: 200,
        responseBody: {
            route_token: routeToken.toString("base64url"),
            room_reference: parsed.canonical,
            device_id: authentication.deviceId,
        },
    };
}

// PREVIEW HS-1／ROUTE-1：只恢復 bearer 指名設備自己的 active 路由（主鍵與 AAD 皆綁帳號、設備、房間）。
// 有封裝 → 以 kid 選 active／previous 解封並核對 hash，冪等回同一權杖；kid 遺失、驗證失敗或 hash 不符 → 409
// EC_SOVEREIGN_REPLAY_INCONSISTENT（§23.4.8 L17918 recovery fails closed），不輪換、不寫入。
// 無封裝（升級前只寫 hash 的舊列）→ 同一 SERIALIZABLE 交易、持該列 FOR UPDATE 原子輪換：舊 hash 失效、新權杖寫封裝（R3）。
async function recoverDeviceRoute({ pool, authentication, roomReference, homeServerDomain, routeKeys, hasRequestBody }) {
    const parsed = decodeRoomReference(roomReference, homeServerDomain);
    if (!parsed) return validationError("EC_ROOM_NOT_FOUND", 404);
    return withSerializable(pool, async (client) => {
        const live = await readLiveAuthority(client, authentication);
        if (!live.accepted) return { ...live, rollback: true };
        return recoverRouteOnClient(client,{authentication,parsed,routeKeys,hasRequestBody});
    });
}

async function recoverRouteOnClient(client,{authentication,parsed,routeKeys,hasRequestBody}) {
    const device = { accountId: authentication.accountId, deviceId: authentication.deviceId, roomRaw: parsed.raw };
    const issued = (token) => ({ accepted: true, httpStatus: 200,
        responseBody: { route_token: token.toString("base64url"), room_reference: parsed.canonical, device_id: authentication.deviceId } });
    const route = (await client.query(`SELECT d.route_token_hash FROM sovereign_device_routes d
        JOIN sovereign_rooms r USING(opaque_room_ref) JOIN sovereign_room_members m USING(opaque_room_ref,account_id)
        WHERE d.opaque_room_ref=$1 AND d.account_id=$2 AND d.device_id=$3 AND d.route_state='active'
        AND m.membership_state='joined' AND r.state IN ('initializing','active') FOR UPDATE OF d FOR SHARE OF r,m`,
    [parsed.raw, authentication.accountId, authentication.deviceId])).rows[0];
    if (!route) return { ...validationError("EC_SOVEREIGN_MEMBER_FORBIDDEN", 403), rollback: true };
    if (hasRequestBody) return { ...validationError("EC_INVALID_REQUEST"), rollback: true };
    const sealed = (await client.query(`SELECT wrap_kid, wrap FROM sovereign_route_token_wraps
        WHERE route_token_hash=$1 AND opaque_room_ref=$2 AND account_id=$3 AND device_id=$4`,
    [route.route_token_hash, parsed.raw, authentication.accountId, authentication.deviceId])).rows[0];
    if (sealed) {
        const token = unwrapRouteToken(routeKeys.wrapKeyring, (kid) => deviceRouteWrapAad(device, kid), sealed.wrap_kid, sealed.wrap);
        if (token === null || !hashRouteToken(token, routeKeys.routeKey).equals(route.route_token_hash)) return replayInconsistent();
        return issued(token);
    }
    // 舊列已被 §23.4.5 單設備信封參照時不可換 hash（外鍵），受控失敗而不改動任何列。
    const referenced = await client.query("SELECT 1 FROM sovereign_envelopes WHERE recipient_route_hash=$1 LIMIT 1", [route.route_token_hash]);
    if (referenced.rowCount !== 0) return replayInconsistent();
    const routeToken = randomBytes(32);
    const routeHash = hashRouteToken(routeToken, routeKeys.routeKey);
    await client.query(`UPDATE sovereign_device_routes SET route_token_hash=$1
        WHERE route_token_hash=$2 AND opaque_room_ref=$3 AND account_id=$4 AND device_id=$5 AND route_state='active'`,
    [routeHash, route.route_token_hash, parsed.raw, authentication.accountId, authentication.deviceId]);
    await insertRouteWrap(client, { routeKeys, routeHash, ...device, routeToken });
    return issued(routeToken);
}

export async function sendSovereignEnvelope(options) {
    const {pool,authentication,routeToken,maxSerializableRetries=MAX_SERIALIZABLE_RETRIES}=options;
    const raw=decodeCanonicalBase64Url(routeToken,{length:32});
    if (!raw) return validationError("EC_ROUTE_TOKEN_INVALID",404);
    return withSerializable(pool,async client=>{
        const live=await readLiveAuthority(client,authentication);
        if (!live.accepted) return {...live,rollback:true};
        return sendEnvelopeOnClient(client,{...options,routeHash:hashRouteToken(raw,options.routeKey)},null);
    },maxSerializableRetries);
}

async function sendEnvelopeOnClient(client,{authentication,body,routeHash,routeKey,idempotencyKey,
    nowMs=Date.now(),maxPayloadBytes=resolveBlindRoutingLimits("standard").maxPayloadBytes,
    blindTrafficCapBytes=resolveBlindRoutingLimits("standard").dailyInboundBytesPerDevice}, grantMaterial) {
        const valid=validateEnvelopeBody(body,authentication,maxPayloadBytes);
        if (!valid.accepted) return valid;
        if (!validEnvelopeExpiry(body)) return validationError("EC_INVALID_REQUEST",400);
        const requestHash=hashEnvelopeRequest(routeHash,body);
        const routeResult = await client.query(`
            SELECT routes.opaque_room_ref,
                   routes.account_id AS recipient_account_id,
                   routes.device_id AS recipient_device_id,
                   routes.route_state,
                   rooms.state
            FROM sovereign_device_routes routes
            JOIN sovereign_rooms rooms USING (opaque_room_ref)
            WHERE routes.route_token_hash = $1
            FOR UPDATE OF rooms, routes
        `, [routeHash]);
        const route = routeResult.rows[0];
        if (!route) {
            return { ...validationError("EC_ROUTE_TOKEN_INVALID", 404), rollback: true };
        }
        const memberResult = await client.query(`
            SELECT membership_state
            FROM sovereign_room_members
            WHERE opaque_room_ref = $1 AND account_id = $2
            FOR UPDATE
        `, [route.opaque_room_ref, authentication.accountId]);
        if (memberResult.rows[0]?.membership_state !== "joined") {
            return { ...validationError("EC_SOVEREIGN_MEMBER_FORBIDDEN", 403), rollback: true };
        }
        if (route.state !== "active") {
            return { ...validationError("EC_SOVEREIGN_ROOM_NOT_ACTIVE", 409), rollback: true };
        }
        if (route.route_state !== "active") {
            return { ...validationError("EC_ROUTE_TOKEN_INVALID", 404), rollback: true };
        }
        // PREVIEW DEVICE-ADD-1：收件設備已撤銷（或不再存在）時，其路由視同失效——§9.1 L8513-L8514「rejects all new Sovereign
        // envelopes to or from that endpoint」。只拒絕、不改路由列（拒絕在狀態變更之前）；判定經 live-authorization（AUTHZ-1 單一模組）。
        const recipientActive = grantMaterial !== null
            ? grantMaterial.routeTarget?.[0]===route.recipient_account_id && grantMaterial.routeTarget?.[1]===route.recipient_device_id
            : await isDeviceActive(client,route.recipient_account_id,route.recipient_device_id);
        if (!recipientActive) {
            return { ...validationError("EC_ROUTE_TOKEN_INVALID", 404), rollback: true };
        }
        const replay = await client.query(`
            SELECT envelope_id, request_hash, sequence, created_at_ms
            FROM sovereign_envelopes
            WHERE sender_account_id = $1 AND idempotency_key = $2
            FOR UPDATE
        `, [authentication.accountId, idempotencyKey]);
        if (replay.rowCount !== 0) {
            const row = replay.rows[0];
            if (!Buffer.from(row.request_hash).equals(requestHash)) {
                return { ...validationError("EC_IDEMPOTENCY_CONFLICT", 409), rollback: true };
            }
            return {
                accepted: true,
                httpStatus: 200,
                responseBody: {
                    envelope_id: row.envelope_id,
                    sequence: String(row.sequence),
                    cursor: encodeCursor(routeHash, row.sequence, routeKey),
                    created_at_ms: Number(row.created_at_ms),
                },
            };
        }
        // PREVIEW HARDEN-1 H5：§23.4.5 L17656 duplicate tuple。同一 route（收件設備）上同一寄件帳號重用同一 message_id、
        // 但換了 Idempotency-Key → 409 EC_ENVELOPE_REPLAY。route 列已於上方 FOR UPDATE，同 route 的並發入列在此序列化。
        const duplicateMessage = await client.query(`
            SELECT 1 FROM sovereign_envelopes
            WHERE recipient_route_hash = $1 AND sender_account_id = $2 AND message_id = $3
            LIMIT 1
        `, [routeHash, authentication.accountId, body.message_id]);
        if (duplicateMessage.rowCount !== 0) {
            return { ...validationError("EC_ENVELOPE_REPLAY", 409), rollback: true };
        }
        // PREVIEW B-04：§23.1 每收件設備每 UTC 日入站上限；精確重試已於上方回傳，不重複計費。
        const overQuota = await chargeBlindInbound(client, {
            targets: [{
                accountId: route.recipient_account_id,
                deviceId: route.recipient_device_id,
                bytes: valid.header.length + valid.ciphertext.length + valid.tag.length,
            }],
            nowMs,
            capBytes: blindTrafficCapBytes,
        });
        if (overQuota) {
            return overQuota;
        }
        const sequenceResult = await client.query(`
            UPDATE sovereign_rooms
            SET envelope_sequence = envelope_sequence + 1
            WHERE opaque_room_ref = $1 AND state = 'active'
            RETURNING envelope_sequence
        `, [route.opaque_room_ref]);
        if (sequenceResult.rowCount !== 1) {
            return { ...validationError("EC_SOVEREIGN_ROOM_NOT_ACTIVE", 409), rollback: true };
        }
        const sequence = sequenceResult.rows[0].envelope_sequence;
        const envelopeId = randomUUID();
        await client.query(`
            INSERT INTO sovereign_envelopes(
                envelope_id, opaque_room_ref, recipient_route_hash,
                sender_account_id, sender_device_id, idempotency_key, request_hash,
                message_id, header_bytes, ciphertext_bytes, tag_bytes,
                sequence, created_at_ms, expires_at_ms
            ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)
        `, [
            envelopeId,
            route.opaque_room_ref,
            routeHash,
            authentication.accountId,
            authentication.deviceId,
            idempotencyKey,
            requestHash,
            body.message_id,
            valid.header,
            valid.ciphertext,
            valid.tag,
            sequence,
            body.created_at_ms,
            body.expires_at_ms ?? body.created_at_ms + 2592000000,
        ]);
        const eventRoomId = `osr_${Buffer.from(route.opaque_room_ref).toString("base64url")}`;
        const event = JSON.stringify(envelopeNotification(envelopeId,eventRoomId,route.recipient_account_id,route.recipient_device_id));
        if (grantMaterial !== null) {
            await client.query(`INSERT INTO room_eposync_outbox(event_id,action,room_id,room_sequence,content_bytes)
                VALUES ($1,'append',$2,$3,$4)`,[envelopeId,eventRoomId,sequence,Buffer.from(event)]);
        } else {
            await client.singleNodeEposync.append(client, envelopeId, eventRoomId, sequence, event);
        }
        return {
            accepted: true,
            httpStatus: 201,
            responseBody: {
                envelope_id: envelopeId,
                sequence: String(sequence),
                cursor: encodeCursor(routeHash, sequence, routeKey),
                created_at_ms: body.created_at_ms,
            },
        };
}

/**
 * PREVIEW AUTHZ-1：路由擁有者授權（拉取、SSE 初次連線、每批與每次重新授權共用）：route 存在、持有者即本設備、帳號仍為
 * joined 成員、房間 active、route active。須在已通過 readLiveAuthority 的同一交易內呼叫（FOR SHARE 鎖房間、路由與成員列）。
 */
async function authorizeRouteOwner(client, routeHash, authentication) {
    const routeResult = await client.query(`
        SELECT routes.opaque_room_ref, routes.account_id, routes.device_id,
               routes.route_state, rooms.state
        FROM sovereign_device_routes routes
        JOIN sovereign_rooms rooms USING (opaque_room_ref)
        WHERE routes.route_token_hash = $1
        FOR SHARE OF rooms, routes
    `, [routeHash]);
    const route = routeResult.rows[0];
    if (!route) {
        return validationError("EC_ROUTE_TOKEN_INVALID", 404);
    }
    const memberResult = await client.query(`
        SELECT membership_state
        FROM sovereign_room_members
        WHERE opaque_room_ref = $1 AND account_id = $2
        FOR SHARE
    `, [route.opaque_room_ref, authentication.accountId]);
    if (memberResult.rows[0]?.membership_state !== "joined"
        || route.account_id !== authentication.accountId
        || route.device_id !== authentication.deviceId) {
        return validationError("EC_SOVEREIGN_MEMBER_FORBIDDEN", 403);
    }
    if (route.state !== "active") {
        return validationError("EC_SOVEREIGN_ROOM_NOT_ACTIVE", 409);
    }
    if (route.route_state !== "active") {
        return validationError("EC_ROUTE_TOKEN_INVALID", 404);
    }
    return { accepted: true, owner: { roomRaw: Buffer.from(route.opaque_room_ref), accountId: route.account_id, deviceId: route.device_id } };
}

/** 路由可交付信封（單路由＋擁有者 fan-out），含游標之前的到期重試，依房間序號排序。 */
async function readRouteEnvelopes(client, { routeHash, afterSequence, owner, routeKey, coordinated=false, envelopeId }) {
    await maintainEnvelopesInTransaction(client, { roomRaw: owner.roomRaw, routeKey, split:coordinated });
    const rows = await leaseEnvelopes(client, { table: "sovereign_envelopes", roomRaw: owner.roomRaw, routeHash, envelopeId });
    const legacyEnvelopes = rows.map((row) => ({
        envelope_id: row.envelope_id,
        sender_account_id: row.sender_account_id,
        sender_device_id: row.sender_device_id,
        message_id: row.message_id,
        header: Buffer.from(row.header_bytes).toString("base64url"),
        ciphertext: Buffer.from(row.ciphertext_bytes).toString("base64url"),
        tag: Buffer.from(row.tag_bytes).toString("base64url"),
        sequence: String(row.sequence),
        cursor: encodeCursor(routeHash, row.sequence, routeKey),
        created_at_ms: Number(row.created_at_ms),
    }));
    // PREVIEW B-03a F4：同一 route 擁有者（房間, 帳號, 設備）自己的 fan-out 信封，共用房間序號與 cursor 契約。
    const fanoutEnvelopes = (await readFanoutEnvelopesAfter(client, {
        roomRaw: owner.roomRaw,
        accountId: owner.accountId,
        deviceId: owner.deviceId,
        coordinated, afterSequence, envelopeId,
    })).map((envelope) => ({
        ...envelope,
        cursor: encodeCursor(routeHash, envelope.sequence, routeKey),
    }));
    return [...legacyEnvelopes, ...fanoutEnvelopes]
        .sort((left, right) => (BigInt(left.sequence) < BigInt(right.sequence) ? -1 : 1));
}

export async function fetchSovereignEnvelopes({
    pool, authentication, routeToken, routeKey, since, onEnvelopeRoom,
}) {
    const rawRouteToken = decodeCanonicalBase64Url(routeToken, { length: 32 });
    if (rawRouteToken === null) {
        return validationError("EC_ROUTE_TOKEN_INVALID", 404);
    }
    const routeHash = hashRouteToken(rawRouteToken, routeKey);
    const afterSequence = decodeCursor(since, routeHash, routeKey);
    if (afterSequence === null) {
        return validationError("EC_CURSOR_INVALID", 400);
    }
    return withSerializable(pool, async (client) => {
        const authority = await readLiveAuthority(client, authentication);
        if (!authority.accepted) {
            return { ...authority, rollback: true };
        }
        const route = await authorizeRouteOwner(client, routeHash, authentication);
        if (!route.accepted) {
            return { ...route, rollback: true };
        }
        onEnvelopeRoom?.(route.owner.roomRaw);
        const envelopes = await readRouteEnvelopes(client, { routeHash, afterSequence, owner: route.owner, routeKey });
        return {
            accepted: true,
            httpStatus: 200,
            responseBody: {
                envelopes,
                next_cursor: envelopes.length === 0 ? since : envelopes.at(-1).cursor,
            },
        };
    });
}

export function createSovereignRoomServer({
    pool, issuerKeyring, homeServerDomain = "server.example", routeKey, routeWrapKeyring,
    identityClient, coordination,
    maxFanoutDevicesPerAccount, maxSerializableRetries, configurationSnapshot,
    clock, blindRoutingPosture, blindTrafficDailyCapBytes, inviteIssueDailyCapPerAccount,
    transactionObserver,
    observeBackendPids = false,
    // PREVIEW HARDEN-1 H3：預設 true。false 只供測試在「建房交易確實重疊」時覆蓋防禦路徑（REPRO-1 F08 快照不可見回 40001 重試）。
    createRoomExclusiveLock = true,
    // PREVIEW AUTHZ-1 A3：SSE 長連線重新授權間隔（毫秒）。規格未明訂；預設 15 秒（與 §8.1 L8355 心跳同步），上限 30 秒
    //（§9.1 L8511 30 秒撤銷傳播 SLA）。下限 50 只供測試縮短等待。
    streamReauthorizeIntervalMs,
    lifecycleMaintenanceIntervalMs = 1000,
    healthTimeoutMs = Number(process.env.M4_HEALTH_TIMEOUT_MS ?? 2000),
    // PREVIEW AUTHZ-1 A4：測試觀察閘門判定（路由名、結果、錯誤碼）；不含任何權杖或請求內容。
    authorizationObserver,
}) {
    if (Boolean(identityClient) !== Boolean(coordination)) throw new TypeError("incomplete split authority configuration");
    if (!pool || (!identityClient && !issuerKeyring) || !isBoundedText(homeServerDomain, 255)) {
        throw new TypeError("pool, issuerKeyring, and homeServerDomain are required");
    }
    if (transactionObserver !== undefined) {
        if (typeof transactionObserver !== "function") {
            throw new TypeError("transactionObserver must be a function");
        }
        transactionObservers.set(pool, transactionObserver);
        if (observeBackendPids) backendDiagnostics.add(pool);
        else backendDiagnostics.delete(pool);
    }
    if (authorizationObserver !== undefined && typeof authorizationObserver !== "function") {
        throw new TypeError("authorizationObserver must be a function");
    }
    if (streamReauthorizeIntervalMs !== undefined
        && (!Number.isInteger(streamReauthorizeIntervalMs)
            || streamReauthorizeIntervalMs < MIN_STREAM_REAUTHORIZE_INTERVAL_MS
            || streamReauthorizeIntervalMs > MAX_STREAM_REAUTHORIZE_INTERVAL_MS)) {
        throw new TypeError(`streamReauthorizeIntervalMs must be an integer in ${MIN_STREAM_REAUTHORIZE_INTERVAL_MS}..${MAX_STREAM_REAUTHORIZE_INTERVAL_MS}`);
    }
    const reauthorizeIntervalMs = streamReauthorizeIntervalMs ?? DEFAULT_STREAM_REAUTHORIZE_INTERVAL_MS;
    if (!Number.isInteger(lifecycleMaintenanceIntervalMs) || lifecycleMaintenanceIntervalMs < 100 || lifecycleMaintenanceIntervalMs > 60000) {
        throw new TypeError("lifecycleMaintenanceIntervalMs must be an integer in 100..60000");
    }
    // PREVIEW B-04：可注入時鐘（邀請效期、配額 UTC 日、retry_after）；盲路由 posture 與上限於建構時驗證，越界即丟出。
    if (clock !== undefined && typeof clock !== "function") {
        throw new TypeError("clock must be a function returning epoch milliseconds");
    }
    const now = clock ?? Date.now;
    let configuration = configurationSnapshot ? createTypedConfigurationReadFacade(configurationSnapshot) : null;
    let blindLimits = resolveBlindRoutingLimits(blindRoutingPosture ?? "standard");
    let blindTrafficCapBytes = resolveBlindTrafficDailyCap(blindLimits, blindTrafficDailyCapBytes);
    const inviteIssueDailyCap = resolveInviteIssueDailyCap(inviteIssueDailyCapPerAccount);
    // PREVIEW B-03a F2：cap 範圍外於建構（啟動）時丟出 EC_FANOUT_DEVICE_CAP_INVALID，不夾取。
    let fanoutDeviceCap = resolveFanoutDeviceCap(maxFanoutDevicesPerAccount);
    if (maxSerializableRetries !== undefined
        && (!Number.isInteger(maxSerializableRetries) || maxSerializableRetries < 1 || maxSerializableRetries > 64)) {
        throw new TypeError("maxSerializableRetries must be an integer in 1..64");
    }
    const fanoutRetries = maxSerializableRetries ?? MAX_SERIALIZABLE_RETRIES;
    // PREVIEW ROUTE-1：缺獨立路由 hash 金鑰或封裝金鑰環、或與簽發密鑰共用時於建構時丟出（fail-closed）。
    const routeKeys = resolveRouteKeys(issuerKeyring, routeKey, routeWrapKeyring);
    const effectiveRouteKey = routeKeys.routeKey;
    // In-process server-push bus: sendSovereignEnvelope success notifies every
    // open stream for the recipient route so new envelopes are pushed
    // immediately instead of waiting for a client poll cycle.
    const envelopeEvents = new EventEmitter();
    envelopeEvents.setMaxListeners(0);
    // PREVIEW：已經服務的房間持續維護，斷線／撤銷不停止保留期限；獨立入口另掃描重啟前的到期房間。
    const maintenanceRooms = new Map();
    const watchEnvelopeRoom = (raw) => maintenanceRooms.set(Buffer.from(raw).toString("hex"), Buffer.from(raw));
    let maintenanceBusy = false;
    const maintainWatchedRooms = async () => {
        if (maintenanceBusy) return;
        maintenanceBusy = true;
        try {
            for (const roomRaw of maintenanceRooms.values()) {
                const batch = await maintainEnvelopeLifecycle({ pool, roomRaw, routeKey: effectiveRouteKey, split: Boolean(identityClient) });
                if (batch.purged > 0) await delay(100);
            }
        } catch {
            // 不輸出資料庫例外或密文；讀取路徑會重新檢查期限，維護失敗不放寬交付。
        } finally { maintenanceBusy = false; }
    };
    const routeChannel = (routeHash) => `route:${Buffer.from(routeHash).toString("hex")}`;
    async function streamSovereignEnvelopes({ request, response, authentication, routeToken, since }) {
        const rawRouteToken = decodeCanonicalBase64Url(routeToken, { length: 32 });
        if (rawRouteToken === null) {
            writeJson(response, 404, { errcode: "EC_ROUTE_TOKEN_INVALID" });
            return;
        }
        const routeHash = hashRouteToken(rawRouteToken, effectiveRouteKey);
        const afterSequence = decodeCursor(since, routeHash, effectiveRouteKey);
        if (afterSequence === null) {
            writeJson(response, 400, { errcode: "EC_CURSOR_INVALID" });
            return;
        }
        // PREVIEW AUTHZ-1 A3：初次連線、每批信封與每次重新授權都走同一判定：JWT（簽章與 exp）→ 即時授權 → 路由擁有者。
        // 信封位元組只在通過判定的同一交易內具體化（§4.3.2 L4535）；失效時以規格錯誤碼終止，終止前不送任何信封幀。
        const bearer = request.headers.authorization;
        const authorizeStream = async (client) => {
            const token = authenticateBearer(bearer, issuerKeyring);
            if (!token.accepted) return token;
            const live = await readLiveAuthority(client, authentication);
            if (!live.accepted) return live;
            return authorizeRouteOwner(client, routeHash, authentication);
        };
        let lastSequence = afterSequence;
        const readBatch = (withEnvelopes) => withSerializable(pool, async (client) => {
            const decision = await authorizeStream(client);
            if (!decision.accepted) return { ...decision, rollback: true };
            if (!withEnvelopes) return decision;
            const envelopes = await readRouteEnvelopes(client, { routeHash, afterSequence: lastSequence, owner: decision.owner, routeKey: effectiveRouteKey });
            return { ...decision, envelopes };
        });
        const initial = await readBatch(false);
        if (!initial.accepted) {
            writeResult(response, initial, 401);
            return;
        }
        watchEnvelopeRoom(initial.owner.roomRaw);
        const deviceChannel = fanoutDeviceChannel(initial.owner.roomRaw, initial.owner.accountId, initial.owner.deviceId);
        const receiptChannel = deviceChannel + ":ec.x3dh.acceptance";
        let closed = false;
        let opened = false;
        let draining = false;
        let pending = false;
        let reauthorizing = false;
        let timer = null;
        let lifecycleTimer = null;
        const close = () => {
            if (closed) return false;
            closed = true;
            clearInterval(timer);
            clearInterval(lifecycleTimer);
            envelopeEvents.off(routeChannel(routeHash), onNotify);
            envelopeEvents.off(deviceChannel, onNotify);
            envelopeEvents.off(receiptChannel, onReceipt);
            envelopeEvents.off("authority-change", reauthorize);
            return true;
        };
        const terminate = (decision) => {
            if (!close()) return;
            if (!opened) {
                writeResult(response, decision, 401);
                return;
            }
            response.end(`event: ${STREAM_TERMINATED_EVENT}\ndata: ${JSON.stringify(refusalBody(decision))}\n\n`);
        };
        // 無法確認授權（資料庫錯誤等）：直接切斷、不送任何幀；客戶端重連時重新經過閘門。
        const failClosed = () => {
            if (close()) response.destroy();
        };
        const open = () => {
            if (opened) return;
            opened = true;
            response.writeHead(200, {
                "cache-control": "no-cache",
                connection: "keep-alive",
                "content-type": "text/event-stream; charset=utf-8",
                "x-accel-buffering": "no",
            });
            response.flushHeaders();
        };
        const writeFrame = (envelope) => {
            // PREVIEW LIFECYCLE-1：獨占與去重由持久化 lease 決定；較早序號可能是到期重試。
            if (closed) return;
            response.write(`id: ${envelope.cursor}\ndata: ${JSON.stringify({ type: "ec.msg.encrypted", ...envelope })}\n\n`);
            if (BigInt(envelope.sequence) > lastSequence) lastSequence = BigInt(envelope.sequence);
        };
        const drain = async () => {
            const batch = await readBatch(true);
            if (closed) return;
            if (!batch.accepted) {
                terminate(batch);
                return;
            }
            open();
            for (const envelope of batch.envelopes) writeFrame(envelope);
        };
        // Subscribe before the initial replay so a write landing between the
        // replay query and the subscription is re-drained, never lost.
        // PREVIEW B-03a：排水期間到達的通知記為 pending，排水結束後再排一次，避免多設備並發通知遺失。
        const onNotify = () => {
            if (closed) return;
            if (draining) {
                pending = true;
                return;
            }
            draining = true;
            pending = false;
            drain()
                .catch(failClosed)
                .finally(() => {
                    draining = false;
                    if (pending) onNotify();
                });
        };
        // 每個間隔重新授權一次；通過才送心跳（§8.1 L8355），失效即以終止幀關閉。
        const reauthorize = () => {
            if (closed || reauthorizing) return;
            reauthorizing = true;
            readBatch(false)
                .then((decision) => {
                    if (closed) return;
                    if (!decision.accepted) {
                        terminate(decision);
                        return;
                    }
                    response.write(": ping\n\n");
                })
                .catch(failClosed)
                .finally(() => { reauthorizing = false; });
        };
        // PREVIEW：提示不重播，與信封游標分離。每次傳送前沿用串流的即時授權。
        const onReceipt = async (receipt) => {
            if (!opened || closed) return;
            try {
                const decision = await readBatch(false);
                if (closed) return;
                if (!decision.accepted) { terminate(decision); return; }
                response.write(`event: ec.x3dh.acceptance\ndata: ${JSON.stringify({ type: "ec.x3dh.acceptance", ...receipt })}\n\n`);
            } catch { failClosed(); }
        };
        envelopeEvents.on(receiptChannel, onReceipt);
        envelopeEvents.on(routeChannel(routeHash), onNotify);
        envelopeEvents.on(deviceChannel, onNotify);
        envelopeEvents.on("authority-change", reauthorize);
        response.once("close", close);
        // PREVIEW LIFECYCLE-1：初始授權等鎖時可能已斷線；補查已發生的 close，避免幽靈串流取得 lease。
        if (response.destroyed || response.writableEnded) { close(); return; }
        draining = true;
        try {
            await drain();
        } catch (error) {
            // 尚未送出任何位元組時交由外層回應 503／400；已開串流則直接切斷。
            close();
            if (!opened) throw error;
            response.destroy();
            return;
        } finally {
            draining = false;
        }
        if (closed) return;
        timer = setInterval(reauthorize, reauthorizeIntervalMs);
        lifecycleTimer = setInterval(onNotify, lifecycleMaintenanceIntervalMs);
        if (pending) onNotify();
    }
    // PREVIEW B-04：§11.2 兌換端點（路徑照規格 :9574）與 PREVIEW 自定之撤銷端點共用。
    const serializable = (operation) => withSerializable(pool, operation, fanoutRetries);
    const roomReferenceOf = (raw) => encodeRoomReference(Buffer.from(raw), homeServerDomain);
    // PREVIEW AUTHZ-1 A2：路由表（SOVEREIGN_ROUTES）每一條路由的處理器。受保護路由的處理器只會在閘門
    // authorizeLiveRequest 放行之後被分派器呼叫；路徑參數由分派器傳入的 path 取得，處理器內不另做路由判斷。
    const accessHandshakeAt = async ({ response, path, authentication }, loadBody) => {
        const parsed = decodeRoomReference(decodeURIComponent(path.match(HANDSHAKE_PATH)[1]), homeServerDomain);
        if (!parsed) { writeJson(response, 404, { errcode: "EC_ROOM_NOT_FOUND" }); return; }
        const body = await loadBody();
        // PREVIEW TIER-1：寄存本文與其他盲路由同受層級守衛（P2-1.B1 Sovereign 子集），在觸及資料庫前拒絕。
        if (body !== undefined && findForeignTierField(body) !== null) {
            writeJson(response, 400, { errcode: "EC_INVALID_REQUEST" }); return;
        }
        writeResult(response, await accessHandshake({ authentication, roomRaw: parsed.raw, roomReference: parsed.canonical,
            body, readLiveAuthority, nowMs: now(), maxPayloadBytes: blindLimits.maxPayloadBytes,
            runSerializable: (op) => withSerializable(pool, op) }), 200);
    };
    const receiptAad = (id, kid) => routeTokenWrapAad("x3dh_receipt_jti", id, "PREVIEW", kid);
    const receiptRoom = (path) => {
        try { return decodeRoomReference(decodeURIComponent(path.match(RECEIPT_PATH)[1]), homeServerDomain); }
        catch (error) { if (error instanceof URIError) return null; throw error; }
    };
    const pinsAt = async ({ request, response, path, authentication }, readOnly) => {
        const room = decodeRoomReference(decodeURIComponent(path.match(DEVICE_PINS_PATH)[1]), homeServerDomain);
        if (!room) { writeJson(response, 400, { errcode: "EC_INVALID_REQUEST" }); return; }
        const body = readOnly ? undefined : await readJson(request);
        response.setHeader("cache-control", "no-store");
        writeResult(response, await serializable(client => roomDevicePins(client, { raw: room.raw, authentication, body, readOnly })), 200);
    };
    const handlers = {
        "rooms.device-pins.read": context => pinsAt(context, true),
        "rooms.device-pins.publish": context => pinsAt(context, false),
        "rooms.receipts.get": async ({ response, path, url, authentication }) => {
            const room = receiptRoom(path);
            if (!room) { writeResult(response, invalidReceipt(), 400); return; }
            const result = await serializable((client) => getReceipts(client, {
                raw: room.raw, authentication, params: url.searchParams,
                unseal: (row) => unwrapRouteToken(routeKeys.wrapKeyring, (kid) => receiptAad(row.receipt_id, kid), row.wrap_kid, row.wrap),
            }));
            writeResult(response, result, 200);
        },
        "rooms.receipts.post": async ({ request, response, path, authentication }) => {
            const room = receiptRoom(path);
            const key = parseIdempotencyKey(request.headers["idempotency-key"]);
            const signed = room && key && await readSignedReceipt(request);
            if (!signed) { writeResult(response, invalidReceipt(), 400); return; }
            const result = await serializable((client) => postReceipt(client, {
                raw: room.raw, authentication, signed, key, routeKey: effectiveRouteKey, cap: fanoutDeviceCap,
                seal: (id, bytes) => wrapRouteToken(routeKeys.wrapKeyring, (kid) => receiptAad(id, kid), bytes),
            }));
            if (result.accepted && result.httpStatus === 201) {
                const channel = fanoutDeviceChannel(room.raw, result.initiatorAccountId, result.responseBody.initiator_device_id);
                envelopeEvents.emit(channel + ":ec.x3dh.acceptance", result.responseBody);
            }
            writeResult(response, result, 201);
        },
        "rooms.depart": async ({ request, response, path, authentication }) => {
            const parsed = decodeRoomReference(decodeURIComponent(path.slice(ROOM_PREFIX.length, -"/depart".length)), homeServerDomain);
            const key = parseIdempotencyKey(request.headers["idempotency-key"]);
            const body = await readJson(request);
            if (!parsed || !key) {
                writeJson(response, 400, { errcode: "EC_SOVEREIGN_DEPART_INVALID" }); return;
            }
            // PREVIEW TIER-1：離開本文同受層級守衛（P2-1.B1 Sovereign 子集），在觸及資料庫前拒絕。
            if (findForeignTierField(body) !== null) {
                writeJson(response, 400, { errcode: "EC_INVALID_REQUEST" }); return;
            }
            if (!Number.isSafeInteger(body.departed_at_ms)) {
                writeJson(response, 400, { errcode: "EC_SOVEREIGN_DEPART_INVALID" }); return;
            }
            const result = await serializable(async (client) => {
                const live = await readLiveAuthority(client, authentication);
                if (!live.accepted) return { ...live, rollback: true };
                return departOnClient(client,{raw:parsed.raw,authentication,body,key},effectiveRouteKey);
            });
            if (result.accepted) envelopeEvents.emit("authority-change");
            writeResult(response, result, 200);
        },
        health: async ({ response }) => {
            const databaseReady = await probeDatabaseReadiness(pool, { timeoutMs: healthTimeoutMs });
            if (!databaseReady) {
                writeJson(response, 503, {
                    service: "mvp4-persistent-sovereign-room",
                    database_ready: false,
                });
                return;
            }
            writeJson(response, 200, { service: "mvp4-persistent-sovereign-room", database_ready: true,
                ...(configuration ? { configuration: configuration.readForHealth() } : {}) });
        },
        "rooms.handshakes.list": async ({ response, authentication }) => {
            writeResult(response, await listHandshakeTasks({ authentication, readLiveAuthority, nowMs: now(),
                runSerializable: (op) => withSerializable(pool, op), roomReferenceOf }), 200);
        },
        "rooms.handshake.read": (context) => accessHandshakeAt(context, async () => undefined),
        "rooms.handshake.deposit": (context) => accessHandshakeAt(context, () => readJson(context.request)),
        "rooms.route.recover": async ({ request, response, path, authentication }) => {
            writeResult(response, await recoverDeviceRoute({
                pool, authentication, roomReference: decodeURIComponent(path.match(RECOVER_PATH)[1]),
                homeServerDomain, routeKeys, hasRequestBody: await hasRouteRequestBody(request),
            }), 200);
        },
        "rooms.list": async ({ response, authentication }) => {
            const result = await listSovereignRooms({
                pool, authentication, homeServerDomain,
            });
            writeJson(response, result.httpStatus ?? (result.accepted ? 200 : 400), result.accepted ? result.responseBody : { errcode: result.errcode });
        },
        "rooms.create": async ({ request, response, authentication }) => {
            const idempotencyKey = parseIdempotencyKey(request.headers["idempotency-key"]);
            if (idempotencyKey === null) {
                writeJson(response, 400, { errcode: "EC_INVALID_REQUEST" });
                return;
            }
            const body = await readJson(request);
            if (findForeignTierField(body) !== null) {
                writeJson(response, 400, { errcode: "EC_INVALID_REQUEST" });
                return;
            }
            const result = await createSovereignRoom({
                pool, authentication, body, idempotencyKey, homeServerDomain, routeKeys,
                exclusiveLock: createRoomExclusiveLock !== false,
            });
            writeJson(response, result.httpStatus ?? (result.accepted ? 201 : 400), result.accepted ? result.responseBody : { errcode: result.errcode });
        },
        "invites.redeem": async ({ request, response, authentication }) => {
            const idempotencyKey = parseIdempotencyKey(request.headers["idempotency-key"]);
            if (idempotencyKey === null) {
                writeJson(response, 400, { errcode: "EC_INVALID_REQUEST" });
                return;
            }
            const body = await readJson(request);
            if (findForeignTierField(body) !== null) {
                writeJson(response, 400, { errcode: "EC_INVALID_REQUEST" });
                return;
            }
            writeResult(response, await redeemSovereignInvite({
                authentication, body, idempotencyKey, nowMs: now(),
                runSerializable: serializable, readLiveAuthority, roomReferenceOf,
            }), 200);
        },
        "invites.revoke": async ({ request, response, path, authentication }) => {
            const body = await readJson(request);
            if (findForeignTierField(body) !== null) {
                writeJson(response, 400, { errcode: "EC_INVALID_REQUEST" });
                return;
            }
            writeResult(response, await revokeSovereignInvite({
                authentication,
                jti: decodeURIComponent(path.slice(INVITE_PREFIX.length, -"/revoke".length)),
                nowMs: now(),
                runSerializable: serializable,
                readLiveAuthority,
            }), 200);
        },
        "rooms.invites.issue": async ({ request, response, path, authentication }) => {
            const body = await readJson(request);
            if (findForeignTierField(body) !== null) {
                writeJson(response, 400, { errcode: "EC_INVALID_REQUEST" });
                return;
            }
            const parsedRoom = decodeRoomReference(
                decodeURIComponent(path.slice(ROOM_PREFIX.length, -"/invites".length)),
                homeServerDomain,
            );
            if (!parsedRoom) {
                writeJson(response, 403, { errcode: "EC_ROSTER_ACCESS_DENIED" });
                return;
            }
            writeResult(response, await issueSovereignInvite({
                authentication, roomRaw: parsedRoom.raw, body, nowMs: now(), issueDailyCap: inviteIssueDailyCap,
                runSerializable: serializable, readLiveAuthority, roomReferenceOf,
            }), 201);
        },
        "rooms.accept": async ({ request, response, path, authentication }) => {
            const idempotencyKey = parseIdempotencyKey(request.headers["idempotency-key"]);
            if (idempotencyKey === null) {
                writeJson(response, 400, { errcode: "EC_INVALID_REQUEST" });
                return;
            }
            const encodedReference = path.slice(ROOM_PREFIX.length, -"/accept".length);
            const roomReference = decodeURIComponent(encodedReference);
            const body = await readJson(request);
            if (findForeignTierField(body) !== null) {
                writeJson(response, 400, { errcode: "EC_INVALID_REQUEST" });
                return;
            }
            const result = await acceptSovereignRoom({
                pool,
                routeKeys,
                authentication,
                body,
                idempotencyKey,
                roomReference,
                homeServerDomain,
                nowMs: now(),
            });
            writeJson(response, result.httpStatus ?? (result.accepted ? 200 : 400), result.accepted ? result.responseBody : { errcode: result.errcode });
        },
        "rooms.fanout": async ({ request, response, path, authentication }) => {
            // PREVIEW B-03a：多設備 fan-out 與 sender self-sync（ECCP §16.2）。
            const idempotencyKey = parseIdempotencyKey(request.headers["idempotency-key"]);
            if (idempotencyKey === null) {
                writeJson(response, 400, { errcode: "EC_INVALID_REQUEST" });
                return;
            }
            const parsedRoom = decodeRoomReference(
                decodeURIComponent(path.slice(ROOM_PREFIX.length, -"/fanout".length)),
                homeServerDomain,
            );
            if (!parsedRoom) {
                writeJson(response, 403, { errcode: "EC_ROSTER_ACCESS_DENIED" });
                return;
            }
            const fanoutRequestBody = await readJson(request);
            if (findForeignTierField(fanoutRequestBody) !== null) {
                writeJson(response, 400, { errcode: "EC_INVALID_REQUEST" });
                return;
            }
            const result = await sendSovereignFanout({
                pool,
                authentication,
                roomRaw: parsedRoom.raw,
                idempotencyKey,
                body: fanoutRequestBody,
                maxFanoutDevicesPerAccount: fanoutDeviceCap,
                runSerializable: (operation) => withSerializable(pool, operation, fanoutRetries),
                readLiveAuthority,
                maxPayloadBytes: blindLimits.maxPayloadBytes,
                blindTrafficCapBytes,
                nowMs: now(),
            });
            writeResult(response, result, 201);
            if (result.accepted && result.httpStatus === 201) {
                for (const target of result.notifyTargets ?? []) {
                    envelopeEvents.emit(fanoutDeviceChannel(parsedRoom.raw, target.accountId, target.deviceId));
                }
            }
        },
        "rooms.route.issue": async ({ request, response, path, authentication }) => {
            const encodedReference = path.slice(ROOM_PREFIX.length, -"/route".length);
            const result = await createDeviceRoute({
                hasRequestBody: await hasRouteRequestBody(request),
                pool,
                authentication,
                roomReference: decodeURIComponent(encodedReference),
                homeServerDomain,
                routeKeys,
            });
            writeJson(response, result.httpStatus ?? (result.accepted ? 200 : 400), result.accepted ? result.responseBody : { errcode: result.errcode });
        },
        "envelopes.ack": async ({ request, response, path, authentication }) => {
            // PREVIEW MSG-1：信封簽章 ACK（路徑為讀法，規格未列；B-07 最小可用子集）。
            const ackBody = await readJson(request);
            if (findForeignTierField(ackBody) !== null) {
                writeJson(response, 400, { errcode: "EC_ENVELOPE_ACK_INVALID" });
                return;
            }
            writeResult(response, await acknowledgeFanoutEnvelope({
                pool,
                authentication,
                envelopeId: decodeURIComponent(path.slice(ENVELOPE_PREFIX.length, -"/ack".length)),
                body: ackBody,
                routeKey: effectiveRouteKey,
                readLiveAuthority,
                readDeviceIdentityForShare,
            }), 200);
        },
        "envelopes.stream": async ({ request, response, url, path, authentication }) => {
            await streamSovereignEnvelopes({
                request,
                response,
                authentication,
                routeToken: decodeURIComponent(path.slice(ENVELOPE_PREFIX.length, -"/stream".length)),
                since: url.searchParams.get("since") ?? url.searchParams.get("since_cursor"),
            });
        },
        "envelopes.send": async ({ request, response, path, authentication }) => {
            const routeToken = decodeURIComponent(path.slice(ENVELOPE_PREFIX.length));
            const idempotencyKey = parseIdempotencyKey(request.headers["idempotency-key"]);
            if (idempotencyKey === null) {
                writeJson(response, 400, { errcode: "EC_INVALID_REQUEST" });
                return;
            }
            const envelopeRequestBody = await readJson(request);
            if (findForeignTierField(envelopeRequestBody) !== null) {
                writeJson(response, 400, { errcode: "EC_INVALID_REQUEST" });
                return;
            }
            const result = await sendSovereignEnvelope({
                pool,
                authentication,
                routeToken,
                routeKey: effectiveRouteKey,
                idempotencyKey,
                body: envelopeRequestBody,
                maxPayloadBytes: blindLimits.maxPayloadBytes,
                blindTrafficCapBytes,
                nowMs: now(),
                // PREVIEW P2-7 A：單路由與 fanout 共用既有序列化重試上限。
                maxSerializableRetries: fanoutRetries,
            });
            writeResult(response, result, 201);
            if (result.accepted && result.httpStatus === 201) {
                const rawRouteToken = decodeCanonicalBase64Url(routeToken, { length: 32 });
                if (rawRouteToken !== null) {
                    envelopeEvents.emit(routeChannel(hashRouteToken(rawRouteToken, effectiveRouteKey)));
                }
            }
        },
        "envelopes.fetch": async ({ response, url, path, authentication }) => {
            const result = await fetchSovereignEnvelopes({
                pool,
                authentication,
                routeToken: decodeURIComponent(path.slice(ENVELOPE_PREFIX.length)),
                routeKey: effectiveRouteKey,
                since: url.searchParams.get("since"),
                onEnvelopeRoom: watchEnvelopeRoom,
            });
            writeJson(response, result.httpStatus ?? (result.accepted ? 200 : 400), result.accepted ? result.responseBody : { errcode: result.errcode });
        },
    };
    for (const route of SOVEREIGN_ROUTES) {
        if (typeof handlers[route.name] !== "function") {
            throw new Error(`route ${route.name} has no handler`);
        }
    }
    function resolveSovereignRoute(method, path) {
        const route = SOVEREIGN_ROUTES.find((entry) => entry.method === method && entry.match(path));
        return route ? { name: route.name, access: route.access, path, handle: handlers[route.name] } : null;
    }
    const server = createServer(async (request, response) => {
        try {
            const url = new URL(request.url, "http://127.0.0.1");
            const route = resolveSovereignRoute(request.method, url.pathname);
            if (route?.access === "public") {
                await route.handle({ request, response, url, path: route.path });
                return;
            }
            if (identityClient) {
                const classifiedByBody = {"rooms.device-pins.publish":"room.device_pins.publish",
                    "rooms.receipts.post":"room.x3dh_receipt.post","envelopes.ack":"envelope.ack"}[route?.name];
                let operation = classifiedByBody ?? classifyM4Operation(route?.name);
                const receipt = operation?.startsWith("room.x3dh_receipt.");
                const signedPost = operation === "room.x3dh_receipt.post";
                const pin = operation?.startsWith("room.device_pins.");
                const deviceRoute = operation === "room.route.issue" || operation === "room.route.recover";
                if (!pin && !receipt && !deviceRoute && !["room.list","room.handshake.list","room.handshake.read","room.create","room.accept","room.depart","room.handshake.deposit","room.invite.issue","room.invite.redeem","envelope.fanout","envelope.ack","envelope.fetch","envelope.stream","envelope.send"].includes(operation)) {
                    writeJson(response,503,{errcode:"EC_IDENTITY_UNAVAILABLE"});
                    return;
                }
                const header = request.headers.authorization;
                if (!header?.startsWith("Bearer ")) {
                    writeJson(response, 401, { errcode: "EC_ACCESS_TOKEN_INVALID" });
                    return;
                }
                const token = header.slice(7);
                const user = await identityClient.authorize(token, operationScopes[operation]);
                if (!user.accepted) {
                    writeJson(response, user.http_status, { errcode: user.errcode, ...user.error_fields });
                    return;
                }
                if (operation==="envelope.stream") {
                    const raw=decodeCanonicalBase64Url(decodeURIComponent(route.path.slice(ENVELOPE_PREFIX.length,-"/stream".length)),{length:32});
                    if (!raw) {writeJson(response,404,{errcode:"EC_ROUTE_TOKEN_INVALID"});return;}
                    const routeHash=hashRouteToken(raw,effectiveRouteKey);
                    const after=decodeCursor(url.searchParams.get("since"),routeHash,effectiveRouteKey);
                    if (after===null) {writeJson(response,400,{errcode:"EC_CURSOR_INVALID"});return;}
                    await streamSplitEnvelopes({pool,coordination,identityClient,token,scope:operationScopes[operation],response,
                        caller:{accountId:user.account_id,deviceId:user.device_id},routeHash,after,authorizeRouteOwner,watchEnvelopeRoom,
                        pollMs:lifecycleMaintenanceIntervalMs,heartbeatMs:reauthorizeIntervalMs});
                    return;
                }
                if (deviceRoute && await hasRouteRequestBody(request)) { writeJson(response,400,{errcode:"EC_INVALID_REQUEST"}); return; }
                const signed = signedPost ? await readSignedReceipt(request) : null;
                const body = signedPost ? signed?.body : deviceRoute || request.method === "GET" ? {} : await readJson(request);
                if (classifiedByBody && classifyM4Operation(route.name,body)!==operation) {
                    writeJson(response,400,{errcode:"EC_INVALID_REQUEST"}); return;
                }
                if (!body || typeof body !== "object" || Array.isArray(body) || findForeignTierField(body) !== null) {
                    writeJson(response, 400, { errcode: "EC_INVALID_REQUEST" }); return;
                }
                let id = parseIdempotencyKey(request.headers["idempotency-key"]);
                if (!id && !Object.hasOwn(request.headers, "idempotency-key")) {
                    if (request.method === "GET" || operation === "room.invite.issue" || deviceRoute) id = newUuidV7();
                    if (operation === "room.device_pins.publish") id = parseUuidV7(body.source_id);
                    if (operation === "envelope.ack") id = parseUuidV7(body.ack_id);
                    if (operation === "room.handshake.deposit" && isMessageId(body.message_id)) id = body.message_id;
                }
                if (!id) { writeJson(response, 400, { errcode: "EC_INVALID_REQUEST" }); return; }
                const input = {id,body};
                if (signedPost) Object.assign(input,{cap:fanoutDeviceCap,wireHash:signed.requestHash.toString("base64url")});
                if (operation === "room.x3dh_receipt.read") input.params = url.searchParams.toString();
                if (operation === "envelope.fetch" || operation === "envelope.send") {
                    const raw = decodeCanonicalBase64Url(decodeURIComponent(route.path.slice(ENVELOPE_PREFIX.length)),{length:32});
                    if (!raw) { writeJson(response,404,{errcode:"EC_ROUTE_TOKEN_INVALID"}); return; }
                    const routeHash=hashRouteToken(raw,effectiveRouteKey);
                    input.routeHash=routeHash.toString("base64url");
                    if (operation === "envelope.send") {
                        Object.assign(input,{maxBytes:blindLimits.maxPayloadBytes,dailyBytes:blindTrafficCapBytes});
                    } else {
                        const since=url.searchParams.get("since");
                        const after=decodeCursor(since,routeHash,effectiveRouteKey);
                        if (after===null) { writeJson(response,400,{errcode:"EC_CURSOR_INVALID"}); return; }
                        Object.assign(input,{after:String(after),since});
                    }
                }
                if (operation === "envelope.ack") {
                    input.envelopeId=decodeURIComponent(route.path.slice(ENVELOPE_PREFIX.length,-"/ack".length));
                    if (!UUID_PATTERN.test(input.envelopeId) || input.envelopeId!==body.envelope_id) {
                        writeJson(response,400,{errcode:"EC_ENVELOPE_ACK_INVALID"}); return;
                    }
                }
                const fanout = operation === "envelope.fanout";
                if (fanout) {
                    operation = classifyM4Operation(route.name,{initial:Array.isArray(body.envelopes)
                        && body.envelopes.some(e=>e?.handshake_id!=null || e?.handshake_generation!=null || e?.dps_id_32!=null)});
                    Object.assign(input,{cap:fanoutDeviceCap,maxBytes:blindLimits.maxPayloadBytes,dailyBytes:blindTrafficCapBytes});
                }
                if (fanout || pin || receipt || deviceRoute || operation === "room.depart" || operation === "room.handshake.read" || operation === "room.handshake.deposit" || operation === "room.invite.issue" || operation === "room.accept") {
                    const encoded = route.path.slice(ROOM_PREFIX.length).split("/")[0];
                    const parsed = decodeRoomReference(decodeURIComponent(encoded),homeServerDomain);
                    if (!parsed) { writeJson(response,404,{errcode:"EC_ROOM_NOT_FOUND"}); return; }
                    input.room = parsed.raw.toString("base64url");
                    if (operation === "room.handshake.deposit" && typeof body.initial_message_base64 === "string"
                        && Buffer.byteLength(body.initial_message_base64,"base64url") > blindLimits.maxPayloadBytes) {
                        writeJson(response,413,{errcode:"EC_PAYLOAD_TOO_LARGE",max_bytes:blindLimits.maxPayloadBytes}); return;
                    }
                }
                const authentication = { accountId: user.account_id, deviceId: user.device_id };
                response.statusCode = fanout || signedPost || operation === "envelope.send" || operation === "room.device_pins.publish" || operation === "room.create" || operation === "room.invite.issue" ? 201 : 200;
                response.setHeader("content-type", "application/json; charset=utf-8");
                response.setHeader("cache-control", "no-store");
                const result = await coordination.executeBearer({ token, operation, request: input,
                    deriveCandidates: () => operation === "room.create"
                        ? roomCreateFacts(identityClient, authentication, body).then(facts=>facts.dependencies)
                        : coordination.candidates(operation,authentication,input),
                    sink: response });
                if (!result.accepted) writeResult(response, result, 400);
                else {
                    response.end();
                    if (operation === "room.depart") envelopeEvents.emit("authority-change");
                    if (fanout) {
                        for (const e of body.envelopes) envelopeEvents.emit(fanoutDeviceChannel(Buffer.from(input.room,"base64url"),e.target_account_id,e.target_device_id));
                    }
                }
                return;
            }
            // PREVIEW AUTHZ-1 A2：其餘請求（含未知路徑）一律先驗 bearer、再經唯一閘門做即時授權，通過後才分派給處理器；
            // 拒絕發生在讀取本文、解碼路徑參數或任何受保護行為之前。
            const authentication = authenticateBearer(request.headers.authorization, issuerKeyring);
            const decision = authentication.accepted ? await authorizeLiveRequest(pool, authentication) : authentication;
            authorizationObserver?.({ route: route?.name ?? null, accepted: decision.accepted, errcode: decision.errcode ?? null });
            if (!decision.accepted) {
                writeResult(response, decision, 401);
                return;
            }
            if (!route) {
                writeJson(response, 404, { errcode: "EC_NOT_FOUND" });
                return;
            }
            await route.handle({ request, response, url, path: route.path, authentication });
        } catch (error) {
            if (!response.headersSent) {
                if (identityClient && error.businessRefusal) {
                    writeJson(response, error.status, { errcode: error.errcode, ...error.errorFields });
                    return;
                }
                if (identityClient && !(error instanceof SyntaxError) && error.code !== "REQUEST_TOO_LARGE") {
                    writeJson(response, 503, { errcode: "EC_IDENTITY_UNAVAILABLE" });
                    return;
                }
                if (error?.code === "40001" || error?.code === "40P01") {
                    writeJson(response, 503, { errcode: "EC_SERIALIZATION_RETRY_EXHAUSTED" });
                    return;
                }
                writeJson(response, error?.code === "REQUEST_TOO_LARGE" ? 413 : 400, {
                    errcode: error?.code === "REQUEST_TOO_LARGE" ? "EC_REQUEST_TOO_LARGE" : "EC_INVALID_REQUEST",
                });
            } else {
                response.destroy();
            }
        }
    });
    const unsubscribeAuthority = subscribeAuthorityChange(() => envelopeEvents.emit("authority-change"));
    server.once("close", unsubscribeAuthority);
    let maintenanceTimer;
    server.once("listening", () => { maintenanceTimer = setInterval(maintainWatchedRooms, lifecycleMaintenanceIntervalMs); maintenanceTimer.unref(); });
    server.once("close", () => clearInterval(maintenanceTimer));
    server.reloadConfiguration = (options) => {
        const candidate = loadTypedConfigurationSnapshot(options);
        const candidateFacade = createTypedConfigurationReadFacade(candidate);
        const candidateLimits = resolveBlindRoutingLimits(candidate.security_posture);
        const candidateTrafficCap = resolveBlindTrafficDailyCap(candidateLimits, blindTrafficDailyCapBytes);
        const candidateFanoutCap = resolveFanoutDeviceCap(candidate.max_fanout_devices_per_account);
        // PREVIEW：准入與全部消費者檢查完成後才同步發布；拒絕不碰現有設定或稽核。
        configuration = candidateFacade;
        blindLimits = candidateLimits;
        blindTrafficCapBytes = candidateTrafficCap;
        fanoutDeviceCap = candidateFanoutCap;
    };
    return server;
}
