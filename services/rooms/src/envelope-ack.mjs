// PREVIEW MSG-1（ALPHA-1-MSG-HISTORY-ACK-20261103）：fan-out 信封簽章 ACK（B-07 最小可用子集）。
// 規格（親讀）：ECCP_V7_4 §23.4.6 L17801-17812（envelope_ack）、L17814-17830（preimage：域前綴‖RFC 8785 七欄白名單）、
// L17832-17842（驗證 1-7）、L17844-17852（acked_at_ms 取資料庫時間、purge_after_ms = +24h、exact retry 回原時間戳）、
// L17924（EC_ENVELOPE_ACK_INVALID）、L10360（SOVEREIGN_ENVELOPE_ACKED 欄位）、L18169（outbox 與業務變更同交易）。
// 讀法（已登記）：HTTP 路徑規格未列，取 POST /linear-silo/v1/envelopes/{envelope_id}/ack；ciphertext_hash 取
// SHA-256(header ‖ ciphertext ‖ tag)（NULL 欄位視為空，initial 即容器位元組）。PREVIEW LIFECYCLE-1 補上期限與交付狀態。
// 所有拒絕都在任何寫入之前回傳；狀態變更（ack 列、信封 ACK 欄位、outbox）只在全部驗證通過後於同一交易寫入。
// 未簽發；無 secure 宣稱。
import { createHash, createPublicKey, timingSafeEqual, verify } from "node:crypto";

import { parseUuidV7 } from "./eccp-identifiers.mjs";
import { deriveLogRedactionKey, insertAuditOutbox, roomLogRef } from "./linear-silo-audit-outbox.mjs";
import { canonicalizeJcsBytes } from "./rfc8785-jcs.mjs";

export const ENVELOPE_ACK_DOMAIN = "ECCP-SOVEREIGN-ENVELOPE-ACK-v1";
const ACK_ERROR = "EC_ENVELOPE_ACK_INVALID";
const ED25519_SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");
const ACK_RETENTION_MS = 24 * 60 * 60 * 1000;
const MAX_SKEW_MS = 5 * 60 * 1000;
// 新信封依 §23.4.6 使用 v7；既有 PREVIEW v4 列保留可 ACK，避免升級後永遠重送。
const UUID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[47][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/u;
const BASE64URL_PATTERN = /^[A-Za-z0-9_-]+$/u;

/** 白名單七欄、JCS、域前綴；擴充欄位與 device_signature 不入 preimage（L17826-17830）。 */
export function buildEnvelopeAckPreimage(fields, domain = ENVELOPE_ACK_DOMAIN) {
    const whitelist = {
        type: fields.type,
        ack_id: fields.ack_id,
        envelope_id: fields.envelope_id,
        recipient_device_id: fields.recipient_device_id,
        ciphertext_hash: fields.ciphertext_hash,
        received_at_ms: fields.received_at_ms,
        jti: fields.jti,
    };
    return Buffer.concat([Buffer.from(domain, "utf8"), canonicalizeJcsBytes(whitelist)]);
}

/** 以設備登記的 32 位元組 Ed25519 Device Identity 公鑰驗證；任何解析錯誤一律 false。 */
export function verifyEnvelopeAckSignature({ preimage, signature, identityKeyPublic }) {
    try {
        const key = Buffer.from(identityKeyPublic);
        if (key.length !== 32 || signature.length !== 64) return false;
        const publicKey = createPublicKey({ key: Buffer.concat([ED25519_SPKI_PREFIX, key]), format: "der", type: "spki" });
        return verify(null, preimage, publicKey, signature);
    } catch {
        return false;
    }
}

/** 與伺服器儲存位元組對應的 ciphertext_hash（讀法 B）。 */
export function fanoutCiphertextHash(row) {
    const part = (bytes) => (bytes === null || bytes === undefined ? Buffer.alloc(0) : Buffer.from(bytes));
    return createHash("sha256").update(Buffer.concat([part(row.header_bytes), part(row.ciphertext_bytes), part(row.tag_bytes)])).digest();
}

function canonicalBase64Url(value, length) {
    if (typeof value !== "string" || !BASE64URL_PATTERN.test(value)) return null;
    const bytes = Buffer.from(value, "base64url");
    return bytes.length === length && bytes.toString("base64url") === value ? bytes : null;
}

function reject(errcode, httpStatus) {
    return { accepted: false, httpStatus, errcode };
}

/** 格式檢查（無資料庫存取）；回傳解碼後欄位或 null。 */
function parseAckBody(body) {
    if (!body || typeof body !== "object" || Array.isArray(body)) return null;
    if (body.type !== "envelope_ack") return null;
    if (parseUuidV7(body.ack_id) !== body.ack_id) return null;
    if (typeof body.envelope_id !== "string" || !UUID_PATTERN.test(body.envelope_id)) return null;
    if (typeof body.recipient_device_id !== "string" || body.recipient_device_id.length === 0 || Buffer.byteLength(body.recipient_device_id) > 255) return null;
    if (!Number.isSafeInteger(body.received_at_ms) || body.received_at_ms < 0) return null;
    const ciphertextHash = canonicalBase64Url(body.ciphertext_hash, 32);
    const jti = canonicalBase64Url(body.jti, 32);
    const signature = canonicalBase64Url(body.device_signature, 64);
    if (!ciphertextHash || !jti || !signature) return null;
    return { ciphertextHash, jtiHash: createHash("sha256").update(jti).digest(), signature };
}

function ackResponse(row) {
    return {
        envelope_id: row.envelope_id,
        ack_id: row.ack_id,
        state: "acked",
        acked_at_ms: Number(row.acked_at_ms),
        purge_after_ms: Number(row.purge_after_ms),
    };
}

/**
 * 驗證順序：格式 → 路徑與本文 envelope_id 一致 → 本文 recipient_device_id 即 token 設備（403）→ live 帳號／設備（401，既有碼）
 * → 讀歸屬；不存在或非本設備皆 404 → 房間／路由／成員鎖 → 信封 FOR UPDATE 重讀 → (2) 簽章 → (3) 雜湊 → (4) 時間偏移
 * → (7) 已有 ACK：exact retry 回原結果，否則 409 → (6) jti／ack_id 未用 → 寫入。
 *
 * @param {{ pool: import("pg").Pool, authentication: { accountId: string, deviceId: string }, envelopeId: string, body: any,
 *   routeKey: Buffer, readLiveAuthority: (client: any, authentication: any) => Promise<any>,
 *   readDeviceIdentityForShare: (client: any, accountId: string, deviceId: string) => Promise<any> }} options
 */
export async function acknowledgeFanoutEnvelope(options) {
    const {pool,authentication,readLiveAuthority} = options;
    const client = await pool.connect();
    try {
        await client.query("BEGIN ISOLATION LEVEL READ COMMITTED");
        const live = await readLiveAuthority(client,authentication);
        const result = live.accepted ? await acknowledgeEnvelopeOnClient(client,options) : live;
        await client.query(result.commit ? "COMMIT" : "ROLLBACK");
        const {commit, ...response} = result;
        return response;
    } catch (error) {
        await client.query("ROLLBACK").catch(()=>{});
        if (error?.code === "23505") return reject(ACK_ERROR,409);
        throw error;
    } finally {
        client.release();
    }
}

export async function acknowledgeEnvelopeOnClient(client,{authentication,envelopeId,body,routeKey,readDeviceIdentityForShare}) {
    const parsed = parseAckBody(body);
    if (!parsed || body.envelope_id !== envelopeId) return reject(ACK_ERROR,400);
    if (body.recipient_device_id !== authentication.deviceId) return reject(ACK_ERROR,403);
    // 先定位不可變的歸屬，依房間→路由／成員→信封順序鎖定，與離開級聯一致。
    let table = "sovereign_fanout_envelopes";
    let ackTable = "sovereign_fanout_envelope_acks";
    let envelopeResult = await client.query(`
        SELECT envelope_id, opaque_room_ref, target_account_id, target_device_id,
               header_bytes, ciphertext_bytes, tag_bytes, acked_at_ms,state,expires_at_ms
        FROM sovereign_fanout_envelopes
        WHERE envelope_id = $1
    `, [envelopeId]);
    if (!envelopeResult.rows[0]) {
        table = "sovereign_envelopes"; ackTable = "sovereign_envelope_acks";
        envelopeResult = await client.query(`SELECT e.*,r.account_id AS target_account_id,r.device_id AS target_device_id
            FROM sovereign_envelopes e JOIN sovereign_device_routes r ON r.route_token_hash=e.recipient_route_hash
            WHERE envelope_id=$1`, [envelopeId]);
    }
    let envelope = envelopeResult.rows[0];
    if (!envelope || envelope.target_account_id !== authentication.accountId || envelope.target_device_id !== authentication.deviceId) {
        return reject(ACK_ERROR, 404);
    }
    // §23.4.6 第 1 步：設備須擁有仍有效的收件路由；交易鎖保護檢查到提交的區間。
    await client.query("SELECT state FROM sovereign_rooms WHERE opaque_room_ref=$1 FOR SHARE", [envelope.opaque_room_ref]);
    const route = await client.query(`
        SELECT routes.route_state, rooms.state, members.membership_state
        FROM sovereign_device_routes AS routes
        JOIN sovereign_rooms AS rooms USING (opaque_room_ref)
        JOIN sovereign_room_members AS members USING (opaque_room_ref, account_id)
        WHERE routes.opaque_room_ref = $1 AND routes.account_id = $2 AND routes.device_id = $3
        FOR SHARE OF routes, members
    `, [envelope.opaque_room_ref, authentication.accountId, authentication.deviceId]);
    if (route.rows[0]?.route_state !== "active" || route.rows[0]?.state !== "active" || route.rows[0]?.membership_state !== "joined") {
        return reject(ACK_ERROR, 403);
    }
    // 等待信封鎖後重讀狀態：清除可能已刪除該列，普通過期也可能已提交。
    const locked = (await client.query(`SELECT * FROM ${table} WHERE envelope_id=$1 FOR UPDATE`, [envelopeId])).rows[0];
    if (!locked) return reject(ACK_ERROR, 404);
    envelope = { ...envelope, ...locked };
    const identity = await readDeviceIdentityForShare(client, authentication.accountId, authentication.deviceId);
    if (!identity || identity.state !== "active" || !identity.notRevoked
        || !verifyEnvelopeAckSignature({ preimage: buildEnvelopeAckPreimage(body), signature: parsed.signature, identityKeyPublic: identity.identityKeyPublic })) {
        return reject(ACK_ERROR, 400);
    }
    if (!timingSafeEqual(fanoutCiphertextHash(envelope), parsed.ciphertextHash)) return reject(ACK_ERROR, 400);
    const nowMs = Number((await client.query("SELECT floor(extract(epoch FROM clock_timestamp()) * 1000)::bigint AS now_ms")).rows[0].now_ms);
    if (Math.abs(nowMs - body.received_at_ms) > MAX_SKEW_MS) return reject(ACK_ERROR, 400);
    const existing = (await client.query(`
        SELECT envelope_id, ack_id, recipient_device_id, jti_hash, ciphertext_hash, received_at_ms, device_signature, acked_at_ms, purge_after_ms
        FROM ${ackTable} WHERE envelope_id = $1
    `, [envelopeId])).rows[0];
    if (existing) {
        const exact = existing.ack_id === body.ack_id
            && existing.recipient_device_id === body.recipient_device_id
            && Number(existing.received_at_ms) === body.received_at_ms
            && Buffer.from(existing.jti_hash).equals(parsed.jtiHash)
            && Buffer.from(existing.ciphertext_hash).equals(parsed.ciphertextHash)
            && Buffer.from(existing.device_signature).equals(parsed.signature);
        return exact ? { accepted: true, httpStatus: 200, responseBody: ackResponse(existing) } : reject(ACK_ERROR, 409);
    }
    if (envelope.state === "expired" || nowMs >= Number(envelope.expires_at_ms) + 5000) return reject("EC_ENVELOPE_ACK_EXPIRED", 409);
    if (envelope.state !== "delivered") return reject(ACK_ERROR, 409);
    // 兩個儲存表共用 ack_id／jti 唯一性；固定排序鎖定，避免跨表並發重用。
    for (const key of [`ack:${body.ack_id}`, `jti:${parsed.jtiHash.toString("hex")}`].sort()) {
        await client.query("SELECT pg_advisory_xact_lock(hashtextextended($1,0))", [key]);
    }
    const reused = await client.query(`SELECT 1 FROM sovereign_fanout_envelope_acks WHERE ack_id=$1 OR jti_hash=$2
        UNION ALL SELECT 1 FROM sovereign_envelope_acks WHERE ack_id=$1 OR jti_hash=$2 LIMIT 1`, [body.ack_id, parsed.jtiHash]);
    if (reused.rowCount !== 0) return reject(ACK_ERROR, 409);
    const ackedAtMs = nowMs;
    const purgeAfterMs = ackedAtMs + ACK_RETENTION_MS;
    const inserted = (await client.query(`
        INSERT INTO ${ackTable}(
            ack_id, envelope_id, recipient_account_id, recipient_device_id, jti_hash, ciphertext_hash,
            received_at_ms, device_signature, acked_at_ms, purge_after_ms)
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
        RETURNING envelope_id, ack_id, acked_at_ms, purge_after_ms
    `, [body.ack_id, envelopeId, authentication.accountId, authentication.deviceId, parsed.jtiHash, parsed.ciphertextHash,
        body.received_at_ms, parsed.signature, ackedAtMs, purgeAfterMs])).rows[0];
    await client.query(`UPDATE ${table} SET state='acked',acked_at_ms=$2,purge_after_ms=$3,lease_until_ms=NULL,next_eligible_at_ms=NULL WHERE envelope_id=$1 AND state='delivered'`, [envelopeId, ackedAtMs, purgeAfterMs]);
    const logRef = roomLogRef(deriveLogRedactionKey(routeKey), Buffer.from(envelope.opaque_room_ref));
    // L10360 欄位；latency_ms 讀法（登記）：acked_at_ms − received_at_ms，下限 0（客戶端時鐘超前時不記負值）。
    await insertAuditOutbox(client, {
        eventType: "SOVEREIGN_ENVELOPE_ACKED",
        actor: authentication.accountId,
        subject: logRef,
        metadata: { room_log_ref: logRef, envelope_id: envelopeId, recipient_device_id: authentication.deviceId, latency_ms: Math.max(0, ackedAtMs - body.received_at_ms) },
        occurredAtMs: ackedAtMs,
    });
    return { commit: true, accepted: true, httpStatus: 200, responseBody: ackResponse(inserted) };
}
