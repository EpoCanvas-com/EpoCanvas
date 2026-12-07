// PREVIEW B-04c：§23.4.11 本地 linear_silo_audit_outbox 寫入（V7.4:18083-18118）與 room_log_ref（:17150）。
// 只在呼叫端的業務交易內插入 pending 列；轉發到 ChronoSpect 屬 B-05，不在此處。
import { createHmac, randomBytes } from "node:crypto";

const LOG_REDACTION_KEY_DOMAIN = "ECCP-PREVIEW-LINEAR-SILO-LOG-REDACTION-KEY-v1";

/** PREVIEW：規格未定 log_redaction_key 來源；由 route key 以 HMAC 域分離派生（登記 BACKLOG）。 */
export function deriveLogRedactionKey(routeKey) {
    return createHmac("sha256", routeKey).update(LOG_REDACTION_KEY_DOMAIN, "utf8").digest();
}

/** room_log_ref = BASE64URL(HMAC-SHA256(log_redaction_key, raw_ref))[0:16]。 */
export function roomLogRef(logRedactionKey, roomRaw) {
    return createHmac("sha256", logRedactionKey).update(roomRaw).digest("base64url").slice(0, 16);
}

/** RFC 9562 UUIDv7（48 位元毫秒時間 + CSPRNG）。outbox_id 即跨服務冪等鍵。 */
export function uuidV7(nowMs = Date.now()) {
    const bytes = randomBytes(16);
    bytes.writeUIntBE(nowMs, 0, 6);
    bytes[6] = (bytes[6] & 0x0f) | 0x70;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    const hex = bytes.toString("hex");
    return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
}

/** 於呼叫端交易內插入一列 pending outbox；subject 只放 room_log_ref，不放完整房間參考。 */
export async function insertAuditOutbox(client, { eventType, actor, subject, metadata, occurredAtMs }) {
    await client.query(`
        INSERT INTO linear_silo_audit_outbox(outbox_id, event_type, actor, subject, metadata, occurred_at)
        VALUES ($1, $2, $3, $4, $5::jsonb, to_timestamp($6::double precision / 1000.0))
    `, [uuidV7(), eventType, actor, subject, JSON.stringify(metadata), occurredAtMs]);
}
