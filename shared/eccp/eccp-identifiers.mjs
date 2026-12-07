// PREVIEW HARDEN-1（ALPHA-1-HARDEN-1-20261103）：Idempotency-Key 與 message_id 的唯一驗證／產生模組（Node 端）。
// 伺服器驗證、Node 端客戶（BFF、測試）產生都只走本模組，不在各處手寫格式。瀏覽器端對應模組為
// apps/client/src/eccp-ids.ts（同一格式，CSPRNG 取自 crypto.getRandomValues）。
// - Idempotency-Key：§23.4.2 L17157「Idempotency-Key: <uuid-v7>」（L17508、L17595 同）；RFC 9562 版本位 = 7、變體位 = 10xx。
// - message_id：L2873「128-bit cryptographically random value」；L1344「exactly 16 octets … unpadded base64url」；
//   L1549「22-character unpadded base64url encoding of exactly 16 octets」。§23.4.5 L17710-17711 的
//   「1-255 bytes」為較寬讀法；本模組取較嚴者（22 字元正規 base64url 同時滿足兩種讀法），登記於 BACKLOG。
// 不構成任何 Phase／批次／profile 完成證據；未簽發；無 secure 宣稱。
import { randomBytes } from "node:crypto";

// 8-4-4-4-12；第 13 個十六進位字元（版本）必須是 7；第 17 個（變體高位）必須是 8/9/a/b（10xx）。
const UUID_V7_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/iu;
// 16 octets = 128 位元；21 字元 × 6 = 126 位元，第 22 字元只帶 2 位元、其餘 4 位元必須為 0（正規編碼），
// 故末字元只能是 A（0）、Q（16）、g（32）、w（48）。
const MESSAGE_ID_PATTERN = /^[A-Za-z0-9_-]{21}[AQgw]$/u;

/**
 * 解析 Idempotency-Key：只接受 RFC 9562 UUIDv7 文字形式（大小寫不敏感，回傳小寫）；其他一律 null。
 * @param {unknown} value
 * @returns {string | null}
 */
export function parseUuidV7(value) {
    return typeof value === "string" && UUID_V7_PATTERN.test(value) ? value.toLowerCase() : null;
}

/**
 * 產生 RFC 9562 UUIDv7：48 位元 Unix 毫秒時間戳 + 版本 7 + 74 位元 CSPRNG 隨機值 + 變體 10。
 * @param {number} [nowMs]
 * @returns {string}
 */
export function newUuidV7(nowMs = Date.now()) {
    const bytes = randomBytes(16);
    let timestamp = BigInt(nowMs);
    for (let index = 5; index >= 0; index -= 1) {
        bytes[index] = Number(timestamp & 0xffn);
        timestamp >>= 8n;
    }
    bytes[6] = (bytes[6] & 0x0f) | 0x70;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    const hex = bytes.toString("hex");
    return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
}

/**
 * message_id 是否為 16 octets 的 22 字元無填充正規 base64url。
 * @param {unknown} value
 * @returns {boolean}
 */
export function isMessageId(value) {
    return typeof value === "string"
        && MESSAGE_ID_PATTERN.test(value)
        && Buffer.from(value, "base64url").length === 16;
}

/**
 * 產生 message_id：作業系統 CSPRNG 16 octets，無填充 base64url（22 字元）。
 * @returns {string}
 */
export function newMessageId() {
    return randomBytes(16).toString("base64url");
}
