// PREVIEW HARDEN-1（ALPHA-1-HARDEN-1-20261103）：瀏覽器端 Idempotency-Key（UUIDv7）與 message_id（16 octets CSPRNG，
// 22 字元無填充 base64url）的唯一產生處；所有呼叫處只用本模組，不在各處手寫格式。Node 端對應模組為
// services/rooms/src/eccp-identifiers.mjs（伺服器以同一格式驗證）。
// 規格：§23.4.2 L17157（Idempotency-Key: <uuid-v7>）；message_id L2873、L1344、L1549。未簽發；無 secure 宣稱。

function base64UrlNoPad(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/gu, "-").replace(/\//gu, "_").replace(/=+$/u, "");
}

/** RFC 9562 UUIDv7：48 位元 Unix 毫秒 + 版本 7 + CSPRNG 隨機位元 + 變體 10。 */
export function newIdempotencyKeyV7(nowMs: number = Date.now()): string {
  const bytes = crypto.getRandomValues(new Uint8Array(16));
  let timestamp = BigInt(nowMs);
  for (let index = 5; index >= 0; index -= 1) {
    bytes[index] = Number(timestamp & 0xffn);
    timestamp >>= 8n;
  }
  bytes[6] = (bytes[6] & 0x0f) | 0x70;
  bytes[8] = (bytes[8] & 0x3f) | 0x80;
  const hex = Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("");
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
}

/** message_id：crypto.getRandomValues 16 octets，無填充 base64url（22 字元）。 */
export function newMessageId(): string {
  return base64UrlNoPad(crypto.getRandomValues(new Uint8Array(16)));
}
