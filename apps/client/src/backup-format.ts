import { ed25519 } from "@noble/curves/ed25519.js";
import { hkdf } from "@noble/hashes/hkdf.js";
import { sha256 } from "@noble/hashes/sha2.js";

// ── PREVIEW — ALPHA-1-RECOVERY-1-20261107：.epbak v1（§15.1 L12179-L12256）─────────────────────────────────────────
// 128 位元組明文標頭（偏移表逐欄、整數大端序）＋AES-256-GCM(BEK, nonce, AAD＝原樣標頭, GZIP(payload))＋16 位元組標籤。
// BEK = RK_DERIVE("epo:backup-key:v1", header.salt)（§5.1.1 L6938-L6949），每份備份新 salt 與 nonce。只在 crypto-worker 內使用。
// 規格無 .epbak 專用錯誤碼：結構／版本借 EC_EPORK_V1_FORMAT_INVALID，金鑰不符／認證失敗借 EC_EPORK_V1_AUTH_FAILED（建議新增已登記）。
// GZIP 以 CompressionStream 產生，無法指定 §5.2 的 level 6（已登記；讀取端不受影響）。未簽發；無 secure 宣稱。
export const EPBAK_HEADER_BYTES = 128;
const TAG_BYTES = 16;
/** PREVIEW 上限：解壓後 64 MiB（§15.4 分塊還原屬 constrained 檔位，不在本任務）。 */
export const EPBAK_MAX_PLAINTEXT_BYTES = 64 * 1024 * 1024;
const FORMAT = "EC_EPORK_V1_FORMAT_INVALID";
const AUTH = "EC_EPORK_V1_AUTH_FAILED";
const MAGIC = [0x45, 0x50, 0x4f, 0x42];
const encoder = new TextEncoder();
const source = (value: Uint8Array): BufferSource => value as unknown as BufferSource;

export type EpbakParsed = { raw: Uint8Array; timestampMs: number | null; print: Uint8Array; salt: Uint8Array; nonce: Uint8Array; plaintextLen: number; compressedLen: number; sealed: Uint8Array };

function u64(view: DataView, offset: number): number {
  const value = view.getBigUint64(offset);
  if (value > BigInt(Number.MAX_SAFE_INTEGER)) throw new Error(FORMAT);
  return Number(value);
}

/** §5.1.1 RK_DERIVE(info, context, 32)。 */
export function rkDerive(rk: Uint8Array, info: string, context: Uint8Array): Uint8Array {
  const prefix = encoder.encode("ECCP-RK-DERIVE-v1");
  const salted = new Uint8Array(prefix.length + 2 + context.length);
  salted.set(prefix); salted[prefix.length] = context.length >>> 8; salted[prefix.length + 1] = context.length & 0xff; salted.set(context, prefix.length + 2);
  return hkdf(sha256, rk, sha256(salted), encoder.encode(info), 32);
}

/** 標頭的 recovery_pubkey_print：SHA-256(RK.public)。 */
export function recoveryPrint(rk: Uint8Array): Uint8Array {
  return sha256(ed25519.getPublicKey(rk));
}

/** 標準解析規則：任何金鑰運算前完成；不重建、不正規化標頭。 */
export function parseEpbak(file: Uint8Array): EpbakParsed {
  if (!(file instanceof Uint8Array) || file.length < EPBAK_HEADER_BYTES + TAG_BYTES) throw new Error(FORMAT);
  const view = new DataView(file.buffer, file.byteOffset, file.byteLength);
  if (MAGIC.some((byte, index) => file[index] !== byte) || file[4] !== 0x01 || file[5] !== 0x00 || view.getUint16(6) !== EPBAK_HEADER_BYTES) throw new Error(FORMAT);
  if (file[48] !== 0x01 || file[49] !== 0x01 || file[50] !== 0x01 || file[51] !== 0x00 || file.subarray(112, 128).some((byte) => byte !== 0)) throw new Error(FORMAT);
  const plaintextLen = u64(view, 96);
  const compressedLen = u64(view, 104);
  if (plaintextLen > EPBAK_MAX_PLAINTEXT_BYTES || file.length !== EPBAK_HEADER_BYTES + compressedLen + TAG_BYTES) throw new Error(FORMAT);
  const raw = file.slice(0, EPBAK_HEADER_BYTES);
  // backup_timestamp_ms 為任意 U64：超出安全整數不屬結構錯誤（竄改由 AEAD 認證判定），只是無法以數字呈現。
  const timestamp = view.getBigUint64(8);
  const timestampMs = timestamp <= BigInt(Number.MAX_SAFE_INTEGER) ? Number(timestamp) : null;
  return { raw, timestampMs, print: raw.slice(16, 48), salt: raw.slice(52, 84), nonce: raw.slice(84, 96), plaintextLen, compressedLen, sealed: file.slice(EPBAK_HEADER_BYTES) };
}

async function transform(bytes: Uint8Array, stream: CompressionStream | DecompressionStream, limit: number): Promise<Uint8Array> {
  const reader = new Blob([source(bytes)]).stream().pipeThrough(stream).getReader();
  const chunks: Uint8Array[] = []; let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.length;
    if (total > limit) { await reader.cancel(); throw new Error(FORMAT); }
    chunks.push(value);
  }
  const output = new Uint8Array(total); let offset = 0;
  for (const chunk of chunks) { output.set(chunk, offset); offset += chunk.length; chunk.fill(0); }
  return output;
}

async function bekKey(rk: Uint8Array, salt: Uint8Array, usage: KeyUsage): Promise<CryptoKey> {
  const bek = rkDerive(rk, "epo:backup-key:v1", salt);
  try { return await crypto.subtle.importKey("raw", source(bek), "AES-GCM", false, [usage]); } finally { bek.fill(0); }
}

export async function sealEpbak(rk: Uint8Array, plaintext: Uint8Array, options: { timestampMs: number }): Promise<Uint8Array> {
  if (plaintext.length > EPBAK_MAX_PLAINTEXT_BYTES) throw new Error(FORMAT);
  const compressed = await transform(plaintext, new CompressionStream("gzip"), Number.MAX_SAFE_INTEGER);
  const header = new Uint8Array(EPBAK_HEADER_BYTES);
  const view = new DataView(header.buffer);
  header.set(MAGIC, 0); header[4] = 0x01; header[5] = 0x00; view.setUint16(6, EPBAK_HEADER_BYTES);
  view.setBigUint64(8, BigInt(options.timestampMs));
  header.set(recoveryPrint(rk), 16);
  header[48] = 0x01; header[49] = 0x01; header[50] = 0x01; header[51] = 0x00;
  const salt = crypto.getRandomValues(new Uint8Array(32)); const nonce = crypto.getRandomValues(new Uint8Array(12));
  header.set(salt, 52); header.set(nonce, 84);
  view.setBigUint64(96, BigInt(plaintext.length)); view.setBigUint64(104, BigInt(compressed.length));
  try {
    const sealed = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv: source(nonce), additionalData: source(header), tagLength: 128 }, await bekKey(rk, salt, "encrypt"), source(compressed)));
    const file = new Uint8Array(EPBAK_HEADER_BYTES + sealed.length);
    file.set(header); file.set(sealed, EPBAK_HEADER_BYTES);
    return file;
  } finally {
    compressed.fill(0);
  }
}

/** 解析 → 指紋比對（不試解）→ AES-GCM（AAD＝原樣標頭）→ 有上限的解壓 → 長度須等於 plaintext_len。 */
export async function openEpbak(file: Uint8Array, rk: Uint8Array): Promise<Uint8Array> {
  const header = parseEpbak(file);
  const print = recoveryPrint(rk);
  if (print.some((byte, index) => byte !== header.print[index])) throw new Error(AUTH);
  let compressed: Uint8Array;
  try {
    compressed = new Uint8Array(await crypto.subtle.decrypt({ name: "AES-GCM", iv: source(header.nonce), additionalData: source(header.raw), tagLength: 128 }, await bekKey(rk, header.salt, "decrypt"), source(header.sealed)));
  } catch {
    throw new Error(AUTH);
  }
  try {
    const plaintext = await transform(compressed, new DecompressionStream("gzip"), header.plaintextLen).catch(() => { throw new Error(FORMAT); });
    if (plaintext.length !== header.plaintextLen) { plaintext.fill(0); throw new Error(FORMAT); }
    return plaintext;
  } finally {
    compressed.fill(0);
  }
}
