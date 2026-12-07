// PREVIEW DEVICE-ADD-1（ALPHA-1-DEVICE-ADD-1-20261107）：§16.1 場景 A 的瀏覽器端純計算，只由 crypto-worker.ts 在 Worker 內使用。
// - transcript_112、SAS12、128-bit 指紋、Transfer Key、ETV1 v2 kind 0x01、KeystoreBundleV1：ECCP L12688-L12730、L12784-L12799、L12829-L12858。
// - 金鑰確認標籤與核准簽章 preimage：PREVIEW 自定（規格無），見 REPORTS DEVICE-ADD-1 設計段。
// 跨實作向量見 test/device-add1-crypto.test.ts。未簽發；無 secure 宣稱。
import { x25519 } from "@noble/curves/ed25519.js";
import { hkdf } from "@noble/hashes/hkdf.js";
import { sha256 } from "@noble/hashes/sha2.js";

export const DEVICE_LINK_APPROVE_DOMAIN = "ECCP-DEVICE-LINK-APPROVE-PREVIEW-v1";
const DEVICE_LINK_CONFIRM_INFO = "ECCP-DEVICE-LINK-CONFIRM-PREVIEW-v1";
const DEVICE_LINK_COMMIT_DOMAIN = "ECCP-DEVICE-LINK-COMMIT-PREVIEW-v1";
const TRANSFER_INFO = "epo:keystore-transfer:v1";
const PAIR_DOMAIN = "ECCP-PAIR-v1";
const AAD_PREFIX = "ECCP-ETV-A-v2";
const ETV1_FIXED_OCTETS = 154;
const T112_OFFSET = 10;
const NONCE_OFFSET = 122;
const LENGTH_OFFSET = 134;
const CIPHERTEXT_OFFSET = 138;
const encoder = new TextEncoder();
const decoder = new TextDecoder("utf-8", { fatal: true });
const source = (value: Uint8Array): BufferSource => value as unknown as BufferSource;
const UUID_TEXT = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/u;
const SEED_TEXT = /^\{"rk_private_seed":"([A-Za-z0-9_-]{43})"\}$/u;

function concat(...parts: Uint8Array[]): Uint8Array {
  const output = new Uint8Array(parts.reduce((sum, part) => sum + part.length, 0));
  let offset = 0;
  for (const part of parts) { output.set(part, offset); offset += part.length; }
  return output;
}
function u32(value: number): Uint8Array { return new Uint8Array([(value >>> 24) & 0xff, (value >>> 16) & 0xff, (value >>> 8) & 0xff, value & 0xff]); }
function sameBytes(left: Uint8Array, right: Uint8Array): boolean {
  if (left.length !== right.length) return false;
  let difference = 0;
  for (let index = 0; index < left.length; index += 1) difference |= left[index] ^ right[index];
  return difference === 0;
}
function base64Url(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/u, "");
}
function fromBase64Url(value: string): Uint8Array {
  return Uint8Array.from(atob(value.replaceAll("-", "+").replaceAll("_", "/") + "===".slice((value.length + 3) % 4)), (char) => char.charCodeAt(0));
}

function uuidRaw(text: string, version: number): Uint8Array {
  if (!UUID_TEXT.test(text)) throw new Error("EC_ETV1_CONTEXT_MISMATCH");
  const raw = Uint8Array.from(text.replaceAll("-", "").match(/.{2}/gu)!, (pair) => Number.parseInt(pair, 16));
  if (raw[6] >> 4 !== version || (raw[8] & 0xc0) !== 0x80) throw new Error("EC_ETV1_CONTEXT_MISMATCH");
  return raw;
}

/** L12708-L12714：trid_v7 ‖ old_v4 ‖ new_v4 ‖ old_x25519 ‖ new_x25519（固定 112 octets）。 */
export function transcript112(input: { transferRequestId: string; oldDeviceId: string; newDeviceId: string; oldDek: Uint8Array; newDek: Uint8Array }): Uint8Array {
  if (input.oldDek.length !== 32 || input.newDek.length !== 32) throw new Error("EC_ETV1_CONTEXT_MISMATCH");
  return concat(uuidRaw(input.transferRequestId, 7), uuidRaw(input.oldDeviceId, 4), uuidRaw(input.newDeviceId, 4), input.oldDek, input.newDek);
}

/** L12839：zero_pad_12(uint64_be(SHA-256("ECCP-PAIR-v1" ‖ t112)[0:8]) mod 10^12)。 */
export function sas12(t112: Uint8Array): string {
  const digest = sha256(concat(encoder.encode(PAIR_DOMAIN), t112));
  const head = new DataView(digest.buffer, digest.byteOffset, 8).getBigUint64(0);
  return (head % 1_000_000_000_000n).toString().padStart(12, "0");
}

/** L12840-L12843：128-bit 截斷 SHA-256 指紋（以 4 字元分組顯示）。 */
export function keyFingerprint(publicKey: Uint8Array): string {
  const hex = Array.from(sha256(publicKey).subarray(0, 16), (byte) => byte.toString(16).padStart(2, "0")).join("");
  return hex.match(/.{4}/gu)!.join(" ");
}

/**
 * X25519 候選共享秘密。@noble/curves 對低階點會先丟通用錯誤、走不到全零比對（見 crypto-worker.ts x3dhShared）；
 * 此處一律回全零值，讓 openEtv1A 依規格順序在結構與上下文之後才回 EC_ETV1_ALL_ZERO_DH（L12784-L12799）。其他錯誤照常拋出。
 */
export function linkSharedSecret(privateKey: Uint8Array, publicKey: Uint8Array): Uint8Array {
  try {
    return x25519.getSharedSecret(privateKey, publicKey);
  } catch (error) {
    if (error instanceof Error && error.message === "invalid private or public key received") return new Uint8Array(32);
    throw error;
  }
}

function saltOf(t112: Uint8Array, oob: string): Uint8Array {
  return sha256(concat(t112, encoder.encode(oob)));
}

/** L12844-L12846。 */
export function transferKey(sharedSecret: Uint8Array, t112: Uint8Array, oob: string): Uint8Array {
  return hkdf(sha256, sharedSecret, saltOf(t112, oob), encoder.encode(TRANSFER_INFO), 32);
}

/** PREVIEW 金鑰確認：與 Transfer Key 不同 info，並綁定新設備與核准設備的 Ed25519 身分公鑰。 */
export function confirmationTag(sharedSecret: Uint8Array, t112: Uint8Array, oob: string, newIdentity: Uint8Array, approverIdentity: Uint8Array): Uint8Array {
  return hkdf(sha256, sharedSecret, saltOf(t112, oob), concat(encoder.encode(DEVICE_LINK_CONFIRM_INFO), newIdentity, approverIdentity), 32);
}

export function confirmationCommitment(tag: Uint8Array): Uint8Array {
  return sha256(concat(encoder.encode(DEVICE_LINK_COMMIT_DOMAIN), tag));
}

/** KeystoreBundleV1：RFC 8785 `{"rk_private_seed":"<43>"}`（L12719-L12723）。 */
export function encodeKeystoreBundle(seed: Uint8Array): Uint8Array {
  if (seed.length !== 32) throw new Error("EC_ETV1_PLAINTEXT_INVALID");
  return encoder.encode(`{"rk_private_seed":"${base64Url(seed)}"}`);
}

/** 第 5 階段：只接受唯一閉合的正規形式；回傳 32 octets 種子。 */
export function decodeKeystoreBundle(plaintext: Uint8Array): Uint8Array {
  let text: string;
  try { text = decoder.decode(plaintext); } catch { throw new Error("EC_ETV1_PLAINTEXT_INVALID"); }
  const match = SEED_TEXT.exec(text);
  if (!match) throw new Error("EC_ETV1_PLAINTEXT_INVALID");
  const seed = fromBase64Url(match[1]);
  if (seed.length !== 32 || base64Url(seed) !== match[1]) throw new Error("EC_ETV1_PLAINTEXT_INVALID");
  return seed;
}

function etv1Head(): Uint8Array {
  return concat(encoder.encode("ETV1"), new Uint8Array([0x01, 0x02]), u32(1));
}
function etv1Aad(t112: Uint8Array, plaintextLength: number): Uint8Array {
  return concat(encoder.encode(AAD_PREFIX), etv1Head(), t112, u32(plaintextLength));
}

/** L12688-L12730：ETV1 ‖ 0x01 ‖ 0x02 ‖ U32(1) ‖ t112 ‖ nonce12 ‖ U32(len) ‖ ct ‖ tag16。 */
export async function sealEtv1A(input: { t112: Uint8Array; key: Uint8Array; plaintext: Uint8Array }): Promise<Uint8Array> {
  const nonce = crypto.getRandomValues(new Uint8Array(12));
  const cryptoKey = await crypto.subtle.importKey("raw", source(input.key), "AES-GCM", false, ["encrypt"]);
  const sealed = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv: source(nonce), additionalData: source(etv1Aad(input.t112, input.plaintext.length)), tagLength: 128 }, cryptoKey, source(input.plaintext)));
  return concat(etv1Head(), input.t112, nonce, u32(input.plaintext.length), sealed);
}

/** PREVIEW：L12784-L12793 的結構與上下文檢查；Worker 必須在計算 X25519 之前呼叫。 */
export function validateEtv1AContext(etv1: Uint8Array, expectedT112: Uint8Array): { t112: Uint8Array; length: number } {
  if (etv1.length < ETV1_FIXED_OCTETS || !sameBytes(etv1.subarray(0, T112_OFFSET), etv1Head())) throw new Error("EC_ETV1_FORMAT_INVALID");
  const view = new DataView(etv1.buffer, etv1.byteOffset, etv1.byteLength);
  const length = view.getUint32(LENGTH_OFFSET);
  if (etv1.length !== ETV1_FIXED_OCTETS + length) throw new Error("EC_ETV1_FORMAT_INVALID");
  const t112 = etv1.subarray(T112_OFFSET, NONCE_OFFSET);
  for (const [offset, version] of [[0, 7], [16, 4], [32, 4]]) {
    if (t112[offset + 6] >>> 4 !== version || (t112[offset + 8] & 0xc0) !== 0x80) throw new Error("EC_ETV1_FORMAT_INVALID");
  }
  if (!sameBytes(t112, expectedT112)) throw new Error("EC_ETV1_CONTEXT_MISMATCH");
  return { t112, length };
}

/**
 * L12784-L12799 五段驗證，每段只回單一錯誤碼：結構 → 上下文（明頭 t112 等於本次傳輸）→ X25519 全零（HKDF 之前）→ AEAD → 明文 schema。
 * 中間金鑰於函式結束前歸零；呼叫端持有 sharedSecret 並負責歸零。回傳 32 octets RK 種子。
 */
export async function openEtv1A(input: { etv1: Uint8Array; expectedT112: Uint8Array; sharedSecret: Uint8Array; oob: string }): Promise<Uint8Array> {
  const { etv1 } = input;
  const { t112, length } = validateEtv1AContext(etv1, input.expectedT112);
  if (input.sharedSecret.every((byte) => byte === 0)) throw new Error("EC_ETV1_ALL_ZERO_DH");
  const key = transferKey(input.sharedSecret, t112, input.oob);
  let plaintext: Uint8Array;
  try {
    const cryptoKey = await crypto.subtle.importKey("raw", source(key), "AES-GCM", false, ["decrypt"]);
    plaintext = new Uint8Array(await crypto.subtle.decrypt({ name: "AES-GCM", iv: source(etv1.slice(NONCE_OFFSET, LENGTH_OFFSET)), additionalData: source(etv1Aad(t112, length)), tagLength: 128 }, cryptoKey, source(etv1.slice(CIPHERTEXT_OFFSET))));
  } catch {
    throw new Error("EC_ETV1_AEAD_AUTH_FAILED");
  } finally {
    key.fill(0);
  }
  try { return decodeKeystoreBundle(plaintext); } finally { plaintext.fill(0); }
}

export type ApprovalFields = {
  account_id: string;
  approver_device_id: string;
  new_device_id: string;
  transfer_request_id: string;
  approver_device_encryption_key_public: string;
  new_device_encryption_key_public: string;
  new_identity_key_public: string;
  etv1_sha256: string;
  confirmation_commitment: string;
  approved_at_ms: number;
};

/** 核准簽章 preimage：UTF8(域) ‖ RFC 8785(10 欄)。欄位只有字串與安全整數；鍵依 UTF-16 code unit 排序（皆為 ASCII）。 */
export function approvalPreimage(fields: ApprovalFields): Uint8Array {
  const record = fields as unknown as Record<string, string | number>;
  const canonical = `{${Object.keys(record).sort().map((key) => `${JSON.stringify(key)}:${JSON.stringify(record[key])}`).join(",")}}`;
  return concat(encoder.encode(DEVICE_LINK_APPROVE_DOMAIN), encoder.encode(canonical));
}
