// PREVIEW DEVICE-ADD-1（ALPHA-1-DEVICE-ADD-1-20261107）：ETV1 v2 場景 A（kind 0x01）伺服端「結構＋上下文」檢查（ECCP §16.1
// L12688-L12730、L12784-L12799 第 1、2 階段）。ECAS 只中轉完整 ETV1 位元組（L12857），沒有任何設備私鑰，故第 3–5 階段
// （X25519 全零、AES-GCM、明文 schema）只在新設備 Worker 內執行。本模組不解密、不保留封套內容以外的狀態。
// 未簽發；無 secure 宣稱。

const MAGIC = Buffer.from("ETV1", "ascii");
const KIND_KEYSTORE_BUNDLE = 0x01;
const VERSION = 0x02;
const BUNDLE_SCHEMA_VERSION = 1;
/** 4 + 1 + 1 + 4 + 112 + 12 + 4 + 16（L12702-L12703「exactly 154 + ciphertext_len octets」）。 */
export const ETV1_A_FIXED_OCTETS = 154;
/** 伺服端轉存上限：KeystoreBundleV1 明文為 65 octets；結構階段只要求長度一致並設保守上限，明文 schema 由新設備判定。 */
export const ETV1_A_MAX_CIPHERTEXT_OCTETS = 4096;

const UUID_TEXT = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/u;

function uuidVersionOf(raw) {
    return raw.length === 16 && (raw[8] & 0xc0) === 0x80 ? raw[6] >> 4 : null;
}

/** RFC 9562 文字 UUID → 原始 16 octets；版本不符或變體不是 10xx 時回 null。 */
export function uuidRaw(text, version) {
    if (typeof text !== "string" || !UUID_TEXT.test(text)) {
        return null;
    }
    const raw = Buffer.from(text.replaceAll("-", ""), "hex");
    return uuidVersionOf(raw) === version ? raw : null;
}

/** L12708-L12714 固定 transcript_112；任一輸入不合格回 null。 */
export function buildTranscript112({ transferRequestId, oldDeviceId, newDeviceId, oldDek, newDek }) {
    const parts = [uuidRaw(transferRequestId, 7), uuidRaw(oldDeviceId, 4), uuidRaw(newDeviceId, 4)];
    if (parts.some((part) => part === null) || oldDek?.length !== 32 || newDek?.length !== 32) {
        return null;
    }
    return Buffer.concat([...parts, oldDek, newDek]);
}

/**
 * 第 1 階段（結構）：magic、kind、version、schema、總長＝154＋ciphertext_len、t112 內三個 UUID 的版本與變體、無尾隨。
 * 失敗只回 EC_ETV1_FORMAT_INVALID，不做任何查詢。
 */
export function parseEtv1ScenarioA(bytes) {
    const invalid = { accepted: false, errcode: "EC_ETV1_FORMAT_INVALID" };
    if (!Buffer.isBuffer(bytes) || bytes.length < ETV1_A_FIXED_OCTETS) {
        return invalid;
    }
    if (!bytes.subarray(0, 4).equals(MAGIC) || bytes[4] !== KIND_KEYSTORE_BUNDLE || bytes[5] !== VERSION
        || bytes.readUInt32BE(6) !== BUNDLE_SCHEMA_VERSION) {
        return invalid;
    }
    const transcript = bytes.subarray(10, 122);
    const ciphertextLength = bytes.readUInt32BE(134);
    if (ciphertextLength > ETV1_A_MAX_CIPHERTEXT_OCTETS || bytes.length !== ETV1_A_FIXED_OCTETS + ciphertextLength) {
        return invalid;
    }
    if (uuidVersionOf(transcript.subarray(0, 16)) !== 7
        || uuidVersionOf(transcript.subarray(16, 32)) !== 4
        || uuidVersionOf(transcript.subarray(32, 48)) !== 4) {
        return invalid;
    }
    return { accepted: true, transcript: Buffer.from(transcript), ciphertextLength };
}

/** 第 2 階段（上下文）：明頭 transcript 必須逐位元組等於該筆已認證請求的 transcript。 */
export function checkEtv1ScenarioAContext(parsed, expectedTranscript) {
    return expectedTranscript !== null && parsed.transcript.equals(expectedTranscript)
        ? { accepted: true }
        : { accepted: false, errcode: "EC_ETV1_CONTEXT_MISMATCH" };
}
