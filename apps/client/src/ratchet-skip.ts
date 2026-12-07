// PREVIEW — ALPHA-1-SKIP-1-20261107：Double Ratchet 跳過訊息金鑰（MKSKIPPED）。打包進 crypto-worker；訊息金鑰只存在 Worker 記憶體
// 與 DSK 封裝的會話記錄，本模組不碰儲存。跨實作向量見 test/skip1-ratchet-skip-vectors.test.ts（對 packages/ratchet-skip）。
// 規格：ECCP V7.4 KDF_CK（標籤 0x01 訊息金鑰、0x02 下一鏈鍵）、§16.3 SkipMessageKeys（:14169-14176）、MKSKIPPED 索引
// (remote_dh_32, message_number_u32)（:13885）、§23.3 max_skip=1000 不可設定（:17104-17127）、§24.4 每 DPS 1000 筆與
// 131072 位元組、正式項目 96 位元組、不得靜默淘汰（:18600-18621）。未簽發；無 secure 宣稱。
import { hmac } from "@noble/hashes/hmac.js";
import { sha256 } from "@noble/hashes/sha2.js";

export const MAX_SKIP = 1000;
export const MAX_SKIPPED_KEY_CACHE_BYTES = 131072;
/** remote_dh_32 || message_number_u32_be || wrapped_key_nonce_12 || wrapped_message_key_32 || gcm_tag_16（:18609-18614）。 */
export const SKIPPED_KEY_ENTRY_BYTES = 96;
/**
 * 超過 max_skip 或快取上限時規格要求進入 ratchet_reset_required（:14171、:18606）而未給 EC 碼；取 §7.5 已登記的
 * RATCHET_OUT_OF_SYNC（:8271「state diverged → ec.ratchet_reset」）。建議新增 EC_RATCHET_MAX_SKIP_EXCEEDED（已登記 BACKLOG）。
 */
export const SKIP_LIMIT_ERROR = "RATCHET_OUT_OF_SYNC";
/** until < Nr（:14170 只寫 reject）：手上沒有任何能認證此訊息的金鑰，取 EC_RATCHET_AEAD_AUTH_FAILED（讀法 B＝EC_ENVELOPE_REPLAY）。 */
export const SKIP_BEHIND_ERROR = "EC_RATCHET_AEAD_AUTH_FAILED";

export type SkippedKey = { dh: Uint8Array; n: number; messageKey: Uint8Array; storedAtMs: number };
export type SkippedKeys = Map<string, SkippedKey>;
/** 接收鏈的暫時狀態；crypto-worker 的 Session 結構上相容，直接傳入草稿。 */
export type ReceivingChain = { dhr: Uint8Array; ckr: Uint8Array | null; nr: number; skipped: SkippedKeys };

const MESSAGE_KEY_LABEL = new Uint8Array([1]);
const NEXT_CHAIN_KEY_LABEL = new Uint8Array([2]);

export function kdfCk(chainKey: Uint8Array): { messageKey: Uint8Array; next: Uint8Array } {
  return { messageKey: hmac(sha256, chainKey, MESSAGE_KEY_LABEL), next: hmac(sha256, chainKey, NEXT_CHAIN_KEY_LABEL) };
}

export function skippedKeyId(dh: Uint8Array, n: number): string {
  let id = "";
  for (const byte of dh) id += byte.toString(16).padStart(2, "0");
  return `${id}:${n}`;
}

export function skippedKeyBytes(count: number): number {
  return count * SKIPPED_KEY_ENTRY_BYTES;
}

/** 純衍生（與 mvp-3 deriveSkippedMessageKeys 同介面語意）：自 startMessageNumber 起衍生 skipCount 把訊息金鑰，不修改輸入。 */
export function deriveSkippedMessageKeys(chainKey: Uint8Array, startMessageNumber: number, skipCount: number): { skippedKeys: Array<{ messageNumber: number; messageKey: Uint8Array }>; finalChainKey: Uint8Array } {
  if (!Number.isSafeInteger(skipCount) || skipCount < 0) throw new Error(SKIP_LIMIT_ERROR);
  if (skipCount > MAX_SKIP) throw new Error(SKIP_LIMIT_ERROR);
  let current: Uint8Array = chainKey.slice();
  const skippedKeys: Array<{ messageNumber: number; messageKey: Uint8Array }> = [];
  for (let offset = 0; offset < skipCount; offset += 1) {
    const step = kdfCk(current);
    skippedKeys.push({ messageNumber: startMessageNumber + offset, messageKey: step.messageKey });
    // 中間鏈鍵用畢即歸零（current 起始為複本，不觸及呼叫端位元組）。
    current.fill(0);
    current = step.next;
  }
  return { skippedKeys, finalChainKey: current };
}

/**
 * SkipMessageKeys(state, until)，只用於 RatchetDecrypt 的暫時狀態。所有上限在衍生任何金鑰之前檢查，拒絕時 state 不變；
 * 衍生時只重新指派 ckr（不就地改寫），因此原會話的鏈鍵位元組不受影響。尚無接收鏈（發起端第一次收訊前）時不衍生。
 */
export function skipMessageKeys(state: ReceivingChain, until: number, nowMs: number): void {
  if (until < state.nr) throw new Error(SKIP_BEHIND_ERROR);
  if (!state.ckr || until === state.nr) return;
  const gap = until - state.nr;
  if (gap > MAX_SKIP) throw new Error(SKIP_LIMIT_ERROR);
  const total = state.skipped.size + gap;
  if (total > MAX_SKIP || skippedKeyBytes(total) > MAX_SKIPPED_KEY_CACHE_BYTES) throw new Error(SKIP_LIMIT_ERROR);
  const derived = deriveSkippedMessageKeys(state.ckr, state.nr, gap);
  for (const entry of derived.skippedKeys) {
    state.skipped.set(skippedKeyId(state.dhr, entry.messageNumber), { dh: state.dhr.slice(), n: entry.messageNumber, messageKey: entry.messageKey, storedAtMs: nowMs });
  }
  state.ckr = derived.finalChainKey;
  state.nr = until;
}
