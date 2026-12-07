import { ed25519, x25519 } from "@noble/curves/ed25519.js";
import { argon2idAsync } from "@noble/hashes/argon2.js";
import { hkdf } from "@noble/hashes/hkdf.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { newIdempotencyKeyV7 } from "./eccp-ids";
import { DurableStore, deleteDeviceStore, deriveDeviceSealKey, deviceStoreExists, discardUnactivatedDevice, durableDatabaseName, readRecoveryThrottle, readRkEnvelope, replaceRkEnvelope, unsealRecord, writeRecoveryThrottle, writeRkEnvelope, type DurableGuard, type DurableRecord, type DurableWrite, type StoreName } from "./durable-store";
import { acquireDeviceWriteLock, assertDeviceWriteLock, observeDeviceWrites } from "./device-write-lock";
import { registrationDevice } from "./durable-store";
import { MAX_SKIP, kdfCk, skipMessageKeys, skippedKeyBytes, skippedKeyId, type SkippedKeys } from "./ratchet-skip";
import { buildQuiz, checkQuiz, parsePhrase, phraseIndexes, phraseSeed, phraseWords, type Quiz } from "./recovery-phrase";
import { openEpbak, parseEpbak, sealEpbak } from "./backup-format";
import { approvalPreimage, confirmationCommitment, confirmationTag, encodeKeystoreBundle, keyFingerprint, linkSharedSecret, openEtv1A, sas12, sealEtv1A, transcript112, transferKey, validateEtv1AContext } from "./device-link-crypto";

type Request = { id: string; op: string; payload?: Record<string, unknown> };
type Response = { id: string; ok: boolean; result?: unknown; error?: string };
type Pair = { privateKey: Uint8Array; publicKey: Uint8Array };
type Session = {
  dpsId: Uint8Array;
  conversationId: string;
  adX3dh: Uint8Array;
  localDeviceId: string;
  remoteDeviceId: string;
  remoteAccountId: string;
  localAccountId: string;
  rootKey: Uint8Array;
  dhs: Pair;
  dhr: Uint8Array;
  cks: Uint8Array | null;
  ckr: Uint8Array | null;
  ns: number;
  nr: number;
  pn: number;
  /** PREVIEW SKIP-1：MKSKIPPED（:13885），鍵為 skippedKeyId(remote_dh, n)。 */
  skipped: SkippedKeys;
  /**
   * PREVIEW RECOVERY-1（所有者裁決「保守續傳」）：目前送訊鏈 KDF_RK 之前的根金鑰（對 dhr 的接收步驟輸出）。
   * 備份還原時若送訊鏈尚未用過（ns=0），以此根與新鮮 DH 重算送訊鏈；舊記錄沒有此欄位即視為不可重算。
   */
  recvRoot?: Uint8Array | null;
};

type SpkEntry = {
  spkId: number;
  pair: Pair;
  spkPublicBase64: string;
  spkSignatureBase64: string;
  notBeforeMs: number;
  notAfterMs: number;
  rotationDueAtMs: number;
  spkRef: string;
};

type OpkEntry = {
  opkId: number;
  pair: Pair;
  opkPublicBase64: string;
  opkRef: string;
};

const MAX_UINT32 = 0xffffffff;
const MAX_ASSIGNABLE_OPK_ID = 0xfffffffe;
const MAX_OPK_BATCH = 100;
const SPK_ROTATION_STANDARD_MS = 7 * 24 * 60 * 60 * 1_000;
const SPK_ROTATION_ELEVATED_MS = 3 * 24 * 60 * 60 * 1_000;
const SPK_GRACE_MS = 48 * 60 * 60 * 1_000;

const encoder = new TextEncoder();
const decoder = new TextDecoder();
const zero32 = new Uint8Array(32);
const x3dhPrefix = encoder.encode("ECCP-X3DH-AD-v2");
const drAadPrefix = encoder.encode("ECCP-DR-AAD-v1");
const drMessageInfo = encoder.encode("epo:dr-message-aead:v1");
const rootInfo = encoder.encode("epo:dr-root:v1");
const x3dhInfo = encoder.encode("epo:x3dh-root:v2");
const device = { identitySeed: null as Uint8Array | null, identityPublic: null as Uint8Array | null, spk: null as Pair | null, spkId: 7, opk: null as Pair | null, opkId: 701, deviceId: "", accountId: "" };
let session: Session | null = null;
const source = (value: Uint8Array): BufferSource => value as unknown as BufferSource;

// PREVIEW (ALPHA-1-B02C-CLIENT-PREKEY-20261031): Worker-internal private key pool.
// Private keys and seeds never leave this Worker closure; main thread receives only
// base64url public keys, Ed25519 signatures, integer IDs, and opaque handles.
let handleCounter = 0;
function nextOpaqueHandle(kind: string, keyId?: number): string {
  handleCounter += 1;
  return keyId === undefined ? `opaque:${kind}:${handleCounter}` : `opaque:${kind}:${keyId}:${handleCounter}`;
}

const prekeyPool = {
  initialized: false,
  identityRef: "",
  spkPool: new Map<number, SpkEntry>(),
  opkPool: new Map<number, OpkEntry>(),
  allocatedOpkIds: new Set<number>(),
  nextSpkId: 1,
  nextOpkId: 1,
  currentSpk: null as SpkEntry | null,
  pendingSpk: null as SpkEntry | null,
  pendingOpkBatch: [] as OpkEntry[],
};

function concat(...parts: Uint8Array[]): Uint8Array {
  const output = new Uint8Array(parts.reduce((total, part) => total + part.length, 0));
  let offset = 0;
  for (const part of parts) { output.set(part, offset); offset += part.length; }
  return output;
}

function u16(value: number): Uint8Array { return new Uint8Array([(value >>> 8) & 0xff, value & 0xff]); }
function u32(value: number): Uint8Array { return new Uint8Array([(value >>> 24) & 0xff, (value >>> 16) & 0xff, (value >>> 8) & 0xff, value & 0xff]); }
function utf8(value: string): Uint8Array { const bytes = encoder.encode(value); return concat(u16(bytes.length), bytes); }
function b64(bytes: Uint8Array): string { let value = ""; for (const byte of bytes) value += String.fromCharCode(byte); return btoa(value).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/u, ""); }
function unb64(value: string): Uint8Array { const normalized = value.replaceAll("-", "+").replaceAll("_", "/") + "===".slice((value.length + 3) % 4); const binary = atob(normalized); return Uint8Array.from(binary, (char) => char.charCodeAt(0)); }
function randomPair(): Pair { const privateKey = x25519.utils.randomSecretKey(); return { privateKey, publicKey: x25519.getPublicKey(privateKey) }; }
function shared(privateKey: Uint8Array, publicKey: Uint8Array): Uint8Array { const value = x25519.getSharedSecret(privateKey, publicKey); if (value.every((byte) => byte === 0)) throw new Error("EC_X25519_ALL_ZERO_DH"); return value; }
/**
 * PREVIEW B-03d-1：X3DH 握手（DH1-DH4 與初始 ratchet 轉換）專用。全零共享秘密在發起端與回應端一律回 EC_X3DH_ALL_ZERO_DH
 * （ECCP :13508-13510、:13601-13602、:8277）。@noble/curves 1.9.7 對低階點會先丟出通用錯誤
 * （abstract/montgomery.js:71-72 "invalid private or public key received"），走不到 shared() 的全零比對，故在此一併映射。
 */
function x3dhShared(privateKey: Uint8Array, publicKey: Uint8Array): Uint8Array {
  try {
    return shared(privateKey, publicKey);
  } catch (error) {
    const message = error instanceof Error ? error.message : "";
    if (message === "EC_X25519_ALL_ZERO_DH" || message === "invalid private or public key received") throw new Error("EC_X3DH_ALL_ZERO_DH");
    throw error;
  }
}
function hkdf32(ikm: Uint8Array, salt: Uint8Array, info: Uint8Array, length: number): Uint8Array { return hkdf(sha256, ikm, salt, info, length); }
function fingerprint(bytes: Uint8Array): string { return Array.from(sha256(bytes).slice(0, 6)).map((byte) => byte.toString(16).padStart(2, "0")).join(""); }

function encodeDpsContext(input: { conversationId: string; dpsId: Uint8Array; initiatorDeviceId: string; responderDeviceId: string }): Uint8Array {
  return concat(utf8(input.conversationId), input.dpsId, utf8(input.initiatorDeviceId), utf8(input.responderDeviceId));
}
function buildAd(input: { conversationId: string; dpsId: Uint8Array; initiatorIdentityPublic: Uint8Array; responderIdentityPublic: Uint8Array; initiatorDeviceId: string; responderDeviceId: string }): Uint8Array {
  return concat(x3dhPrefix, input.initiatorIdentityPublic, input.responderIdentityPublic, sha256(encodeDpsContext(input)));
}
function encodeMessageContext(input: { conversationId: string; dpsId: Uint8Array; senderDeviceId: string; targetDeviceId: string; messageId: string }): Uint8Array {
  return concat(utf8(input.conversationId), input.dpsId, utf8(input.senderDeviceId), utf8(input.targetDeviceId), utf8(input.messageId));
}
function u64(value: number): Uint8Array { const output = new Uint8Array(8); let remaining = BigInt(value); for (let index = 7; index >= 0; index -= 1) { output[index] = Number(remaining & 0xffn); remaining >>= 8n; } return output; }
function deriveRoot(dhOutputs: Uint8Array[]): Uint8Array { return hkdf32(concat(new Uint8Array(32).fill(0xff), ...dhOutputs), zero32, x3dhInfo, 32); }
// PREVIEW SKIP-1：KDF_CK 由 ratchet-skip.ts 提供（與跳號衍生同一實作，對 mvp-3 向量測試）。
const chainStep = kdfCk;
function ratchetHeader(state: Session): Uint8Array { return concat(new Uint8Array([1]), state.dhs.publicKey, u32(state.pn), u32(state.ns)); }

async function aeadEncrypt(key: Uint8Array, iv: Uint8Array, aad: Uint8Array, plaintext: Uint8Array): Promise<Uint8Array> {
  const cryptoKey = await crypto.subtle.importKey("raw", source(key), "AES-GCM", false, ["encrypt"]);
  return new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv: source(iv), additionalData: source(aad), tagLength: 128 }, cryptoKey, source(plaintext)));
}
async function aeadDecrypt(key: Uint8Array, iv: Uint8Array, aad: Uint8Array, ciphertextAndTag: Uint8Array): Promise<Uint8Array> {
  const cryptoKey = await crypto.subtle.importKey("raw", source(key), "AES-GCM", false, ["decrypt"]);
  return new Uint8Array(await crypto.subtle.decrypt({ name: "AES-GCM", iv: source(iv), additionalData: source(aad), tagLength: 128 }, cryptoKey, source(ciphertextAndTag)));
}
function parseEnvelope(envelope: Uint8Array): { header: Uint8Array; ciphertext: Uint8Array; tag: Uint8Array } {
  if (envelope.length < 57 || envelope[0] !== 1) throw new Error("EC_RATCHET_HEADER_INVALID");
  return { header: envelope.slice(0, 41), ciphertext: envelope.slice(41, -16), tag: envelope.slice(-16) };
}
function messageAeadInputs(state: Session, header: Uint8Array, context: Uint8Array, chainKey: Uint8Array): { key: Uint8Array; iv: Uint8Array; aad: Uint8Array; next: Uint8Array } {
  const step = chainStep(chainKey);
  return { ...messageKeyAeadInputs(state, header, context, step.messageKey), next: step.next };
}
/** 由訊息金鑰推出 AES-GCM 金鑰／IV／AAD；跳過金鑰路徑（SKIP-1）直接以已存的訊息金鑰呼叫。 */
function messageKeyAeadInputs(state: Session, header: Uint8Array, context: Uint8Array, messageKey: Uint8Array): { key: Uint8Array; iv: Uint8Array; aad: Uint8Array } {
  const contextHash = sha256(context);
  const material = hkdf32(messageKey, sha256(concat(header, contextHash)), drMessageInfo, 44);
  return { key: material.slice(0, 32), iv: material.slice(32, 44), aad: concat(drAadPrefix, state.adX3dh, header, contextHash) };
}
/**
 * PREVIEW SKIP-1（K5，併入 B-03d-1 範圍外登記）：Double Ratchet DH 步驟（KDF_RK 前）遇全零輸出或低階點一律
 * EC_RATCHET_ALL_ZERO_DH（:13878-13880、:13895、:8281）；@noble/curves 對低階點先丟出通用錯誤（同 x3dhShared 註解）。
 */
function ratchetShared(privateKey: Uint8Array, publicKey: Uint8Array): Uint8Array {
  try {
    return shared(privateKey, publicKey);
  } catch (error) {
    const message = error instanceof Error ? error.message : "";
    if (message === "EC_X25519_ALL_ZERO_DH" || message === "invalid private or public key received") throw new Error("EC_RATCHET_ALL_ZERO_DH");
    throw error;
  }
}
async function advance(state: Session, remoteDh: Uint8Array): Promise<void> {
  if (remoteDh.every((byte, index) => byte === state.dhr[index])) throw new Error("EC_RATCHET_REMOTE_DH_REPEATED");
  const receiving = hkdf32(ratchetShared(state.dhs.privateKey, remoteDh), state.rootKey, rootInfo, 64);
  const nextDhs = randomPair();
  const sending = hkdf32(ratchetShared(nextDhs.privateKey, remoteDh), receiving.slice(0, 32), rootInfo, 64);
  state.rootKey = sending.slice(0, 32); state.dhs = nextDhs; state.dhr = remoteDh.slice(); state.recvRoot = receiving.slice(0, 32);
  state.cks = sending.slice(32); state.ckr = receiving.slice(32); state.pn = state.ns; state.ns = 0; state.nr = 0;
}

function publicSpkView(entry: SpkEntry) {
  return {
    spkId: entry.spkId,
    spkPublicBase64: entry.spkPublicBase64,
    spkSignatureBase64: entry.spkSignatureBase64,
    notBeforeMs: entry.notBeforeMs,
    notAfterMs: entry.notAfterMs,
    rotationDueAtMs: entry.rotationDueAtMs,
    spkRef: entry.spkRef,
  };
}

function publicOpkView(entry: OpkEntry) {
  return {
    opkId: entry.opkId,
    opkPublicBase64: entry.opkPublicBase64,
    opkRef: entry.opkRef,
  };
}

function parsePosture(raw: unknown): "standard" | "elevated" {
  if (raw === undefined || raw === "standard") return "standard";
  if (raw === "elevated") return "elevated";
  throw new Error("EC_INVALID_REQUEST");
}

function signSpkEntry(spkId: number, pair: Pair, nowMs: number, posture: "standard" | "elevated"): SpkEntry {
  if (!device.identitySeed || !device.deviceId) throw new Error("EC_WORKER_KEYREF_INVALIDATED");
  const rotationIntervalMs = posture === "elevated" ? SPK_ROTATION_ELEVATED_MS : SPK_ROTATION_STANDARD_MS;
  const maxValidityMs = rotationIntervalMs + SPK_GRACE_MS;
  const flooredNow = Math.floor(nowMs);
  const notBeforeMs = Math.max(0, flooredNow - 1_000);
  const notAfterMs = notBeforeMs + maxValidityMs;
  const rotationDueAtMs = notBeforeMs + rotationIntervalMs;
  const descriptor = concat(
    u16(12),
    encoder.encode("ECCP-SPK-v1"),
    utf8(device.deviceId),
    u32(spkId),
    u64(notBeforeMs),
    u64(notAfterMs),
    pair.publicKey,
  );
  const signature = ed25519.sign(descriptor, device.identitySeed);
  return {
    spkId,
    pair,
    spkPublicBase64: b64(pair.publicKey),
    spkSignatureBase64: b64(signature),
    notBeforeMs,
    notAfterMs,
    rotationDueAtMs,
    spkRef: nextOpaqueHandle("spk", spkId),
  };
}

function createOpkEntry(opkId: number): OpkEntry {
  const pair = randomPair();
  return {
    opkId,
    pair,
    opkPublicBase64: b64(pair.publicKey),
    opkRef: nextOpaqueHandle("opk", opkId),
  };
}

async function createDeviceInMemory(payload: Record<string, unknown>) {
  device.deviceId = String(payload.deviceId); device.accountId = String(payload.accountId);
  device.identitySeed = ed25519.utils.randomSecretKey(); device.identityPublic = ed25519.getPublicKey(device.identitySeed);
  device.spk = randomPair(); device.opk = randomPair();
  const now = Date.now();
  const notBeforeMs = now - 1_000;
  const descriptor = concat(u16(12), encoder.encode("ECCP-SPK-v1"), utf8(device.deviceId), u32(device.spkId), u64(notBeforeMs), u64(now + 7 * 24 * 60 * 60 * 1_000), device.spk.publicKey);
  const signature = ed25519.sign(descriptor, device.identitySeed);
  prekeyPool.spkPool.clear();
  prekeyPool.opkPool.clear();
  prekeyPool.allocatedOpkIds.clear();
  prekeyPool.identityRef = nextOpaqueHandle("ik");
  const spkEntry: SpkEntry = {
    spkId: device.spkId,
    pair: device.spk,
    spkPublicBase64: b64(device.spk.publicKey),
    spkSignatureBase64: b64(signature),
    notBeforeMs,
    notAfterMs: now + 7 * 24 * 60 * 60 * 1_000,
    rotationDueAtMs: notBeforeMs + SPK_ROTATION_STANDARD_MS,
    spkRef: nextOpaqueHandle("spk", device.spkId),
  };
  const opkEntry: OpkEntry = {
    opkId: device.opkId,
    pair: device.opk,
    opkPublicBase64: b64(device.opk.publicKey),
    opkRef: nextOpaqueHandle("opk", device.opkId),
  };
  prekeyPool.spkPool.set(device.spkId, spkEntry);
  prekeyPool.opkPool.set(device.opkId, opkEntry);
  prekeyPool.allocatedOpkIds.add(device.opkId);
  prekeyPool.currentSpk = spkEntry;
  prekeyPool.pendingSpk = null;
  prekeyPool.pendingOpkBatch = [];
  prekeyPool.nextSpkId = device.spkId + 1;
  prekeyPool.nextOpkId = device.opkId + 1;
  prekeyPool.initialized = true;
  return { identityPublicBase64: b64(device.identityPublic), spkPublicBase64: b64(device.spk.publicKey), spkSignatureBase64: b64(signature), spkId: device.spkId, notBeforeMs, notAfterMs: now + 7 * 24 * 60 * 60 * 1_000, opkBatch: [{ opkId: device.opkId, opkPublicBase64: b64(device.opk.publicKey) }], deviceId: device.deviceId };
}

async function provisionPreKeysInMemory(payload: Record<string, unknown>) {
  const deviceId = typeof payload.deviceId === "string" ? payload.deviceId : "";
  const accountId = typeof payload.accountId === "string" ? payload.accountId : "";
  const nowMs = payload.nowMs === undefined ? Date.now() : Number(payload.nowMs);
  const initialOpkCount = payload.initialOpkCount === undefined ? MAX_OPK_BATCH : Number(payload.initialOpkCount);
  const posture = parsePosture(payload.securityPosture);
  if (
    !deviceId ||
    !accountId ||
    !Number.isFinite(nowMs) ||
    nowMs < 0 ||
    !Number.isInteger(initialOpkCount) ||
    initialOpkCount < 0 ||
    initialOpkCount > MAX_OPK_BATCH
  ) {
    throw new Error("EC_INVALID_REQUEST");
  }

  device.deviceId = deviceId;
  device.accountId = accountId;
  device.identitySeed = ed25519.utils.randomSecretKey();
  device.identityPublic = ed25519.getPublicKey(device.identitySeed);

  prekeyPool.spkPool.clear();
  prekeyPool.opkPool.clear();
  prekeyPool.allocatedOpkIds.clear();
  prekeyPool.identityRef = nextOpaqueHandle("ik");

  const spkId = 1;
  const spkPair = randomPair();
  const spkEntry = signSpkEntry(spkId, spkPair, nowMs, posture);
  prekeyPool.spkPool.set(spkId, spkEntry);
  prekeyPool.nextSpkId = 2;
  prekeyPool.currentSpk = null;
  prekeyPool.pendingSpk = spkEntry;
  device.spk = spkPair;
  device.spkId = spkId;

  const stagedOpks: OpkEntry[] = [];
  for (let opkId = 1; opkId <= initialOpkCount; opkId += 1) {
    const entry = createOpkEntry(opkId);
    prekeyPool.opkPool.set(opkId, entry);
    prekeyPool.allocatedOpkIds.add(opkId);
    stagedOpks.push(entry);
  }
  prekeyPool.nextOpkId = initialOpkCount + 1;
  prekeyPool.pendingOpkBatch = stagedOpks;
  if (stagedOpks.length > 0) {
    device.opk = stagedOpks[0].pair;
    device.opkId = stagedOpks[0].opkId;
  }
  prekeyPool.initialized = true;

  return {
    deviceId: device.deviceId,
    identityPublicBase64: b64(device.identityPublic),
    identityRef: prekeyPool.identityRef,
    ...publicSpkView(spkEntry),
    opkBatch: stagedOpks.map(publicOpkView),
  };
}

async function getPreKeyPublicState() {
  return {
    initialized: prekeyPool.initialized,
    deviceId: device.deviceId,
    identityPublicBase64: device.identityPublic ? b64(device.identityPublic) : null,
    identityRef: prekeyPool.identityRef || null,
    currentSpk: prekeyPool.currentSpk ? publicSpkView(prekeyPool.currentSpk) : null,
    pendingSpk: prekeyPool.pendingSpk ? publicSpkView(prekeyPool.pendingSpk) : null,
    pendingOpkCount: prekeyPool.pendingOpkBatch.length,
    allocatedOpkCount: prekeyPool.allocatedOpkIds.size,
  };
}

async function prepareOpkReplenishment(payload: Record<string, unknown>) {
  if (!prekeyPool.initialized || !device.identitySeed) {
    throw new Error("EC_WORKER_KEYREF_INVALIDATED");
  }
  const neededCount = Number(payload.neededCount);
  if (!Number.isInteger(neededCount) || neededCount < 0 || neededCount > MAX_OPK_BATCH) {
    throw new Error("EC_INVALID_REQUEST");
  }

  if (payload.explicitOpkIds !== undefined) {
    if (!Array.isArray(payload.explicitOpkIds) || payload.explicitOpkIds.length !== neededCount) {
      throw new Error("EC_INVALID_REQUEST");
    }
    const seen = new Set<number>();
    const validatedIds: number[] = [];
    for (const rawId of payload.explicitOpkIds) {
      const id = Number(rawId);
      if (!Number.isInteger(id) || id < 0 || id > MAX_ASSIGNABLE_OPK_ID || seen.has(id) || prekeyPool.allocatedOpkIds.has(id)) {
        throw new Error("EC_INVALID_REQUEST");
      }
      seen.add(id);
      validatedIds.push(id);
    }
    const created: OpkEntry[] = [];
    for (const id of validatedIds) {
      const entry = createOpkEntry(id);
      prekeyPool.opkPool.set(id, entry);
      prekeyPool.allocatedOpkIds.add(id);
      prekeyPool.pendingOpkBatch.push(entry);
      if (id >= prekeyPool.nextOpkId) {
        prekeyPool.nextOpkId = id + 1;
      }
      created.push(entry);
    }
    return { opkBatch: created.map(publicOpkView) };
  }

  if (neededCount === 0) {
    return { opkBatch: [] };
  }

  while (prekeyPool.pendingOpkBatch.length < neededCount) {
    let candidateId = prekeyPool.nextOpkId;
    while (prekeyPool.allocatedOpkIds.has(candidateId)) {
      candidateId += 1;
    }
    if (candidateId > MAX_ASSIGNABLE_OPK_ID) {
      throw new Error("EC_INVALID_REQUEST");
    }
    prekeyPool.nextOpkId = candidateId + 1;
    const entry = createOpkEntry(candidateId);
    prekeyPool.opkPool.set(candidateId, entry);
    prekeyPool.allocatedOpkIds.add(candidateId);
    prekeyPool.pendingOpkBatch.push(entry);
  }

  return {
    opkBatch: prekeyPool.pendingOpkBatch.slice(0, neededCount).map(publicOpkView),
  };
}

async function prepareSpkRotation(payload: Record<string, unknown>) {
  if (!prekeyPool.initialized || !device.identitySeed) {
    throw new Error("EC_WORKER_KEYREF_INVALIDATED");
  }
  const nowMs = payload.nowMs === undefined ? Date.now() : Number(payload.nowMs);
  const posture = parsePosture(payload.securityPosture);
  if (!Number.isFinite(nowMs) || nowMs < 0) {
    throw new Error("EC_INVALID_REQUEST");
  }

  if (payload.explicitSpkId !== undefined) {
    const explicitSpkId = Number(payload.explicitSpkId);
    if (
      !Number.isInteger(explicitSpkId) ||
      explicitSpkId < 0 ||
      explicitSpkId > MAX_UINT32 ||
      prekeyPool.spkPool.has(explicitSpkId)
    ) {
      throw new Error("EC_INVALID_REQUEST");
    }
    const spkEntry = signSpkEntry(explicitSpkId, randomPair(), nowMs, posture);
    prekeyPool.spkPool.set(explicitSpkId, spkEntry);
    prekeyPool.pendingSpk = spkEntry;
    if (explicitSpkId >= prekeyPool.nextSpkId) {
      prekeyPool.nextSpkId = explicitSpkId + 1;
    }
    return publicSpkView(spkEntry);
  }

  if (
    prekeyPool.pendingSpk !== null &&
    nowMs >= prekeyPool.pendingSpk.notBeforeMs &&
    nowMs < prekeyPool.pendingSpk.rotationDueAtMs &&
    nowMs <= prekeyPool.pendingSpk.notAfterMs
  ) {
    return publicSpkView(prekeyPool.pendingSpk);
  }

  let spkId = prekeyPool.nextSpkId;
  while (prekeyPool.spkPool.has(spkId)) {
    spkId += 1;
  }
  if (spkId > MAX_UINT32) {
    throw new Error("EC_INVALID_REQUEST");
  }
  prekeyPool.nextSpkId = spkId + 1;
  const spkEntry = signSpkEntry(spkId, randomPair(), nowMs, posture);
  prekeyPool.spkPool.set(spkId, spkEntry);
  prekeyPool.pendingSpk = spkEntry;
  return publicSpkView(spkEntry);
}

async function commitPreKeyUpload(payload: Record<string, unknown>) {
  if (!prekeyPool.initialized) {
    throw new Error("EC_WORKER_KEYREF_INVALIDATED");
  }
  if (typeof payload.spkId === "number" && prekeyPool.spkPool.has(payload.spkId)) {
    const spkEntry = prekeyPool.spkPool.get(payload.spkId)!;
    prekeyPool.currentSpk = spkEntry;
    device.spk = spkEntry.pair;
    device.spkId = spkEntry.spkId;
    if (prekeyPool.pendingSpk?.spkId === payload.spkId) {
      prekeyPool.pendingSpk = null;
    }
  }
  if (Array.isArray(payload.opkIds) && payload.opkIds.length > 0) {
    const committedSet = new Set(payload.opkIds.map((raw) => Number(raw)));
    prekeyPool.pendingOpkBatch = prekeyPool.pendingOpkBatch.filter((entry) => !committedSet.has(entry.opkId));
  }
  return {
    committed: true,
    currentSpkId: prekeyPool.currentSpk?.spkId ?? null,
    pendingOpkCount: prekeyPool.pendingOpkBatch.length,
  };
}

function ensureDevice(): void { if (!device.identitySeed || !device.identityPublic || !device.spk) throw new Error("EC_WORKER_KEYREF_INVALIDATED"); }

async function initiate(payload: Record<string, unknown>) {
  ensureDevice();
  const dpsId = unb64(String(payload.dpsIdBase64)); const responder = payload.responderBundle as Record<string, string | number | null>;
  const responderIdentity = unb64(String(responder.identity_key)); const responderSpk = unb64(String(responder.spk_public)); const responderOpk = responder.opk_public ? unb64(String(responder.opk_public)) : null;
  const ephemeral = randomPair(); const ratchet = randomPair();
  const identityX = ed25519.utils.toMontgomerySecret(device.identitySeed!); const responderIdentityX = ed25519.utils.toMontgomery(responderIdentity);
  const outputs = [shared(identityX, responderSpk), shared(ephemeral.privateKey, responderIdentityX), shared(ephemeral.privateKey, responderSpk)]; if (responderOpk) outputs.push(shared(ephemeral.privateKey, responderOpk));
  const root = deriveRoot(outputs); const rootTransition = hkdf32(shared(ratchet.privateKey, responderSpk), root, rootInfo, 64);
  const adX3dh = buildAd({ conversationId: String(payload.conversationId), dpsId, initiatorIdentityPublic: device.identityPublic!, responderIdentityPublic: responderIdentity, initiatorDeviceId: device.deviceId, responderDeviceId: String(payload.responderDeviceId) });
  session = { dpsId, conversationId: String(payload.conversationId), adX3dh, localDeviceId: device.deviceId, remoteDeviceId: String(payload.responderDeviceId), remoteAccountId: String(payload.responderAccountId), localAccountId: device.accountId, rootKey: rootTransition.slice(0, 32), dhs: ratchet, dhr: responderSpk.slice(), cks: rootTransition.slice(32), ckr: null, ns: 0, nr: 0, pn: 0, skipped: new Map() };
  return { protocolVersion: 2, dpsIdBase64: b64(dpsId), initiatorIdentityPublicBase64: b64(device.identityPublic!), initiatorEphemeralPublicBase64: b64(ephemeral.publicKey), initiatorRatchetPublicBase64: b64(ratchet.publicKey), responderIdentityPublicBase64: b64(responderIdentity), responderSpkPublicBase64: b64(responderSpk), responderOpkPublicBase64: responderOpk ? b64(responderOpk) : null, adX3dhBase64: b64(adX3dh), rootKeyFingerprint: fingerprint(root), sendChainKeyFingerprint: fingerprint(session.cks!) };
}

async function respond(payload: Record<string, unknown>) {
  ensureDevice();
  const initial = payload.initial as Record<string, unknown>;
  const dpsId = unb64(String(initial.dpsIdBase64));
  const initiatorIdentity = unb64(String(initial.initiatorIdentityPublicBase64));
  const initiatorEphemeral = unb64(String(initial.initiatorEphemeralPublicBase64));
  const initiatorRatchet = unb64(String(initial.initiatorRatchetPublicBase64));

  const spkPair =
    typeof initial.spkId === "number" && prekeyPool.spkPool.has(initial.spkId)
      ? prekeyPool.spkPool.get(initial.spkId)!.pair
      : device.spk;
  if (!spkPair) throw new Error("EC_WORKER_KEYREF_INVALIDATED");

  let opkPair: Pair | null = null;
  if (initial.opkId === null) {
    opkPair = null;
  } else if (typeof initial.opkId === "number" && prekeyPool.opkPool.has(initial.opkId)) {
    opkPair = prekeyPool.opkPool.get(initial.opkId)!.pair;
  } else {
    opkPair = device.opk;
  }
  if (initial.opkId !== null && !opkPair) throw new Error("EC_WORKER_KEYREF_INVALIDATED");

  const identityX = ed25519.utils.toMontgomerySecret(device.identitySeed!);
  const initiatorIdentityX = ed25519.utils.toMontgomery(initiatorIdentity);
  const outputs = [
    shared(spkPair.privateKey, initiatorIdentityX),
    shared(identityX, initiatorEphemeral),
    shared(spkPair.privateKey, initiatorEphemeral),
  ];
  if (opkPair) {
    outputs.push(shared(opkPair.privateKey, initiatorEphemeral));
  }
  const root = deriveRoot(outputs);
  const receive = hkdf32(shared(spkPair.privateKey, initiatorRatchet), root, rootInfo, 64);
  const nextDhs = randomPair();
  const sending = hkdf32(shared(nextDhs.privateKey, initiatorRatchet), receive.slice(0, 32), rootInfo, 64);
  session = { dpsId, conversationId: String(payload.conversationId), adX3dh: unb64(String(initial.adX3dhBase64)), localDeviceId: device.deviceId, remoteDeviceId: String(payload.initiatorDeviceId), remoteAccountId: String(payload.initiatorAccountId), localAccountId: device.accountId, rootKey: sending.slice(0, 32), dhs: nextDhs, dhr: initiatorRatchet.slice(), cks: sending.slice(32), ckr: receive.slice(32), ns: 0, nr: 0, pn: 0, skipped: new Map() };
  return { ready: true, rootKeyFingerprint: fingerprint(root), receiveChainKeyFingerprint: fingerprint(session.ckr!), ratchetPublicBase64: b64(nextDhs.publicKey) };
}

async function encrypt(payload: Record<string, unknown>) {
  if (!session?.cks) throw new Error("EC_RATCHET_KEYREF_OPERATION_FORBIDDEN"); const header = ratchetHeader(session); const context = encodeMessageContext({ conversationId: session.conversationId, dpsId: session.dpsId, senderDeviceId: session.localDeviceId, targetDeviceId: session.remoteDeviceId, messageId: String(payload.messageId) }); const inputs = messageAeadInputs(session, header, context, session.cks); const combined = await aeadEncrypt(inputs.key, inputs.iv, inputs.aad, encoder.encode(String(payload.plaintext))); const ciphertext = combined.slice(0, -16); const tag = combined.slice(-16); session.cks = inputs.next; session.ns += 1; return { header: b64(header), ciphertext: b64(ciphertext), tag: b64(tag), messageId: String(payload.messageId) };
}

// Decryption result crossing the Worker → main-thread boundary.
//
// It carries the authority `message_id` and the plaintext, and nothing else.
// It deliberately no longer carries a delivery state (the Worker has no
// authority over delivery) nor an author label (the main thread owns the
// contract's `authorship`, and the inbox route already establishes it). No key
// material, keyRef, ratchet header or chain-key state is exposed, so the
// boundary surface is strictly narrower than before this change.
type DecryptedMessage = { id: string; plaintext: string };

async function decryptOne(stored: Record<string, string>): Promise<DecryptedMessage> {
  if (!session?.ckr) throw new Error("EC_RATCHET_KEYREF_OPERATION_FORBIDDEN"); const envelope = concat(unb64(stored.header), unb64(stored.ciphertext), unb64(stored.tag)); const parsed = parseEnvelope(envelope); const headerDh = parsed.header.slice(1, 33); const headerN = new DataView(parsed.header.buffer, parsed.header.byteOffset, parsed.header.byteLength).getUint32(37); if (!headerDh.every((byte, index) => byte === session!.dhr[index])) await advance(session!, headerDh); const context = encodeMessageContext({ conversationId: session.conversationId, dpsId: session.dpsId, senderDeviceId: stored.sender_device_id, targetDeviceId: session.localDeviceId, messageId: stored.message_id }); const inputs = messageAeadInputs(session, parsed.header, context, session.ckr);
  // WebCrypto reports AEAD tag mismatch as a bare OperationError. Architecture
  // L8258 names this condition EC_RATCHET_AEAD_AUTH_FAILED, and requires the
  // provisional state to be discarded without advancing counters — so the
  // chain key is only committed on the success path below.
  let plaintext: Uint8Array;
  try {
    plaintext = await aeadDecrypt(inputs.key, inputs.iv, inputs.aad, concat(parsed.ciphertext, parsed.tag));
  } catch (error) {
    throw error instanceof Error && /^EC_[A-Z0-9_]+$/u.test(error.message) ? error : new Error("EC_RATCHET_AEAD_AUTH_FAILED");
  }
  session.ckr = inputs.next; session.nr = Math.max(session.nr, headerN + 1); return { id: stored.message_id, plaintext: decoder.decode(plaintext) };
}

// ── PREVIEW — ALPHA-1-B03B-CLIENT-DPS-20261031：多設備 DPS 會話表 ─────────────────────────────
// ECCP :6872-6887（dps_id）、:13770-13784（每目標設備獨立 X3DH／DR）。沿用上方既有 X3DH／DR 衍生、
// 41 位元組 ratchet header 與 AEAD 版面，不新增任何位元組格式。根鍵、鏈鍵、ratchet 私鑰只存在本 Worker；
// 回傳主執行緒者僅限 dps_id、X3DH 公開欄位、密文三元組與解密後明文。未簽發；無 secure 宣稱。
const dpsSessions = new Map<string, Session>();
const dpsLocks = new Map<string, Promise<void>>();

function compareBytes(left: Uint8Array, right: Uint8Array): number {
  const length = Math.min(left.length, right.length);
  for (let index = 0; index < length; index += 1) if (left[index] !== right[index]) return left[index] - right[index];
  return left.length - right.length;
}
function computeDpsIdBytes(conversationId: string, deviceA: string, deviceB: string): Uint8Array {
  const a = encoder.encode(deviceA); const b = encoder.encode(deviceB);
  const [low, high] = compareBytes(a, b) <= 0 ? [a, b] : [b, a];
  return sha256(concat(encoder.encode(conversationId), new Uint8Array([0]), low, new Uint8Array([0]), high));
}
/** 同一 DPS 的操作串行化：既有 encrypt 於 await AEAD 後才提交鏈鍵，並發呼叫會重用同一訊息金鑰。 */
async function withDpsLock<T>(key: string, operation: () => Promise<T>): Promise<T> {
  const previous = dpsLocks.get(key) ?? Promise.resolve();
  let release!: () => void;
  const current = new Promise<void>((resolve) => { release = resolve; });
  const tail = previous.then(() => current);
  dpsLocks.set(key, tail);
  await previous;
  try { return await operation(); } finally { release(); if (dpsLocks.get(key) === tail) dpsLocks.delete(key); }
}
function requireText(value: unknown): string { if (typeof value !== "string" || value.length === 0) throw new Error("EC_X3DH_METADATA_MISSING"); return value; }
function requireBytes(value: unknown, length: number): Uint8Array {
  let bytes: Uint8Array;
  try { bytes = unb64(requireText(value)); } catch (error) { if (error instanceof Error && error.message.startsWith("EC_")) throw error; throw new Error("EC_X3DH_METADATA_MISMATCH"); }
  if (bytes.length !== length) throw new Error("EC_X3DH_METADATA_MISMATCH");
  return bytes;
}
function requireUint(value: unknown, max: number): number {
  const parsed = typeof value === "string" && /^(0|[1-9][0-9]*)$/u.test(value) ? Number(value) : value;
  if (typeof parsed !== "number" || !Number.isSafeInteger(parsed) || parsed < 0 || parsed > max) throw new Error("EC_X3DH_METADATA_MISMATCH");
  return parsed;
}

/**
 * 以既有 SPK descriptor 版面（signSpkEntry，:178-186）於 Worker 內驗證對方 SPK 簽章（ECCP :8276、:13363），
 * 再以呼叫端注入的目前時間檢查有效期間（PREVIEW B-03d-1；:13336-13338 拒絕超過 not_after_ms 的 descriptor）。
 * 端點含：not_before_ms ≤ now ≤ not_after_ms（與伺服器 evaluateSignedPreKeyRetention 的 now > not_after 才過期一致）。
 * 規格未登記 SPK 時效專用碼：過期與尚未生效皆取最接近之 EC_X3DH_METADATA_MISMATCH（建議新增碼已登記於 BACKLOG）。
 */
function verifyResponderBundle(bundle: Record<string, unknown>, responderDeviceId: string, nowMs: number) {
  if (Number(bundle.descriptor_version) !== 1 || bundle.device_id !== responderDeviceId) throw new Error("EC_X3DH_METADATA_MISMATCH");
  const identity = requireBytes(bundle.identity_key, 32);
  const spkPublic = requireBytes(bundle.spk_public, 32);
  const signature = requireBytes(bundle.spk_signature, 64);
  const spkId = requireUint(bundle.spk_id, MAX_UINT32);
  const notBeforeMs = requireUint(bundle.not_before_ms, Number.MAX_SAFE_INTEGER);
  const notAfterMs = requireUint(bundle.not_after_ms, Number.MAX_SAFE_INTEGER);
  if (notAfterMs <= notBeforeMs) throw new Error("EC_X3DH_METADATA_MISMATCH");
  const descriptor = concat(u16(12), encoder.encode("ECCP-SPK-v1"), utf8(responderDeviceId), u32(spkId), u64(notBeforeMs), u64(notAfterMs), spkPublic);
  let valid = false;
  try { valid = ed25519.verify(signature, descriptor, identity); } catch { valid = false; }
  if (!valid) throw new Error("EC_X3DH_SPK_SIGNATURE_INVALID");
  if (nowMs < notBeforeMs || nowMs > notAfterMs) throw new Error("EC_X3DH_METADATA_MISMATCH");
  const opkId = bundle.opk_id === null || bundle.opk_id === undefined ? null : requireUint(bundle.opk_id, MAX_UINT32);
  const opkPublic = opkId === null ? null : requireBytes(bundle.opk_public, 32);
  return { identity, spkPublic, spkId, opkId, opkPublic };
}

async function dpsHas(payload: Record<string, unknown>) {
  return { exists: dpsSessions.has(requireText(payload.dpsIdBase64)) };
}

// ── PREVIEW — ALPHA-1-B03C-HANDSHAKE-TRANSPORT-20261102：initial_message_v2 容器 ───────────────────────
// ECCP :13534-13587（Clause-ID ECCP-74-R67-X3DH-CONTAINER-001）、:13606-13636（metadata 綁定、handshake_id、
// 接受紀錄）、:13447-13461（發起端 attempt）。容器與 handshake_id 在本 Worker 組裝／驗證；EK 私鑰用後歸零。
const INITIAL_MESSAGE_VERSION = 0x02;
const INITIAL_MESSAGE_PREFIX_BYTES = 170;
const INITIAL_MESSAGE_MIN_BYTES = 186;
const NO_OPK_WIRE_ID = 0xffffffff;
const attemptDomain = encoder.encode("ECCP-X3DH-ATTEMPT-v1");
type AttemptState = "prepared" | "enqueued" | "accepted" | "superseded" | "terminal_failed";
/** PREVIEW GAP-02：已套用之對端簽章回執決定（只用於 duplicate／stale 判斷，不含任何秘密）。 */
type AttemptDecision = { outcome: "accepted" | "rejected"; errcode: string | null };
/**
 * candidate：prepared／enqueued 期間的密封候選會話；只在驗簽通過且三元組相符的對端接受回執套用後才進 dpsSessions
 * （PREVIEW GAP-02，:13641-13642）。trustedIk：dps-initiate 時呼叫端提供之帶外可信對端 IK（GAP-01），回執驗簽唯一依據。
 */
type InitiatorAttempt = {
  generation: Uint8Array; state: AttemptState; handshakeId: Uint8Array | null; container: Uint8Array | null; candidate: Session | null;
  trustedIk?: Uint8Array | null; responderDeviceId?: string | null; conversationId?: string | null; decision?: AttemptDecision | null;
  messageId?: string;
  messagePlaintext?: string;
};
/** :13434-13469：next_handshake_generation 自 1 起，每個新 attempt 原子遞增；reserved 為已配置、尚未建立容器的 generation。 */
type AttemptLedger = { next: bigint; reserved: bigint | null; attempts: InitiatorAttempt[] };
type AcceptanceReceipt = { generation: Uint8Array; handshakeId: Uint8Array; bundleId: Uint8Array; acceptedAtMs: number };
/** 發起端每 DPS 一份 attempt 帳；回應端每 DPS 一筆接受紀錄（:13408-13416 語意）。storage-unlock 後於持久模式落盤（PREVIEW N-01a）。 */
const dpsAttempts = new Map<string, AttemptLedger>();
const dpsAcceptances = new Map<string, AcceptanceReceipt>();

function zeroizeSession(state: Session): void {
  state.rootKey.fill(0); state.dhs.privateKey.fill(0); state.cks?.fill(0); state.ckr?.fill(0); state.recvRoot?.fill(0);
}
function ledgerOf(key: string): AttemptLedger {
  let ledger = dpsAttempts.get(key);
  if (!ledger) { ledger = { next: 1n, reserved: null, attempts: [] }; dpsAttempts.set(key, ledger); }
  return ledger;
}
/** 把仍為 prepared 的 attempt 標為 superseded 並歸零其候選會話（:13459 與 :13455 讀法）。 */
function supersedePrepared(ledger: AttemptLedger | undefined): void {
  for (const attempt of ledger?.attempts ?? []) {
    if (attempt.state !== "prepared") continue;
    attempt.state = "superseded";
    delete attempt.messagePlaintext;
    if (attempt.candidate) zeroizeSession(attempt.candidate);
    attempt.candidate = null;
  }
}
/** (none)→prepared 的配置：原子遞增 next_handshake_generation；N 仍 prepared 時分配 N+1 → N superseded（:13458-13459）。 */
function allocateGeneration(ledger: AttemptLedger): bigint {
  if (ledger.next > 0xffffffffffffffffn) throw new Error("EC_X3DH_METADATA_MISMATCH");
  const generation = ledger.next;
  ledger.next += 1n;
  ledger.reserved = generation;
  supersedePrepared(ledger);
  return generation;
}
function findAttempt(key: string, handshakeIdBase64: string): InitiatorAttempt | undefined {
  return dpsAttempts.get(key)?.attempts.find((attempt) => attempt.handshakeId !== null && b64(attempt.handshakeId) === handshakeIdBase64);
}

function sameBytes(left: Uint8Array, right: Uint8Array): boolean {
  return left.length === right.length && left.every((byte, index) => byte === right[index]);
}
/** RFC 9562 UUIDv7 文字 → 16 位元組；版本 7、變體 10，拒 nil／max（:13561-13565）。 */
function uuidV7Bytes(value: unknown): Uint8Array {
  if (typeof value !== "string" || !/^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/u.test(value)) throw new Error("EC_X3DH_INITIAL_MESSAGE_INVALID");
  return Uint8Array.from(value.replaceAll("-", "").match(/../gu)!.map((pair) => Number.parseInt(pair, 16)));
}
function handshakeIdOf(dpsId: Uint8Array, generation: Uint8Array, container: Uint8Array): Uint8Array {
  // :13620-13627：bundle_id、EK、spk_id、opk_id 直接取自容器同一位元組（offset 1、57、89、93）。
  return sha256(concat(attemptDomain, dpsId, generation, container.slice(1, 17), container.slice(57, 89), container.slice(89, 93), container.slice(93, 97), sha256(container)));
}
/** :13568-13576 有序管線：長度 → 版本 → UUID；任何一步失敗即 EC_X3DH_INITIAL_MESSAGE_INVALID，不進 DR header 解析、DH 或 AEAD。 */
function parseInitialMessageV2(container: Uint8Array) {
  if (container.length < INITIAL_MESSAGE_MIN_BYTES) throw new Error("EC_X3DH_INITIAL_MESSAGE_INVALID");
  if (container[0] !== INITIAL_MESSAGE_VERSION) throw new Error("EC_X3DH_INITIAL_MESSAGE_INVALID");
  const bundleId = container.slice(1, 17);
  if (bundleId[6] >> 4 !== 7 || (bundleId[8] & 0xc0) !== 0x80) throw new Error("EC_X3DH_INITIAL_MESSAGE_INVALID");
  const view = new DataView(container.buffer, container.byteOffset, container.byteLength);
  return {
    bundleId,
    generation: container.slice(17, 25),
    identity: container.slice(25, 57),
    ephemeral: container.slice(57, 89),
    spkId: view.getUint32(89),
    opkId: view.getUint32(93),
    contextHash: container.slice(97, 129),
    header: container.slice(129, INITIAL_MESSAGE_PREFIX_BYTES),
    ciphertextAndTag: container.slice(INITIAL_MESSAGE_PREFIX_BYTES),
  };
}
/** ECCP-74-R10A-HANDSHAKE-GENERATION-001（:17670-17686）：最短十進位字串 1..2^64-1 → U64_BE。 */
function generationBytes(value: unknown): Uint8Array {
  if (typeof value !== "string" || !/^[1-9][0-9]{0,19}$/u.test(value) || BigInt(value) > 0xffffffffffffffffn) throw new Error("EC_X3DH_METADATA_MISMATCH");
  const output = new Uint8Array(8); let remaining = BigInt(value);
  for (let index = 7; index >= 0; index -= 1) { output[index] = Number(remaining & 0xffn); remaining >>= 8n; }
  return output;
}

/**
 * PREVIEW B-03d-1：配置新 attempt（:13474-13476 步驟 1 先配置 handshake_generation 再領 bundle）。DPS 已可用則不配置。
 */
async function dpsAllocateAttempt(payload: Record<string, unknown>) {
  ensureDevice();
  const key = b64(computeDpsIdBytes(requireText(payload.conversationId), device.deviceId, requireText(payload.responderDeviceId)));
  return withDpsLock(key, () => durableStep(key, { ledger: true }, async () => {
    if (dpsSessions.has(key)) return { dpsIdBase64: key, exists: true, handshakeGeneration: null };
    const ledger = ledgerOf(key);
    // A failed bundle request has not constructed an attempt. Resume its durable
    // reservation, including after unlock, instead of burning another generation.
    return { dpsIdBase64: key, exists: false, handshakeGeneration: (ledger.reserved ?? allocateGeneration(ledger)).toString() };
  }));
}

/**
 * 發起端（:13534-13576 步驟 1-5）：驗 SPK 簽章與時效 → X3DH（無 OPK 時 DH1-DH3，:13508、:13650-13660）→ 以初始傳送鏈加密首則明文 →
 * 組 initial_message_v2 → 計算 handshake_id。結果只是 prepared 候選，不寫入 dpsSessions；伺服器持久確認後由
 * dps-apply-acceptance-receipt 驗證接受回執後啟用。失敗（簽章、時效、全零 DH）記為 terminal_failed（:13451-13452）。DPS 已可用則不重做。
 */
async function dpsInitiate(payload: Record<string, unknown>) {
  ensureDevice();
  const conversationId = requireText(payload.conversationId);
  const responderDeviceId = requireText(payload.responderDeviceId);
  const responderAccountId = requireText(payload.responderAccountId);
  const messageId = requireText(payload.messageId);
  const plaintext = String(payload.plaintext ?? "");
  const nowMs = payload.nowMs === undefined ? Date.now() : requireUint(payload.nowMs, Number.MAX_SAFE_INTEGER);
  const requested = payload.handshakeGeneration === undefined ? null : (generationBytes(payload.handshakeGeneration), BigInt(String(payload.handshakeGeneration)));
  const dpsId = computeDpsIdBytes(conversationId, device.deviceId, responderDeviceId);
  const key = b64(dpsId);
  let authenticatedIk: string | undefined;
  if (payload.trust !== undefined) {
    authenticatedIk = (await resolveRoomIdentity({ ...payload, peerAccountId: responderAccountId, peerDeviceId: responderDeviceId })).identity_key;
  } else if (STRICT_VAULT) {
    const pin = await readDirectPin(conversationId, responderAccountId, responderDeviceId);
    if (!pin || !validRoomPin(pin, localIdentity(), { account_id: responderAccountId, device_id: responderDeviceId,
      identity_key: pin.subject_ik }, conversationId)) return bindingFailure();
    authenticatedIk = pin.subject_ik;
  }
  if (authenticatedIk !== undefined && (payload.bundle as {identity_key?: string})?.identity_key !== authenticatedIk) return bindingFailure();
  // PREVIEW N-01a：attempt 帳（含 terminal_failed 與 prepared 候選、完整容器位元組）於回傳容器前落盤（:13432-13441）。
  return withDpsLock(key, () => durableStep(key, { ledger: true, commitOnError: true }, async () => {
    if (dpsSessions.has(key)) return { dpsIdBase64: key, created: false, initial: null };
    const ledger = ledgerOf(key);
    // 呼叫端應帶 dps-allocate-attempt 配置的 generation（與領 bundle 時相同）；未帶則就地配置（相容直接呼叫）。
    if (requested !== null && ledger.reserved !== requested) throw new Error("EC_X3DH_METADATA_MISMATCH");
    const generationValue = requested ?? allocateGeneration(ledger);
    ledger.reserved = null;
    const generation = generationBytes(generationValue.toString());
    const fail = (error: unknown): never => {
      ledger.attempts.push({ generation, state: "terminal_failed", handshakeId: null, container: null, candidate: null, trustedIk: null, responderDeviceId, conversationId, decision: null });
      throw error;
    };
    const bundle = (payload.bundle ?? {}) as Record<string, unknown>;
    let responder: ReturnType<typeof verifyResponderBundle>;
    let bundleId: Uint8Array;
    let trustedIk: Uint8Array | null;
    try {
      responder = verifyResponderBundle(bundle, responderDeviceId, nowMs);
      bundleId = uuidV7Bytes(bundle.bundle_id);
      // bundle 以 null 表示無 OPK（:13481-13489）；0xffffffff 只是容器內哨兵、不可指派（MAX_ASSIGNABLE_OPK_ID），在 bundle 出現即不一致。
      if (responder.opkId === NO_OPK_WIRE_ID) throw new Error("EC_X3DH_METADATA_MISMATCH");
      trustedIk = trustedResponderIk(authenticatedIk ?? payload.trustedIdentityKey, ledger, responderDeviceId, responder.identity);
    } catch (error) {
      return fail(error);
    }
    const ephemeral = randomPair(); const ratchet = randomPair();
    const outputs: Uint8Array[] = [];
    let committed = false;
    try {
      const identityX = ed25519.utils.toMontgomerySecret(device.identitySeed!); const responderIdentityX = ed25519.utils.toMontgomery(responder.identity);
      outputs.push(x3dhShared(identityX, responder.spkPublic), x3dhShared(ephemeral.privateKey, responderIdentityX), x3dhShared(ephemeral.privateKey, responder.spkPublic));
      if (responder.opkPublic) outputs.push(x3dhShared(ephemeral.privateKey, responder.opkPublic));
      const root = deriveRoot(outputs); const rootTransition = hkdf32(x3dhShared(ratchet.privateKey, responder.spkPublic), root, rootInfo, 64);
      const adX3dh = buildAd({ conversationId, dpsId, initiatorIdentityPublic: device.identityPublic!, responderIdentityPublic: responder.identity, initiatorDeviceId: device.deviceId, responderDeviceId });
      const state: Session = { dpsId, conversationId, adX3dh, localDeviceId: device.deviceId, remoteDeviceId: responderDeviceId, remoteAccountId: responderAccountId, localAccountId: device.accountId, rootKey: rootTransition.slice(0, 32), dhs: ratchet, dhr: responder.spkPublic.slice(), cks: rootTransition.slice(32), ckr: null, ns: 0, nr: 0, pn: 0, skipped: new Map(), recvRoot: root.slice() };
      const header = ratchetHeader(state);
      const context = encodeMessageContext({ conversationId, dpsId, senderDeviceId: device.deviceId, targetDeviceId: responderDeviceId, messageId });
      const inputs = messageAeadInputs(state, header, context, state.cks!);
      const sealed = await aeadEncrypt(inputs.key, inputs.iv, inputs.aad, encoder.encode(plaintext));
      state.cks = inputs.next; state.ns = 1;
      const contextHash = sha256(encodeDpsContext({ conversationId, dpsId, initiatorDeviceId: device.deviceId, responderDeviceId }));
      const container = concat(new Uint8Array([INITIAL_MESSAGE_VERSION]), bundleId, generation, device.identityPublic!, ephemeral.publicKey, u32(responder.spkId), u32(responder.opkId ?? NO_OPK_WIRE_ID), contextHash, header, sealed);
      const handshakeId = handshakeIdOf(dpsId, generation, container);
      ledger.attempts.push({ generation, state: "prepared", handshakeId, container, candidate: state, trustedIk, responderDeviceId, conversationId, decision: null, messageId, messagePlaintext: plaintext });
      committed = true;
      return { dpsIdBase64: key, created: true, initial: { dpsIdBase64: key, handshakeGeneration: generationValue.toString(), handshakeIdBase64: b64(handshakeId), containerBase64: b64(container) } };
    } catch (error) {
      return fail(error);
    } finally {
      ephemeral.privateKey.fill(0);
      for (const output of outputs) output.fill(0);
      if (!committed) ratchet.privateKey.fill(0);
    }
  }));
}

/**
 * 伺服器持久確認（fan-out 201／冪等 200）後只把 attempt 由 prepared 推進為 enqueued（:13451、:15912）；DPS 仍不可用，
 * 密封候選保留於 attempt 帳。PREVIEW GAP-02：依規格 :13641-13642「接受確認後才啟用相符候選」，啟用改由
 * dps-apply-acceptance-receipt 在以可信對端 IK 驗簽並核對三元組後進行。superseded／terminal_failed 無外向轉移（:13463-13466）。
 */
async function dpsAttemptEnqueued(payload: Record<string, unknown>) {
  const key = requireText(payload.dpsIdBase64);
  const handshakeIdBase64 = requireText(payload.handshakeIdBase64);
  return withDpsLock(key, () => durableStep(key, { ledger: true, session: true, createGate: true }, async () => {
    const attempt = findAttempt(key, handshakeIdBase64);
    if (!attempt) throw new Error("EC_X3DH_METADATA_MISMATCH");
    if (attempt.state === "prepared") {
      attempt.state = "enqueued";
      delete attempt.messagePlaintext;
    }
    return { state: attempt.state };
  }));
}

/**
 * 未帶 handshakeIdBase64 時回報最新 attempt；帶入時回報該 attempt（PREVIEW B-03d-1）。持久模式另回完整初始訊息位元組供原樣重傳（N-01a，:13467-13469）。
 * PREVIEW GAP-02：另回兩個公開診斷欄位——hasSealedCandidate（布林）與 trustedResponderIdentityKeyBase64（公鑰）；不含任何秘密。
 */
async function dpsAttemptState(payload: Record<string, unknown>) {
  const key = requireText(payload.dpsIdBase64);
  const diagnostics = (attempt: InitiatorAttempt | undefined) => ({
    hasSealedCandidate: attempt?.candidate !== null && attempt?.candidate !== undefined,
    trustedResponderIdentityKeyBase64: attempt?.trustedIk ? b64(attempt.trustedIk) : null,
  });
  if (payload.handshakeIdBase64 === undefined) {
    const latest = dpsAttempts.get(key)?.attempts.at(-1);
    const recovery = durable.status === "ready" && latest?.container && latest.handshakeId && latest.messageId ? {
      messageId: latest.messageId, containerBase64: b64(latest.container), handshakeIdBase64: b64(latest.handshakeId),
      handshakeGeneration: generationText(latest.generation),
      ...(payload.restorePendingSend === true && latest.state === "prepared" && typeof latest.messagePlaintext === "string" ? { recoveryPlaintext: latest.messagePlaintext } : {}),
    } : {};
    return { state: latest?.state ?? null, reservedGeneration: dpsAttempts.get(key)?.reserved?.toString() ?? null, ...diagnostics(latest), ...recovery };
  }
  const attempt = findAttempt(key, requireText(payload.handshakeIdBase64));
  if (durable.status === "ready" && attempt?.container) return { state: attempt.state, containerBase64: b64(attempt.container), ...diagnostics(attempt) };
  return { state: attempt?.state ?? null, ...diagnostics(attempt) };
}

// ── PREVIEW — ALPHA-1-GAP02-GREEN-CLIENT-R3-20261123：X3DH 接受確認回執（發起端套用、回應端簽章）────────────────────
// preimage = UTF8("ECCP-X3DH-ACCEPTANCE-v1") || UTF8(RFC8785_JCS(白名單 11 欄))；無分隔、無長度前綴（RED 向量檔 preimage_encoding_rule）。
// 發起端只以 attempt 已密封落盤之帶外可信對端 IK 驗簽，完全忽略呼叫端或伺服器附帶的任何公鑰欄位。輸入驗證錯誤一律 EC_INVALID_REQUEST；
// 驗簽與狀態判斷不使用 EC 碼，回 applied 或 ignored(reason)，任何 ignored 皆零狀態變更。未簽發；無 secure 宣稱。
const X3DH_ACCEPTANCE_DOMAIN = "ECCP-X3DH-ACCEPTANCE-v1";
const ACCEPTANCE_FIELDS = ["decided_at_ms", "dps_id_32", "errcode", "handshake_generation", "handshake_id", "initial_message_hash",
  "initiator_device_id", "jti", "opaque_room_ref", "outcome", "responder_device_id"] as const;
const ACCEPTANCE_NEGATIVE: readonly string[] = ["EC_X3DH_METADATA_MISSING", "EC_X3DH_METADATA_MISMATCH", "EC_X3DH_AEAD_AUTH_FAILED",
  "EC_X3DH_DPS_ALREADY_ESTABLISHED", "EC_X3DH_INITIAL_MESSAGE_INVALID", "EC_X3DH_ALL_ZERO_DH"];
const OPAQUE_ROOM_REF_PATTERN = /^osr_[A-Za-z0-9_-]{43}$/u;
const U64_DECIMAL_PATTERN = /^[1-9][0-9]{0,19}$/u;
type AcceptanceFields = {
  decided_at_ms: number; dps_id_32: string | null; errcode: string | null; handshake_generation: string | null; handshake_id: string | null;
  initial_message_hash: string | null; initiator_device_id: string; jti: string; opaque_room_ref: string; outcome: "accepted" | "rejected"; responder_device_id: string;
};
type ParsedReceipt = { fields: AcceptanceFields; signature: Uint8Array };
type IgnoredReason = "signature_invalid" | "triple_mismatch" | "unknown_attempt" | "duplicate" | "stale";

/** H1：無填充、規範尾位元之 base64url，長度固定。 */
function canonicalB64u(value: unknown, length: number): Uint8Array | null {
  if (typeof value !== "string" || !/^[A-Za-z0-9_-]+$/u.test(value)) return null;
  let bytes: Uint8Array;
  try { bytes = unb64(value); } catch { return null; }
  return bytes.length === length && b64(bytes) === value ? bytes : null;
}
function acceptanceDeviceId(value: unknown): value is string {
  return typeof value === "string" && value.length > 0 && encoder.encode(value).length <= 255 && !LONE_SURROGATE.test(value)
    && value.normalize("NFC") === value && !value.includes("\u0000");
}
function acceptanceRoomRef(value: unknown): value is string {
  return typeof value === "string" && OPAQUE_ROOM_REF_PATTERN.test(value) && canonicalB64u(value.slice(4), 32) !== null;
}
/** 白名單 11 欄的封閉驗證（對齊 M4 x3dh-acceptance validFields 與 RED 向量 V-08／V-14）；不合即 EC_INVALID_REQUEST。 */
function validateAcceptanceFields(raw: Record<string, unknown>): AcceptanceFields {
  const invalid = () => new Error("EC_INVALID_REQUEST");
  const missing = raw.errcode === "EC_X3DH_METADATA_MISSING";
  const gen = raw.handshake_generation;
  const nullable32 = (value: unknown, allowNull: boolean) => (allowNull && value === null) || canonicalB64u(value, 32) !== null;
  if (typeof raw.decided_at_ms !== "number" || !Number.isSafeInteger(raw.decided_at_ms) || raw.decided_at_ms < 0) throw invalid();
  if (!acceptanceDeviceId(raw.responder_device_id) || !acceptanceDeviceId(raw.initiator_device_id) || raw.responder_device_id === raw.initiator_device_id) throw invalid();
  if (!(raw.outcome === "accepted" ? raw.errcode === null : raw.outcome === "rejected" && typeof raw.errcode === "string" && ACCEPTANCE_NEGATIVE.includes(raw.errcode))) throw invalid();
  if (!((missing && gen === null) || (typeof gen === "string" && U64_DECIMAL_PATTERN.test(gen) && BigInt(gen) <= 0xffffffffffffffffn))) throw invalid();
  if (!nullable32(raw.dps_id_32, missing) || !nullable32(raw.handshake_id, missing) || !nullable32(raw.initial_message_hash, true)) throw invalid();
  if (![raw.dps_id_32, gen, raw.handshake_id, raw.initial_message_hash].some((value) => value !== null)) throw invalid();
  if (canonicalB64u(raw.jti, 32) === null || !acceptanceRoomRef(raw.opaque_room_ref)) throw invalid();
  return Object.fromEntries(ACCEPTANCE_FIELDS.map((name) => [name, raw[name]])) as AcceptanceFields;
}
function acceptancePreimage(fields: AcceptanceFields): Uint8Array {
  return concat(encoder.encode(X3DH_ACCEPTANCE_DOMAIN), encoder.encode(jcsFlat(fields)));
}
/** 回執物件：恰為 11 欄＋device_signature（64 位元組規範 base64url）；JSON number 形式的 u64 拒收（H1）。 */
function parseAcceptanceReceipt(value: unknown): ParsedReceipt {
  if (!value || typeof value !== "object" || Array.isArray(value)) throw new Error("EC_INVALID_REQUEST");
  const raw = value as Record<string, unknown>;
  const keys = Object.keys(raw);
  if (keys.length !== ACCEPTANCE_FIELDS.length + 1 || !Object.hasOwn(raw, "device_signature") || !ACCEPTANCE_FIELDS.every((name) => Object.hasOwn(raw, name))) throw new Error("EC_INVALID_REQUEST");
  const signature = canonicalB64u(raw.device_signature, 64);
  if (!signature) throw new Error("EC_INVALID_REQUEST");
  return { fields: validateAcceptanceFields(raw), signature };
}
function generationText(generation: Uint8Array): string {
  let value = 0n;
  for (const byte of generation) value = (value << 8n) | BigInt(byte);
  return value.toString();
}
function attemptPending(attempt: InitiatorAttempt): boolean {
  return attempt.state === "prepared" || attempt.state === "enqueued";
}
/** dps-initiate：呼叫端帶入的帶外可信 IK 必須與 bundle 身分一致；未帶時只沿用同一 DPS 先前 attempt 已釘選且一致者，否則為 null（無法驗任何回執）。 */
function trustedResponderIk(value: unknown, ledger: AttemptLedger, responderDeviceId: string, bundleIdentity: Uint8Array): Uint8Array | null {
  if (value !== undefined) {
    const trusted = canonicalB64u(value, 32);
    if (!trusted || !sameBytes(trusted, bundleIdentity)) throw new Error("EC_DEVICE_BINDING_INVALID");
    return trusted;
  }
  const pinned = [...ledger.attempts].reverse().find((attempt) => attempt.trustedIk && attempt.responderDeviceId === responderDeviceId)?.trustedIk ?? null;
  return pinned && sameBytes(pinned, bundleIdentity) ? pinned.slice() : null;
}
/** 以 attempt 鎖定之可信 IK 驗簽；無可信 IK 一律視為簽章無效（不退回伺服器公鑰）。 */
function receiptSignatureValid(receipt: ParsedReceipt, trustedIk: Uint8Array | null | undefined): boolean {
  if (!trustedIk) return false;
  try { return ed25519.verify(receipt.signature, acceptancePreimage(receipt.fields), trustedIk); } catch { return false; }
}
/** 三元組、房參考、initial 雜湊與兩端設備的綁定核對。 */
function receiptBindingMatches(key: string, attempt: InitiatorAttempt, fields: AcceptanceFields, opaqueRoomRef: string): boolean {
  if (fields.opaque_room_ref !== opaqueRoomRef || fields.initiator_device_id !== device.deviceId) return false;
  if (attempt.conversationId && attempt.conversationId !== opaqueRoomRef && !attempt.conversationId.startsWith(`${opaqueRoomRef}@`)) return false;
  if (attempt.responderDeviceId && fields.responder_device_id !== attempt.responderDeviceId) return false;
  if (fields.dps_id_32 !== null && fields.dps_id_32 !== key) return false;
  if (fields.handshake_id !== null && (!attempt.handshakeId || fields.handshake_id !== b64(attempt.handshakeId))) return false;
  if (fields.handshake_generation !== null && fields.handshake_generation !== generationText(attempt.generation)) return false;
  if (fields.initial_message_hash !== null && (!attempt.container || fields.initial_message_hash !== b64(sha256(attempt.container)))) return false;
  return true;
}
/** METADATA_MISSING 無 dps_id 時，以 handshake_id／generation／initial 雜湊在本機尋找唯一 pending attempt；不唯一即視為未知（不編造三元組）。 */
function locateAcceptanceKey(fields: AcceptanceFields): string | null {
  if (fields.dps_id_32 !== null) return dpsAttempts.has(fields.dps_id_32) ? fields.dps_id_32 : null;
  const matches: string[] = [];
  for (const [key, ledger] of dpsAttempts) {
    for (const attempt of ledger.attempts) {
      if (!attemptPending(attempt) || !attempt.container || attempt.responderDeviceId !== fields.responder_device_id) continue;
      if (fields.handshake_id !== null && (!attempt.handshakeId || b64(attempt.handshakeId) !== fields.handshake_id)) continue;
      if (fields.handshake_generation !== null && generationText(attempt.generation) !== fields.handshake_generation) continue;
      if (fields.initial_message_hash !== null && b64(sha256(attempt.container)) !== fields.initial_message_hash) continue;
      matches.push(key);
    }
  }
  return matches.length === 1 ? matches[0] : null;
}
function findReceiptAttempt(key: string, fields: AcceptanceFields): InitiatorAttempt | undefined {
  const ledger = dpsAttempts.get(key);
  if (!ledger) return undefined;
  if (fields.handshake_id !== null) return ledger.attempts.find((attempt) => attempt.handshakeId !== null && b64(attempt.handshakeId) === fields.handshake_id);
  const pending = ledger.attempts.filter((attempt) => attemptPending(attempt) && attempt.container
    && (fields.initial_message_hash === null || b64(sha256(attempt.container)) === fields.initial_message_hash)
    && (fields.handshake_generation === null || generationText(attempt.generation) === fields.handshake_generation));
  return pending.length === 1 ? pending[0] : undefined;
}
/** 驗簽（可信 IK）→ 綁定 → 狀態。回傳 attempt 表示可套用；否則回 ignored 理由。不變更任何狀態。 */
function evaluateReceipt(key: string, receipt: ParsedReceipt, opaqueRoomRef: string): { attempt: InitiatorAttempt } | { reason: IgnoredReason } {
  const ledger = dpsAttempts.get(key);
  if (!ledger) return { reason: "unknown_attempt" };
  const attempt = findReceiptAttempt(key, receipt.fields);
  const pinned = attempt?.trustedIk ?? [...ledger.attempts].reverse().find((entry) => entry.trustedIk)?.trustedIk ?? null;
  if (!receiptSignatureValid(receipt, pinned)) return { reason: "signature_invalid" };
  if (!attempt || !receiptBindingMatches(key, attempt, receipt.fields, opaqueRoomRef)) return { reason: "triple_mismatch" };
  if (attempt.decision) return { reason: attempt.decision.outcome === receipt.fields.outcome && attempt.decision.errcode === receipt.fields.errcode ? "duplicate" : "stale" };
  // A pushed receipt can race the enqueue HTTP response. Keep prepared untouched;
  // the controller re-reads receipts after the durable enqueue acknowledgement.
  if (attempt.state !== "enqueued") return { reason: "stale" };
  if (receipt.fields.outcome === "accepted" && (dpsSessions.has(key) || !attempt.candidate)) return { reason: "stale" };
  return { attempt };
}
function retireAttempt(attempt: InitiatorAttempt, state: "superseded" | "terminal_failed"): void {
  attempt.state = state;
  delete attempt.messagePlaintext;
  if (attempt.candidate) zeroizeSession(attempt.candidate);
  attempt.candidate = null;
}
/** 啟用勝出 attempt 的密封候選，並把同 DPS 其他 pending attempt 轉 superseded 並歸零候選（:13641-13642、:13455）。 */
function activateWinner(key: string, winner: InitiatorAttempt): void {
  const ledger = dpsAttempts.get(key)!;
  if (!dpsSessions.has(key) && winner.candidate) dpsSessions.set(key, winner.candidate);
  winner.candidate = null;
  winner.state = "accepted";
  delete winner.messagePlaintext;
  winner.decision = { outcome: "accepted", errcode: null };
  for (const other of ledger.attempts) if (other !== winner && attemptPending(other)) retireAttempt(other, "superseded");
}
/** OQ-10：勝出回執須為同 DPS、他 handshake 的 accepted，且以其 attempt 可信 IK 驗簽與綁定皆通過。 */
function winningAttempt(key: string, loser: InitiatorAttempt, winning: ParsedReceipt | null, opaqueRoomRef: string): InitiatorAttempt | null {
  if (!winning || winning.fields.outcome !== "accepted" || winning.fields.dps_id_32 !== key) return null;
  const winner = findReceiptAttempt(key, winning.fields);
  if (!winner || winner === loser || !receiptSignatureValid(winning, winner.trustedIk) || !receiptBindingMatches(key, winner, winning.fields, opaqueRoomRef)) return null;
  if (winner.state === "enqueued" && winner.candidate && !dpsSessions.has(key)) return winner;
  if (winner.state === "accepted" && dpsSessions.has(key)) return winner;
  return null;
}

async function dpsApplyAcceptanceReceipt(payload: Record<string, unknown>) {
  ensureDevice();
  if (!acceptanceRoomRef(payload.opaqueRoomRef)) throw new Error("EC_INVALID_REQUEST");
  const opaqueRoomRef = payload.opaqueRoomRef;
  const receipt = parseAcceptanceReceipt(payload.receipt);
  const winning = payload.winningReceipt === undefined || payload.winningReceipt === null ? null : parseAcceptanceReceipt(payload.winningReceipt);
  // serverSuppliedIdentityKey 等任何附帶公鑰欄位刻意不讀取。
  const key = locateAcceptanceKey(receipt.fields);
  if (key === null) return { result: "ignored", reason: "unknown_attempt" as IgnoredReason };
  return withDpsLock(key, async () => {
    const verdict = evaluateReceipt(key, receipt, opaqueRoomRef);
    if ("reason" in verdict) return { result: "ignored", reason: verdict.reason };
    const attempt = verdict.attempt;
    return durableStep(key, { ledger: true, session: true, createGate: true }, async () => {
      const decision: AttemptDecision = { outcome: receipt.fields.outcome, errcode: receipt.fields.errcode };
      if (decision.outcome === "accepted") {
        activateWinner(key, attempt);
        return { result: "applied", state: attempt.state, activated: true, autoAllocatedNext: false };
      }
      if (decision.errcode === "EC_X3DH_DPS_ALREADY_ESTABLISHED") {
        const winner = winningAttempt(key, attempt, winning, opaqueRoomRef);
        if (winner) {
          activateWinner(key, winner);
          retireAttempt(attempt, "superseded");
          attempt.decision = decision;
          return { result: "applied", state: attempt.state, activated: true, recoveredWinningGeneration: generationText(winner.generation), requiresReset: false, autoAllocatedNext: false };
        }
        retireAttempt(attempt, "terminal_failed");
        attempt.decision = decision;
        return { result: "applied", state: attempt.state, zeroized: true, recoveredWinningGeneration: null, requiresReset: true, autoAllocatedNext: false };
      }
      retireAttempt(attempt, "terminal_failed");
      attempt.decision = decision;
      return { result: "applied", state: attempt.state, zeroized: true, requiresReset: true, autoAllocatedNext: false };
    });
  });
}

const SIGN_ACCEPTANCE_INPUT = ["decidedAtMs", "dpsIdBase64", "errcode", "handshakeGeneration", "handshakeIdBase64", "initialMessageHashBase64",
  "initiatorDeviceId", "opaqueRoomRef", "outcome"] as const;
/**
 * 回應端：以本設備身分私鑰在 Worker 內簽 11 欄回執（私鑰不離開 Worker）。輸入為封閉聯集：accepted（errcode=null）或六種
 * 負向碼之一；METADATA_MISSING 允許三元組為 null。jti 與 responder_device_id 由 Worker 產生／填入。
 */
function dpsSignAcceptanceReceipt(payload: Record<string, unknown>) {
  if (!device.identitySeed || !device.deviceId) throw new Error("EC_WORKER_KEYREF_INVALIDATED");
  const keys = Object.keys(payload);
  if (keys.length !== SIGN_ACCEPTANCE_INPUT.length || !SIGN_ACCEPTANCE_INPUT.every((name) => Object.hasOwn(payload, name))) throw new Error("EC_INVALID_REQUEST");
  const fields = validateAcceptanceFields({
    decided_at_ms: payload.decidedAtMs,
    dps_id_32: payload.dpsIdBase64,
    errcode: payload.errcode,
    handshake_generation: payload.handshakeGeneration,
    handshake_id: payload.handshakeIdBase64,
    initial_message_hash: payload.initialMessageHashBase64,
    initiator_device_id: payload.initiatorDeviceId,
    jti: b64(crypto.getRandomValues(new Uint8Array(32))),
    opaque_room_ref: payload.opaqueRoomRef,
    outcome: payload.outcome,
    responder_device_id: device.deviceId,
  });
  return { receipt: { ...fields, device_signature: b64(ed25519.sign(acceptancePreimage(fields), device.identitySeed)) } };
}

type ReceiptDelivery = ReturnType<typeof dpsSignAcceptanceReceipt> & { idempotencyKey: string };
const receiptDeliveries = new Map<string, ReceiptDelivery>();
/** Exact signed bytes survive lost HTTP responses and Worker restarts. The encrypted
 * outbox is written before anything is exposed for POST or delivery ACK. */
async function dpsPrepareAcceptanceReceipt(payload: Record<string, unknown>): Promise<ReceiptDelivery> {
  ensureDevice();
  const container = unb64(requireText(payload.containerBase64));
  const input = {
    decidedAtMs: Date.now(), dpsIdBase64: payload.dpsIdBase64, errcode: payload.errcode,
    handshakeGeneration: payload.handshakeGeneration, handshakeIdBase64: payload.handshakeIdBase64,
    initialMessageHashBase64: b64(sha256(container)), initiatorDeviceId: payload.initiatorDeviceId,
    opaqueRoomRef: payload.opaqueRoomRef, outcome: payload.outcome,
  };
  // Validate even when a cached entry exists. Only a committed acceptance may sign success.
  const signed = dpsSignAcceptanceReceipt(input);
  const fields = signed.receipt;
  const key = `X3DH_RECEIPT:${b64(sha256(encoder.encode(JSON.stringify([
    fields.opaque_room_ref, fields.initiator_device_id, fields.dps_id_32,
    fields.handshake_generation, fields.handshake_id, fields.initial_message_hash, fields.outcome, fields.errcode,
  ]))))}`;
  return withDpsLock(key, async () => {
    if (fields.outcome === "accepted") {
      const accepted = dpsAcceptances.get(fields.dps_id_32!);
      if (!accepted || generationText(accepted.generation) !== fields.handshake_generation
        || b64(accepted.handshakeId) !== fields.handshake_id
        || b64(handshakeIdOf(unb64(fields.dps_id_32!), accepted.generation, container)) !== fields.handshake_id)
        throw new Error("EC_X3DH_METADATA_MISMATCH");
    }
    const cached = receiptDeliveries.get(key);
    if (cached) return cached;
    if (durable.status === "ready") {
      const stored = await durable.store!.getRecord("outbox", key);
      if (stored) {
        const delivery = await durable.store!.unseal<ReceiptDelivery>("outbox", stored);
        parseAcceptanceReceipt(delivery.receipt);
        receiptDeliveries.set(key, delivery);
        return delivery;
      }
    }
    const delivery = { ...signed, idempotencyKey: newIdempotencyKeyV7() };
    if (durable.status === "ready") {
      try { await durable.store!.commit([{ store: "outbox", key, pub: { event_type: "X3DH_RECEIPT" }, secret: delivery }]); }
      catch { throw new Error("EC_RATCHET_STATE_PERSISTENCE_FAILED"); }
    }
    receiptDeliveries.set(key, delivery);
    return delivery;
  });
}

function dpsReceiptState(payload: Record<string, unknown>) {
  const room = requireText(payload.opaqueRoomRef);
  return { attempts: [...dpsAttempts].flatMap(([dpsIdBase64, ledger]) => ledger.attempts
    .filter((attempt) => attempt.conversationId === room)
    .map((attempt) => ({ dpsIdBase64, state: attempt.state, errcode: attempt.decision?.errcode ?? null }))) };
}

async function dpsWinningAcceptanceDelivery(payload: Record<string, unknown>) {
  const dpsId = requireText(payload.dpsIdBase64);
  const room = requireText(payload.opaqueRoomRef);
  const matches = (delivery: ReceiptDelivery) => delivery.receipt.outcome === "accepted"
    && delivery.receipt.dps_id_32 === dpsId && delivery.receipt.opaque_room_ref === room;
  for (const delivery of receiptDeliveries.values()) if (matches(delivery)) return { delivery };
  if (durable.status === "ready") {
    for (const record of await durable.store!.listRecords("outbox")) {
      if (record.pub.event_type !== "X3DH_RECEIPT") continue;
      const delivery = await durable.store!.unseal<ReceiptDelivery>("outbox", record);
      parseAcceptanceReceipt(delivery.receipt);
      if (matches(delivery)) { receiptDeliveries.set(record.k, delivery); return { delivery }; }
    }
  }
  return { delivery: null };
}

/**
 * 回應端（:13597-13636 步驟 6）。順序：容器前綴管線 → metadata 存在（MISSING）→ dps_id／generation／目標／
 * context hash 比對（MISMATCH）→ 接受紀錄（同 handshake_id 冪等、不同則 ALREADY_ESTABLISHED）→ SPK／OPK →
 * DH → AEAD（AEAD_AUTH_FAILED）→ handshake_id 比對（MISMATCH）→ 一次提交會話、接受紀錄並刪除 OPK。
 * 任一失敗皆不變更狀態。
 */
async function dpsAcceptInitial(payload: Record<string, unknown>) {
  ensureDevice();
  const conversationId = requireText(payload.conversationId);
  const initiatorDeviceId = requireText(payload.initiatorDeviceId);
  const initiatorAccountId = requireText(payload.initiatorAccountId);
  const messageId = requireText(payload.messageId);
  let container: Uint8Array;
  try { container = unb64(String(payload.containerBase64 ?? "")); } catch { throw new Error("EC_X3DH_INITIAL_MESSAGE_INVALID"); }
  const parsed = parseInitialMessageV2(container);
  const metadata = (payload.metadata ?? {}) as Record<string, unknown>;
  for (const field of ["dpsIdBase64", "handshakeGeneration", "handshakeIdBase64", "targetDeviceId"]) {
    if (typeof metadata[field] !== "string" || metadata[field] === "") throw new Error("EC_X3DH_METADATA_MISSING");
  }
  const dpsId = computeDpsIdBytes(conversationId, initiatorDeviceId, device.deviceId);
  const key = b64(dpsId);
  const carriedHandshakeId = requireBytes(metadata.handshakeIdBase64, 32);
  if (!sameBytes(requireBytes(metadata.dpsIdBase64, 32), dpsId)) throw new Error("EC_X3DH_METADATA_MISMATCH");
  if (!sameBytes(generationBytes(metadata.handshakeGeneration), parsed.generation)) throw new Error("EC_X3DH_METADATA_MISMATCH");
  if (metadata.targetDeviceId !== device.deviceId) throw new Error("EC_X3DH_METADATA_MISMATCH");
  if (!sameBytes(sha256(encodeDpsContext({ conversationId, dpsId, initiatorDeviceId, responderDeviceId: device.deviceId })), parsed.contextHash)) throw new Error("EC_X3DH_METADATA_MISMATCH");
  const handshakeId = handshakeIdOf(dpsId, parsed.generation, container);
  // PREVIEW MSG-1：initial 的歷史列與會話、接受紀錄同一交易落盤（commitDps 的 extra）；雜湊即容器位元組（header／tag 為 NULL）。
  const history = durable.status === "ready" ? parseHistoryInput(payload.history, conversationId, initiatorAccountId) : null;
  const extra: DurableWrite[] = [];
  // PREVIEW N-01a：會話、接受紀錄、idle gate、被取代的 attempt 與 OPK 刪除於回傳明文前同一交易落盤。
  return withDpsLock(key, () => durableStep(key, { ledger: true, session: true, acceptance: true, createGate: true, pool: true, extra }, async () => {
    const receipt = dpsAcceptances.get(key);
    if (receipt) {
      if (sameBytes(receipt.generation, parsed.generation) && sameBytes(receipt.handshakeId, handshakeId) && sameBytes(handshakeId, carriedHandshakeId)) {
        return { dpsIdBase64: key, outcome: "idempotent", handshakeGeneration: String(metadata.handshakeGeneration), handshakeIdBase64: b64(handshakeId) };
      }
      throw new Error("EC_X3DH_DPS_ALREADY_ESTABLISHED");
    }
    if (STRICT_VAULT || payload.trust !== undefined) {
      const sender = await resolveRoomIdentity({ ...payload, peerAccountId: initiatorAccountId, peerDeviceId: initiatorDeviceId });
      if (sender.identity_key !== b64(parsed.identity)) return bindingFailure();
    }
    // 本設備已以發起端身分建立同一 DPS（雙向同時發起，衝突未裁決）：不覆寫既有會話。
    if (dpsSessions.has(key)) throw new Error("EC_X3DH_DPS_ALREADY_ESTABLISHED");
    if (parsed.header[0] !== 0x01) throw new Error("EC_RATCHET_HEADER_INVALID");
    // 找不到對應 SPK／OPK 私鑰（含 OPK 已被消耗後重放）：無既有專用碼，取最接近之 EC_X3DH_METADATA_MISMATCH（建議新增已登記）。
    const spkPair = prekeyPool.spkPool.get(parsed.spkId)?.pair ?? null;
    if (!spkPair) throw new Error("EC_X3DH_METADATA_MISMATCH");
    const opkId = parsed.opkId === NO_OPK_WIRE_ID ? null : parsed.opkId;
    const opkPair = opkId === null ? null : prekeyPool.opkPool.get(opkId)?.pair ?? null;
    if (opkId !== null && !opkPair) throw new Error("EC_X3DH_METADATA_MISMATCH");
    const initiatorRatchet = parsed.header.slice(1, 33);
    const headerN = new DataView(parsed.header.buffer, parsed.header.byteOffset, parsed.header.byteLength).getUint32(37);
    const outputs: Uint8Array[] = [];
    try {
      let receive: Uint8Array; let sending: Uint8Array; let nextDhs: Pair;
      try {
        const identityX = ed25519.utils.toMontgomerySecret(device.identitySeed!);
        const initiatorIdentityX = ed25519.utils.toMontgomery(parsed.identity);
        outputs.push(x3dhShared(spkPair.privateKey, initiatorIdentityX), x3dhShared(identityX, parsed.ephemeral), x3dhShared(spkPair.privateKey, parsed.ephemeral));
        if (opkPair) outputs.push(x3dhShared(opkPair.privateKey, parsed.ephemeral));
        const root = deriveRoot(outputs);
        receive = hkdf32(x3dhShared(spkPair.privateKey, initiatorRatchet), root, rootInfo, 64);
        nextDhs = randomPair();
        sending = hkdf32(x3dhShared(nextDhs.privateKey, initiatorRatchet), receive.slice(0, 32), rootInfo, 64);
      } catch (error) {
        if (error instanceof Error && error.message === "EC_X3DH_ALL_ZERO_DH") throw error;
        // 公鑰無法轉換／使用：無法完成認證，依終局 AEAD 失敗處理（讀法已登記）。
        throw new Error("EC_X3DH_AEAD_AUTH_FAILED");
      }
      const adX3dh = buildAd({ conversationId, dpsId, initiatorIdentityPublic: parsed.identity, responderIdentityPublic: device.identityPublic!, initiatorDeviceId, responderDeviceId: device.deviceId });
      const draft: Session = { dpsId, conversationId, adX3dh, localDeviceId: device.deviceId, remoteDeviceId: initiatorDeviceId, remoteAccountId: initiatorAccountId, localAccountId: device.accountId, rootKey: sending.slice(0, 32), dhs: nextDhs, dhr: initiatorRatchet.slice(), cks: sending.slice(32), ckr: receive.slice(32), ns: 0, nr: 0, pn: 0, skipped: new Map(), recvRoot: receive.slice(0, 32) };
      const context = encodeMessageContext({ conversationId, dpsId, senderDeviceId: initiatorDeviceId, targetDeviceId: device.deviceId, messageId });
      const inputs = messageAeadInputs(draft, parsed.header, context, draft.ckr!);
      let plaintext: Uint8Array;
      try {
        plaintext = await aeadDecrypt(inputs.key, inputs.iv, inputs.aad, parsed.ciphertextAndTag);
      } catch {
        throw new Error("EC_X3DH_AEAD_AUTH_FAILED");
      }
      if (!sameBytes(handshakeId, carriedHandshakeId)) { plaintext.fill(0); throw new Error("EC_X3DH_METADATA_MISMATCH"); }
      draft.ckr = inputs.next; draft.nr = headerN + 1;
      dpsSessions.set(key, draft);
      dpsAcceptances.set(key, { generation: parsed.generation, handshakeId, bundleId: parsed.bundleId, acceptedAtMs: Date.now() });
      // PREVIEW B-03d-1：本設備對同一 DPS 尚未入列確認的發起端 attempt 已無從啟用（對方 attempt 已接受），轉 superseded 並歸零候選。
      supersedePrepared(dpsAttempts.get(key));
      // OPK 一次性：成功接受後即從 Worker 池移除其私鑰。
      if (opkId !== null) prekeyPool.opkPool.delete(opkId);
      const text = decoder.decode(plaintext);
      if (history) extra.push(historyWrite({ messageId, direction: "in", plaintext: text, conversationId, senderAccountId: initiatorAccountId, envelopeId: history.envelopeId, ciphertextHash: envelopeHash(null, payload.containerBase64, null), sequence: history.sequence, createdAtMs: history.createdAtMs }));
      return { dpsIdBase64: key, outcome: "accepted", handshakeGeneration: String(metadata.handshakeGeneration), handshakeIdBase64: b64(handshakeId), plaintext: text, ...(history ? { historyRecorded: true } : {}) };
    } finally {
      for (const output of outputs) output.fill(0);
    }
  }));
}

async function dpsEncrypt(payload: Record<string, unknown>) {
  const key = requireText(payload.dpsIdBase64);
  const messageId = requireText(payload.messageId);
  const plaintext = String(payload.plaintext ?? "");
  return withDpsLock(key, async () => {
    if (durable.status === "ready") return durableRatchetEncrypt(key, messageId, plaintext);
    const state = dpsSessions.get(key);
    if (!state?.cks) throw new Error("EC_RATCHET_KEYREF_OPERATION_FORBIDDEN");
    const header = ratchetHeader(state);
    const context = encodeMessageContext({ conversationId: state.conversationId, dpsId: state.dpsId, senderDeviceId: state.localDeviceId, targetDeviceId: state.remoteDeviceId, messageId });
    const inputs = messageAeadInputs(state, header, context, state.cks);
    const combined = await aeadEncrypt(inputs.key, inputs.iv, inputs.aad, encoder.encode(plaintext));
    state.cks = inputs.next; state.ns += 1;
    return { header: b64(header), ciphertext: b64(combined.slice(0, -16)), tag: b64(combined.slice(-16)) };
  });
}

/** PREVIEW SKIP-1：暫時狀態（:14148）。跳過金鑰 Map 另建；其餘欄位只會被重新指派、不就地改寫，故原會話位元組不變。 */
function draftOf(state: Session): Session { return { ...state, skipped: new Map(state.skipped) }; }
/** 丟棄暫時狀態時歸零其新衍生的材料（:14163-14165）；與原會話共用的位元組不動。 */
function zeroizeDraft(draft: Session, base: Session): void {
  for (const [id, entry] of draft.skipped) if (!base.skipped.has(id)) entry.messageKey.fill(0);
  if (draft.rootKey !== base.rootKey) draft.rootKey.fill(0);
  if (draft.dhs !== base.dhs) draft.dhs.privateKey.fill(0);
  if (draft.cks && draft.cks !== base.cks) draft.cks.fill(0);
  if (draft.ckr && draft.ckr !== base.ckr) draft.ckr.fill(0);
  if (draft.recvRoot && draft.recvRoot !== base.recvRoot) draft.recvRoot.fill(0);
}

/**
 * RatchetDecrypt（:14150-14166）。PREVIEW SKIP-1：(1) MKSKIPPED 命中 → 以該金鑰認證，成功才刪除、失敗不刪（:8282）；
 * (2) header.dh ≠ DHr → 前一接收鏈 SkipMessageKeys(header.pn) 後 DHRatchet；(3) SkipMessageKeys(header.n)；(4)-(6) 認證成功才提交。
 * 任一步失敗（超限 RATCHET_OUT_OF_SYNC、until<Nr、低階點 EC_RATCHET_ALL_ZERO_DH、AEAD）皆丟棄草稿，記憶體與 durable 狀態不變。
 */
async function dpsDecrypt(payload: Record<string, unknown>) {
  const key = requireText(payload.dpsIdBase64);
  const senderDeviceId = requireText(payload.senderDeviceId);
  const messageId = requireText(payload.messageId);
  return withDpsLock(key, async () => {
    const state = dpsSessions.get(key);
    if (!state) throw new Error("EC_RATCHET_KEYREF_OPERATION_FORBIDDEN");
    if (durable.status === "ready") await requireUsableGate(key);
    if (state.remoteDeviceId !== senderDeviceId) throw new Error("EC_X3DH_METADATA_MISMATCH");
    // PREVIEW MSG-1：歷史欄位於解密前驗證（對話與發送帳號須與會話一致），避免解密成功後才因格式失敗。
    const history = durable.status === "ready" ? parseHistoryInput(payload.history, state.conversationId, state.remoteAccountId) : null;
    // :13876-13877：標頭須恰為 41 位元組，在任何棘輪運算前拒絕。
    const headerBytes = unb64(String(payload.header));
    if (headerBytes.length !== 41) throw new Error("EC_RATCHET_HEADER_INVALID");
    const parsed = parseEnvelope(concat(headerBytes, unb64(String(payload.ciphertext)), unb64(String(payload.tag))));
    const view = new DataView(parsed.header.buffer, parsed.header.byteOffset, parsed.header.byteLength);
    const headerDh = parsed.header.slice(1, 33);
    const headerPn = view.getUint32(33);
    const headerN = view.getUint32(37);
    const context = encodeMessageContext({ conversationId: state.conversationId, dpsId: state.dpsId, senderDeviceId, targetDeviceId: state.localDeviceId, messageId });
    const draft = draftOf(state);
    const skippedId = skippedKeyId(headerDh, headerN);
    const consumed = draft.skipped.get(skippedId) ?? null;
    let plaintext: Uint8Array;
    try {
      let inputs: { key: Uint8Array; iv: Uint8Array; aad: Uint8Array };
      if (consumed) {
        inputs = messageKeyAeadInputs(draft, parsed.header, context, consumed.messageKey);
        draft.skipped.delete(skippedId);
      } else {
        const nowMs = Date.now();
        if (!sameBytes(headerDh, draft.dhr)) {
          skipMessageKeys(draft, headerPn, nowMs);
          await advance(draft, headerDh);
        }
        skipMessageKeys(draft, headerN, nowMs);
        if (!draft.ckr) throw new Error("EC_RATCHET_KEYREF_OPERATION_FORBIDDEN");
        const chained = messageAeadInputs(draft, parsed.header, context, draft.ckr);
        if (draft.ckr !== state.ckr) draft.ckr.fill(0);
        draft.ckr = chained.next; draft.nr = headerN + 1;
        inputs = chained;
      }
      try {
        plaintext = await aeadDecrypt(inputs.key, inputs.iv, inputs.aad, concat(parsed.ciphertext, parsed.tag));
      } catch {
        throw new Error("EC_RATCHET_AEAD_AUTH_FAILED");
      } finally {
        inputs.key.fill(0); inputs.iv.fill(0);
      }
    } catch (error) {
      zeroizeDraft(draft, state);
      throw error;
    }
    // PREVIEW N-01a：接收端新狀態落盤成功後才提交並回傳明文；失敗時維持原狀態（:14146 起的暫存副本語意）。
    // PREVIEW MSG-1：歷史列與 DPS 推進在同一個 readwrite 交易（durability strict）提交；交易 complete 才回明文。
    const text = decoder.decode(plaintext);
    plaintext.fill(0);
    if (durable.status === "ready") {
      const writes: DurableWrite[] = [sessionWrite(key, draft)];
      if (history) writes.push(historyWrite({ messageId, direction: "in", plaintext: text, conversationId: history.conversationId, senderAccountId: history.senderAccountId, envelopeId: history.envelopeId, ciphertextHash: envelopeHash(payload.header, payload.ciphertext, payload.tag), sequence: history.sequence, createdAtMs: history.createdAtMs }));
      const abortAfterPuts = TEST_HOOKS_ENABLED && durable.testFault === "abort-receive-commit";
      if (abortAfterPuts) durable.testFault = null;
      try { await durable.store!.commit(writes, { abortAfterPuts }); } catch { zeroizeDraft(draft, state); throw new Error("EC_RATCHET_STATE_PERSISTENCE_FAILED"); }
    }
    dpsSessions.set(key, draft);
    // :14191：跳過金鑰於一次成功解密後立即刪除（提交後才歸零，提交失敗時原會話仍持有）。
    consumed?.messageKey.fill(0);
    return { plaintext: text, ...(history ? { historyRecorded: true } : {}) };
  });
}

/** PREVIEW SKIP-1：§24.4 觀測欄位（:18623）；dps_id_hash 為截斷雜湊。只回計數、正式位元組與最舊年齡，不出任何金鑰。 */
async function dpsSkipStats(payload: Record<string, unknown>) {
  const key = requireText(payload.dpsIdBase64);
  return withDpsLock(key, async () => {
    const state = dpsSessions.get(key);
    if (!state) throw new Error("EC_RATCHET_KEYREF_OPERATION_FORBIDDEN");
    let oldest: number | null = null;
    for (const entry of state.skipped.values()) oldest = oldest === null ? entry.storedAtMs : Math.min(oldest, entry.storedAtMs);
    return {
      dpsIdHash: b64(sha256(concat(encoder.encode("exine-dps-diagnostic-v1"), state.dpsId)).slice(0, 8)),
      skippedKeyCount: state.skipped.size,
      skippedKeyBytes: skippedKeyBytes(state.skipped.size),
      oldestSkippedKeyAgeMs: oldest === null ? null : Math.max(0, Date.now() - oldest),
    };
  });
}

// ── PREVIEW — ALPHA-1-N01A-DURABLE-WORKER-20261102：持久化、durable gate 與重啟中毒 ─────────────────────────
// 只有 storage-unlock 成功後才進入持久模式；未解鎖時維持原記憶體行為（golden-vector 的 RNG 取用順序不變）。
// 規格：:13883-13890（DPS 欄位）、:13916-13925（原子持久化、原樣重傳）、:13990-14065（durable gate、重啟中毒）、
// :14099-14113（EC_RATCHET_STATE_PERSISTENCE_FAILED、不暴露密文）、:8015-8050（解鎖後只發新 keyRef）。
// 私密欄位名稱一律以 Priv 結尾，只出現在封裝內容。MKSKIPPED 由 SKIP-1 併入同一會話記錄（mkPriv）。未簽發；無 secure 宣稱。
type GateState = "idle" | "in_flight" | "poisoned";
type PoisonReason = "process_or_scheduler_loss" | "worker_or_keyref_loss" | "persistence_or_exposure_uncertain" | "gate_record_uncertain";
type Gate = { gate_state: GateState; owner_token_32: string | null; owner_task_id: string | null; poison_reason: PoisonReason | null; state_version: number; updated_at_ms: number };
type SendRecord = { header: string; ciphertext: string; tag: string; plaintextHash: string };
type SessionSecret = { dpsId: string; conversationId: string; adX3dh: string; localDeviceId: string; remoteDeviceId: string; remoteAccountId: string; localAccountId: string; rootKeyPriv: string; dhsPriv: string; dhsPublic: string; dhr: string; cksPriv: string | null; ckrPriv: string | null; ns: number; nr: number; pn: number; skipped?: Array<{ dh: string; n: number; mkPriv: string; storedAtMs: number }>; recvRootPriv?: string | null };
type LedgerSecret = { next: string; reserved: string | null; attempts: Array<{ generation: string; state: AttemptState; handshakeId: string | null; container: string | null; candidate: SessionSecret | null; trustedIk?: string | null; responderDeviceId?: string | null; conversationId?: string | null; decision?: AttemptDecision | null; messageId?: string; messagePlaintext?: string }> };
type AcceptanceSecret = { generation: string; handshakeId: string; bundleId: string; acceptedAtMs: number };
type PoolPublic = ReturnType<typeof poolPublic>;
type PoolSecret = ReturnType<typeof poolSecret>;
type StepParts = { ledger?: boolean; session?: boolean; acceptance?: boolean; createGate?: boolean; pool?: boolean; commitOnError?: boolean; extra?: DurableWrite[] };

const POISON_REASONS: readonly string[] = ["process_or_scheduler_loss", "worker_or_keyref_loss", "persistence_or_exposure_uncertain", "gate_record_uncertain"];
const SEAL_CHECK = "exine-durable-seal-check-v1";
/** 測試掛鉤只在 Worker 名稱以 exine-durable-test 開頭時啟用；正式介面 Worker 名稱為 exine-p04-opaque。 */
const TEST_HOOKS_ENABLED = typeof (globalThis as { name?: unknown }).name === "string" && String((globalThis as { name?: unknown }).name).startsWith("exine-durable-test");

const durable = {
  status: "locked" as "locked" | "unlock_required" | "ready",
  store: null as DurableStore | null,
  accountId: "",
  deviceId: "",
  hasIdentity: false,
  bundle: null as Record<string, unknown> | null,
  dekPublic: null as string | null,
  gates: new Map<string, Gate>(),
  sends: new Map<string, SendRecord>(),
  testFault: null as "halt-after-gate" | "abort-send-state-commit" | "abort-receive-commit" | "abort-registration-finalize" | null,
};
/** PREVIEW RECOVERY-1（R4）：只有 genesis-commit 執行期間允許正式介面 Worker 在持久模式建立設備身分。 */
const identityCreation = { allowed: false };

function safeCount(value: unknown): number {
  if (typeof value !== "number" || !Number.isSafeInteger(value) || value < 0 || value > MAX_UINT32) throw new Error("EC_EPORK_V1_AUTH_FAILED");
  return value;
}
function sessionSecret(state: Session): SessionSecret {
  return { dpsId: b64(state.dpsId), conversationId: state.conversationId, adX3dh: b64(state.adX3dh), localDeviceId: state.localDeviceId, remoteDeviceId: state.remoteDeviceId, remoteAccountId: state.remoteAccountId, localAccountId: state.localAccountId, rootKeyPriv: b64(state.rootKey), dhsPriv: b64(state.dhs.privateKey), dhsPublic: b64(state.dhs.publicKey), dhr: b64(state.dhr), cksPriv: state.cks ? b64(state.cks) : null, ckrPriv: state.ckr ? b64(state.ckr) : null, ns: state.ns, nr: state.nr, pn: state.pn, skipped: Array.from(state.skipped.values(), (entry) => ({ dh: b64(entry.dh), n: entry.n, mkPriv: b64(entry.messageKey), storedAtMs: entry.storedAtMs })), recvRootPriv: state.recvRoot ? b64(state.recvRoot) : null };
}
/** PREVIEW SKIP-1（K3）：跳過金鑰隨會話記錄同一 DSK 封裝；筆數、長度、序號或索引任一不符即視同損毀（不截斷、不略過）。SKIP-1 前的記錄無此欄位，視為空。 */
function skippedFrom(entries: SessionSecret["skipped"]): SkippedKeys {
  const skipped: SkippedKeys = new Map();
  if (entries === undefined) return skipped;
  if (!Array.isArray(entries) || entries.length > MAX_SKIP) throw new Error("EC_EPORK_V1_AUTH_FAILED");
  for (const entry of entries) {
    const dh = unb64(entry.dh); const messageKey = unb64(entry.mkPriv); const n = safeCount(entry.n);
    if (dh.length !== 32 || messageKey.length !== 32 || !Number.isSafeInteger(entry.storedAtMs) || entry.storedAtMs < 0) throw new Error("EC_EPORK_V1_AUTH_FAILED");
    const id = skippedKeyId(dh, n);
    if (skipped.has(id)) throw new Error("EC_EPORK_V1_AUTH_FAILED");
    skipped.set(id, { dh, n, messageKey, storedAtMs: entry.storedAtMs });
  }
  return skipped;
}
function sessionFrom(value: SessionSecret): Session {
  const privateKey = unb64(value.dhsPriv); const publicKey = unb64(value.dhsPublic);
  if (!sameBytes(x25519.getPublicKey(privateKey), publicKey)) throw new Error("EC_EPORK_V1_AUTH_FAILED");
  return { dpsId: unb64(value.dpsId), conversationId: value.conversationId, adX3dh: unb64(value.adX3dh), localDeviceId: value.localDeviceId, remoteDeviceId: value.remoteDeviceId, remoteAccountId: value.remoteAccountId, localAccountId: value.localAccountId, rootKey: unb64(value.rootKeyPriv), dhs: { privateKey, publicKey }, dhr: unb64(value.dhr), cks: value.cksPriv === null ? null : unb64(value.cksPriv), ckr: value.ckrPriv === null ? null : unb64(value.ckrPriv), ns: safeCount(value.ns), nr: safeCount(value.nr), pn: safeCount(value.pn), skipped: skippedFrom(value.skipped), recvRoot: recvRootFrom(value.recvRootPriv) };
}
/** PREVIEW RECOVERY-1：RECOVERY-1 前的記錄沒有此欄位（null）；長度不符視同損毀。 */
function recvRootFrom(value: unknown): Uint8Array | null {
  if (value === undefined || value === null) return null;
  const bytes = typeof value === "string" ? unb64(value) : new Uint8Array();
  if (bytes.length !== 32) throw new Error("EC_EPORK_V1_AUTH_FAILED");
  return bytes;
}
function ledgerSecret(ledger: AttemptLedger): LedgerSecret {
  return { next: ledger.next.toString(), reserved: ledger.reserved === null ? null : ledger.reserved.toString(), attempts: ledger.attempts.map((attempt) => ({ generation: b64(attempt.generation), state: attempt.state, handshakeId: attempt.handshakeId ? b64(attempt.handshakeId) : null, container: attempt.container ? b64(attempt.container) : null, candidate: attempt.candidate ? sessionSecret(attempt.candidate) : null, trustedIk: attempt.trustedIk ? b64(attempt.trustedIk) : null, responderDeviceId: attempt.responderDeviceId ?? null, conversationId: attempt.conversationId ?? null, decision: attempt.decision ?? null, ...(attempt.messageId ? { messageId: attempt.messageId } : {}), ...(attempt.state === "prepared" && typeof attempt.messagePlaintext === "string" ? { messagePlaintext: attempt.messagePlaintext } : {}) })) };
}
function ledgerFrom(value: LedgerSecret): AttemptLedger {
  return { next: BigInt(value.next), reserved: value.reserved === null ? null : BigInt(value.reserved), attempts: value.attempts.map((attempt) => {
    const trustedIk = attempt.trustedIk == null ? null : canonicalB64u(attempt.trustedIk, 32);
    if (attempt.trustedIk != null && !trustedIk) throw new Error("EC_EPORK_V1_AUTH_FAILED");
    if (attempt.responderDeviceId != null && !acceptanceDeviceId(attempt.responderDeviceId)) throw new Error("EC_EPORK_V1_AUTH_FAILED");
    if (attempt.decision && !(attempt.decision.outcome === "accepted" ? attempt.decision.errcode === null
      : attempt.decision.outcome === "rejected" && ACCEPTANCE_NEGATIVE.includes(attempt.decision.errcode ?? ""))) throw new Error("EC_EPORK_V1_AUTH_FAILED");
    return { generation: unb64(attempt.generation), state: attempt.state, handshakeId: attempt.handshakeId === null ? null : unb64(attempt.handshakeId), container: attempt.container === null ? null : unb64(attempt.container), candidate: attempt.candidate === null ? null : sessionFrom(attempt.candidate), trustedIk, responderDeviceId: attempt.responderDeviceId ?? null, conversationId: attempt.conversationId ?? null, decision: attempt.decision ?? null, ...(typeof attempt.messageId === "string" ? { messageId: attempt.messageId } : {}), ...(attempt.state === "prepared" && typeof attempt.messagePlaintext === "string" ? { messagePlaintext: attempt.messagePlaintext } : {}) };
  }) };
}
function acceptanceSecret(receipt: AcceptanceReceipt): AcceptanceSecret {
  return { generation: b64(receipt.generation), handshakeId: b64(receipt.handshakeId), bundleId: b64(receipt.bundleId), acceptedAtMs: receipt.acceptedAtMs };
}
function acceptanceFrom(value: AcceptanceSecret): AcceptanceReceipt {
  return { generation: unb64(value.generation), handshakeId: unb64(value.handshakeId), bundleId: unb64(value.bundleId), acceptedAtMs: value.acceptedAtMs };
}
function poolPublic() {
  return {
    initialized: prekeyPool.initialized,
    nextSpkId: prekeyPool.nextSpkId,
    nextOpkId: prekeyPool.nextOpkId,
    allocatedOpkIds: Array.from(prekeyPool.allocatedOpkIds),
    currentSpkId: prekeyPool.currentSpk?.spkId ?? null,
    pendingSpkId: prekeyPool.pendingSpk?.spkId ?? null,
    pendingOpkIds: prekeyPool.pendingOpkBatch.map((entry) => entry.opkId),
    legacySpkId: device.spkId,
    legacyOpkId: device.opkId,
    spk: Array.from(prekeyPool.spkPool.values(), (entry) => ({ spkId: entry.spkId, spkPublicBase64: entry.spkPublicBase64, spkSignatureBase64: entry.spkSignatureBase64, notBeforeMs: entry.notBeforeMs, notAfterMs: entry.notAfterMs, rotationDueAtMs: entry.rotationDueAtMs })),
    opk: Array.from(prekeyPool.opkPool.values(), (entry) => ({ opkId: entry.opkId, opkPublicBase64: entry.opkPublicBase64 })),
  };
}
function poolSecret() {
  return {
    spk: Array.from(prekeyPool.spkPool.values(), (entry) => ({ spkId: entry.spkId, spkPriv: b64(entry.pair.privateKey) })),
    opk: Array.from(prekeyPool.opkPool.values(), (entry) => ({ opkId: entry.opkId, opkPriv: b64(entry.pair.privateKey) })),
  };
}
/** 重建 PreKey 池：每把私鑰須推得已記錄的公鑰（已上傳公鑰與私鑰對應不變）；keyRef 一律新發（:8048-8049）。 */
function applyPool(pub: PoolPublic, secret: PoolSecret): void {
  const spkPrivate = new Map(secret.spk.map((entry) => [entry.spkId, entry.spkPriv]));
  const opkPrivate = new Map(secret.opk.map((entry) => [entry.opkId, entry.opkPriv]));
  const pairOf = (privateBase64: string | undefined, publicBase64: string): Pair => {
    if (!privateBase64) throw new Error("EC_EPORK_V1_AUTH_FAILED");
    const privateKey = unb64(privateBase64); const publicKey = unb64(publicBase64);
    if (!sameBytes(x25519.getPublicKey(privateKey), publicKey)) throw new Error("EC_EPORK_V1_AUTH_FAILED");
    return { privateKey, publicKey };
  };
  const spkEntries = pub.spk.map((entry): SpkEntry => {
    // PREVIEW：舊紀錄的輪轉時間可能晚一秒。只有 elevated 描述元採用 3 天加寬限，直接建置設備也使用一般週期。
    const validityMs = entry.notAfterMs - entry.notBeforeMs;
    const interval = validityMs === SPK_ROTATION_ELEVATED_MS + SPK_GRACE_MS ? SPK_ROTATION_ELEVATED_MS : SPK_ROTATION_STANDARD_MS;
    return {
      ...entry,
      rotationDueAtMs: entry.notBeforeMs + interval,
      pair: pairOf(spkPrivate.get(entry.spkId), entry.spkPublicBase64),
      spkRef: nextOpaqueHandle("spk", entry.spkId),
    };
  });
  const opkEntries = pub.opk.map((entry): OpkEntry => ({ ...entry, pair: pairOf(opkPrivate.get(entry.opkId), entry.opkPublicBase64), opkRef: nextOpaqueHandle("opk", entry.opkId) }));
  prekeyPool.spkPool.clear(); prekeyPool.opkPool.clear(); prekeyPool.allocatedOpkIds.clear();
  for (const entry of spkEntries) prekeyPool.spkPool.set(entry.spkId, entry);
  for (const entry of opkEntries) prekeyPool.opkPool.set(entry.opkId, entry);
  for (const id of pub.allocatedOpkIds) prekeyPool.allocatedOpkIds.add(id);
  prekeyPool.nextSpkId = pub.nextSpkId; prekeyPool.nextOpkId = pub.nextOpkId;
  prekeyPool.currentSpk = pub.currentSpkId === null ? null : prekeyPool.spkPool.get(pub.currentSpkId) ?? null;
  prekeyPool.pendingSpk = pub.pendingSpkId === null ? null : prekeyPool.spkPool.get(pub.pendingSpkId) ?? null;
  prekeyPool.pendingOpkBatch = pub.pendingOpkIds.map((id) => prekeyPool.opkPool.get(id)).filter((entry): entry is OpkEntry => entry !== undefined);
  device.spkId = pub.legacySpkId; device.opkId = pub.legacyOpkId;
  device.spk = prekeyPool.spkPool.get(device.spkId)?.pair ?? prekeyPool.currentSpk?.pair ?? null;
  device.opk = prekeyPool.opkPool.get(device.opkId)?.pair ?? null;
  prekeyPool.identityRef = nextOpaqueHandle("ik");
  prekeyPool.initialized = pub.initialized;
}
function wipeDevice(): void {
  receiptDeliveries.clear();
  transientRoomPins.clear();
  device.identitySeed?.fill(0); device.identitySeed = null; device.identityPublic = null; device.spk = null; device.opk = null;
  for (const entry of prekeyPool.spkPool.values()) entry.pair.privateKey.fill(0);
  for (const entry of prekeyPool.opkPool.values()) entry.pair.privateKey.fill(0);
  prekeyPool.spkPool.clear(); prekeyPool.opkPool.clear(); prekeyPool.allocatedOpkIds.clear();
  prekeyPool.currentSpk = null; prekeyPool.pendingSpk = null; prekeyPool.pendingOpkBatch = []; prekeyPool.initialized = false;
}
const profileWrite = (bundle = durable.bundle): DurableWrite => ({ store: "profile", key: "device", pub: { accountId: device.accountId, deviceId: device.deviceId, identityPublicBase64: b64(device.identityPublic!), bundle }, secret: { identitySeedPriv: b64(device.identitySeed!) } });
const poolWrite = (): DurableWrite => ({ store: "prekeys", key: "pool", pub: poolPublic(), secret: poolSecret() });
const sessionWrite = (key: string, state: Session): DurableWrite => ({ store: "dps", key, pub: { conversationId: state.conversationId, remoteDeviceId: state.remoteDeviceId }, secret: sessionSecret(state) });

function idleGate(stateVersion: number): Gate { return { gate_state: "idle", owner_token_32: null, owner_task_id: null, poison_reason: null, state_version: stateVersion, updated_at_ms: Date.now() }; }
function poisonedGate(previousVersion: number, reason: PoisonReason): Gate { return { gate_state: "poisoned", owner_token_32: null, owner_task_id: null, poison_reason: reason, state_version: previousVersion + 1, updated_at_ms: Date.now() }; }
/** :14022-14037 的 CHECK 條件逐項比對；不符即視為畸形。 */
function validGate(value: unknown): value is Gate {
  if (!value || typeof value !== "object") return false;
  const gate = value as Record<string, unknown>;
  if (typeof gate.state_version !== "number" || !Number.isSafeInteger(gate.state_version) || gate.state_version < 1 || typeof gate.updated_at_ms !== "number") return false;
  if (gate.gate_state === "idle") return gate.owner_token_32 === null && gate.owner_task_id === null && gate.poison_reason === null;
  if (gate.gate_state === "in_flight") return typeof gate.owner_token_32 === "string" && gate.owner_token_32.length === 43 && typeof gate.owner_task_id === "string" && gate.poison_reason === null;
  if (gate.gate_state === "poisoned") return gate.owner_token_32 === null && gate.owner_task_id === null && typeof gate.poison_reason === "string" && POISON_REASONS.includes(gate.poison_reason);
  return false;
}
function gateGuard(key: string, expected: Gate): DurableGuard {
  return { store: "gates", key, check: (current) => current !== undefined && validGate(current.pub) && current.pub.gate_state === expected.gate_state && current.pub.owner_token_32 === expected.owner_token_32 && current.pub.state_version === expected.state_version };
}
/** 規格無「DPS 已中毒」專用碼（建議新增已登記）：持久化類取 EC_RATCHET_STATE_PERSISTENCE_FAILED（:8280），程序／Worker／gate 類取 EC_WORKER_KEYREF_INVALIDATED（:8266）。 */
function poisonError(gate: Gate): Error {
  return new Error(gate.poison_reason === "persistence_or_exposure_uncertain" ? "EC_RATCHET_STATE_PERSISTENCE_FAILED" : "EC_WORKER_KEYREF_INVALIDATED");
}
async function poisonAndThrow(key: string, previous: Gate | undefined, reason: PoisonReason): Promise<never> {
  const poisoned = poisonedGate(previous?.state_version ?? 0, reason);
  const guard = previous && validGate(previous) ? gateGuard(key, previous) : undefined;
  // 落盤失敗時記憶體仍中毒；durable 端若仍為 in_flight，重啟掃描會轉 poisoned（:14055-14058）。
  await durable.store!.commit([{ store: "gates", key, pub: poisoned }], { guard }).catch(() => undefined);
  durable.gates.set(key, poisoned);
  throw poisonError(poisoned);
}
async function requireUsableGate(key: string): Promise<Gate> {
  const gate = durable.gates.get(key);
  if (gate?.gate_state === "idle") return gate;
  if (gate?.gate_state === "poisoned") throw poisonError(gate);
  // 缺 gate 或本 Worker 內殘留 in_flight：視為 gate_record_uncertain 並中毒（:14059-14061）。
  return poisonAndThrow(key, gate, "gate_record_uncertain");
}

function snapshotDps(key: string, includePool: boolean) {
  const ledger = dpsAttempts.get(key); const state = dpsSessions.get(key); const receipt = dpsAcceptances.get(key);
  return { ledger: ledger ? ledgerSecret(ledger) : null, session: state ? sessionSecret(state) : null, acceptance: receipt ? acceptanceSecret(receipt) : null, pool: includePool ? { pub: poolPublic(), secret: poolSecret() } : null };
}
function restoreDps(key: string, snapshot: ReturnType<typeof snapshotDps>): void {
  if (snapshot.ledger) dpsAttempts.set(key, ledgerFrom(snapshot.ledger)); else dpsAttempts.delete(key);
  if (snapshot.session) dpsSessions.set(key, sessionFrom(snapshot.session)); else dpsSessions.delete(key);
  if (snapshot.acceptance) dpsAcceptances.set(key, acceptanceFrom(snapshot.acceptance)); else dpsAcceptances.delete(key);
  if (snapshot.pool) applyPool(snapshot.pool.pub, snapshot.pool.secret);
}
/** 一個 DPS 操作的所有變更（attempt 帳、會話、接受紀錄、新建 idle gate、PreKey 池）於單一交易落盤；失敗則還原記憶體並回 EC_RATCHET_STATE_PERSISTENCE_FAILED。 */
async function commitDps(key: string, parts: StepParts, snapshot: ReturnType<typeof snapshotDps>): Promise<void> {
  const created: { gate: Gate | null } = { gate: null };
  try {
    await durable.store!.commit(() => {
      const writes: DurableWrite[] = [];
      const ledger = dpsAttempts.get(key); const state = dpsSessions.get(key); const receipt = dpsAcceptances.get(key);
      if (parts.ledger && ledger) writes.push({ store: "attempts", key, pub: {}, secret: ledgerSecret(ledger) });
      if (parts.session && state) writes.push(sessionWrite(key, state));
      if (parts.acceptance && receipt) writes.push({ store: "acceptances", key, pub: {}, secret: acceptanceSecret(receipt) });
      // :14040-14041：建立 DPS 時於同一交易建立其 idle gate。
      if (parts.createGate && state && !durable.gates.has(key)) { created.gate = idleGate(1); writes.push({ store: "gates", key, pub: created.gate }); }
      if (parts.pool) writes.push(poolWrite());
      // PREVIEW MSG-1：本步驟附帶的歷史列（只在 body 成功時才被填入）。
      if (parts.extra) writes.push(...parts.extra);
      return writes;
    });
  } catch {
    restoreDps(key, snapshot);
    throw new Error("EC_RATCHET_STATE_PERSISTENCE_FAILED");
  }
  if (created.gate) durable.gates.set(key, created.gate);
}
async function durableStep<T>(key: string, parts: StepParts, body: () => Promise<T>): Promise<T> {
  if (durable.status !== "ready") return body();
  const snapshot = snapshotDps(key, parts.pool === true);
  let result: T;
  try {
    result = await body();
  } catch (error) {
    if (parts.commitOnError) await commitDps(key, parts, snapshot).catch(() => undefined);
    throw error;
  }
  await commitDps(key, parts, snapshot);
  return result;
}
async function persistSession(key: string, state: Session): Promise<void> {
  if (durable.status !== "ready") return;
  try { await durable.store!.commit([sessionWrite(key, state)]); } catch { throw new Error("EC_RATCHET_STATE_PERSISTENCE_FAILED"); }
}
async function withPoolPersistence<T>(operation: () => Promise<T>): Promise<T> {
  if (durable.status !== "ready") return operation();
  const before = { pub: poolPublic(), secret: poolSecret() };
  const result = await operation();
  // 回傳公鑰（供上傳）前，對應私鑰必須已落盤。
  try { await durable.store!.commit(() => [poolWrite()]); } catch { applyPool(before.pub, before.secret); throw new Error("EC_RATCHET_STATE_PERSISTENCE_FAILED"); }
  return result;
}

/**
 * RatchetEncrypt 持久模式（:13990-14065、:14099-14113）。同一 messageId 已有 durable 重傳位元組 → 原樣回傳（含 poisoned）；
 * 否則 gate idle→in_flight（新 32 位元組 token、state_version+1）先提交 → 加密 → 單一條件交易寫入下一鏈狀態、完整重傳位元組與 idle gate。
 * 交易失敗：不回傳任何密文、歸零候選、durable 狀態不變、gate 轉 poisoned。不做同進程內部重試（規格為 MAY，取保守）。
 */
async function durableRatchetEncrypt(key: string, messageId: string, plaintext: string) {
  const sendKey = `${key}\u0000${messageId}`;
  const plaintextBytes = encoder.encode(plaintext);
  const plaintextHash = b64(sha256(plaintextBytes));
  const prior = durable.sends.get(sendKey);
  if (prior) {
    plaintextBytes.fill(0);
    if (prior.plaintextHash !== plaintextHash) throw new Error("EC_INVALID_REQUEST");
    return { header: prior.header, ciphertext: prior.ciphertext, tag: prior.tag, retransmission: true };
  }
  const state = dpsSessions.get(key);
  if (!state?.cks) { plaintextBytes.fill(0); throw new Error("EC_RATCHET_KEYREF_OPERATION_FORBIDDEN"); }
  const idle = await requireUsableGate(key);
  const owner: Gate = { gate_state: "in_flight", owner_token_32: b64(crypto.getRandomValues(new Uint8Array(32))), owner_task_id: crypto.randomUUID(), poison_reason: null, state_version: idle.state_version + 1, updated_at_ms: Date.now() };
  try {
    await durable.store!.commit([{ store: "gates", key, pub: owner }], { guard: gateGuard(key, idle) });
  } catch {
    plaintextBytes.fill(0);
    // 取得失敗：未捕獲鏈狀態、未呼叫 AES-GCM；條件寫入結果不確定，保守中毒（:14044-14046）。
    return poisonAndThrow(key, idle, "persistence_or_exposure_uncertain");
  }
  durable.gates.set(key, owner);
  if (TEST_HOOKS_ENABLED && durable.testFault === "halt-after-gate") { durable.testFault = null; await new Promise<never>(() => undefined); }
  const header = ratchetHeader(state);
  const context = encodeMessageContext({ conversationId: state.conversationId, dpsId: state.dpsId, senderDeviceId: state.localDeviceId, targetDeviceId: state.remoteDeviceId, messageId });
  const inputs = messageAeadInputs(state, header, context, state.cks);
  let sealed: Uint8Array | null = null;
  try {
    sealed = await aeadEncrypt(inputs.key, inputs.iv, inputs.aad, plaintextBytes);
    const next: Session = { ...state, cks: inputs.next, ns: state.ns + 1 };
    const record: SendRecord = { header: b64(header), ciphertext: b64(sealed.slice(0, -16)), tag: b64(sealed.slice(-16)), plaintextHash };
    const released = idleGate(owner.state_version + 1);
    const abortAfterPuts = TEST_HOOKS_ENABLED && durable.testFault === "abort-send-state-commit";
    if (abortAfterPuts) durable.testFault = null;
    await durable.store!.commit([sessionWrite(key, next), { store: "sends", key: sendKey, pub: { dpsIdBase64: key, messageId }, secret: record }, { store: "gates", key, pub: released }], { guard: gateGuard(key, owner), abortAfterPuts });
    dpsSessions.set(key, next);
    durable.sends.set(sendKey, record);
    durable.gates.set(key, released);
    return { header: record.header, ciphertext: record.ciphertext, tag: record.tag, retransmission: false };
  } catch {
    sealed?.fill(0); inputs.next.fill(0);
    return poisonAndThrow(key, owner, "persistence_or_exposure_uncertain").catch(() => { throw new Error("EC_RATCHET_STATE_PERSISTENCE_FAILED"); });
  } finally {
    inputs.key.fill(0); inputs.iv.fill(0); plaintextBytes.fill(0);
  }
}

/** 解鎖：推導 DSK → 驗證封裝檢查值 → 解封全部記錄 → 單一交易掃描 gate（in_flight／缺漏／畸形 → poisoned）→ 才載入記憶體。 */
async function storageUnlock(payload: Record<string, unknown>) {
  const accountId = typeof payload.accountId === "string" ? payload.accountId : "";
  const deviceId = typeof payload.deviceId === "string" ? payload.deviceId : "";
  let secret: Uint8Array;
  try { secret = unb64(String(payload.unlockSecretBase64 ?? "")); } catch { throw new Error("EC_INVALID_REQUEST"); }
  if (!accountId || !deviceId || secret.length !== 32) { secret.fill(0); throw new Error("EC_INVALID_REQUEST"); }
  return unlockWithRoot(secret, accountId, deviceId);
}

/** 以 32 位元組 RK.private 開啟 DSK 容器；呼叫端交出 secret 後由本函式歸零（§7.3 :8048-8050）。 */
async function unlockWithRoot(secret: Uint8Array, accountId: string, deviceId: string, options: { requireExisting?: boolean } = {}) {
  if (!await acquireDeviceWriteLock(deviceId)) { secret.fill(0); throw new Error("EC_WORKER_KEYREF_INVALIDATED"); }
  if (durable.status === "ready") {
    secret.fill(0);
    if (durable.accountId === accountId && durable.deviceId === deviceId) return { unlocked: true, database: durable.store!.name, restored: durable.hasIdentity, poisonedDps: [] };
    throw new Error("EC_INVALID_REQUEST");
  }
  // 未解鎖前已在記憶體建立身分或會話：不混用兩種模式。
  if (durable.status === "locked" && (device.identitySeed !== null || dpsSessions.size > 0 || dpsAttempts.size > 0)) { secret.fill(0); throw new Error("EC_INVALID_REQUEST"); }
  durable.status = "unlock_required";
  let dsk: CryptoKey;
  try { dsk = await deriveDeviceSealKey(secret, accountId, deviceId); } finally { secret.fill(0); }
  let store: DurableStore;
  try { store = await DurableStore.open(durableDatabaseName(accountId, deviceId), dsk); } catch { throw new Error("EC_RATCHET_STATE_PERSISTENCE_FAILED"); }
  try {
    return await loadDurable(store, accountId, deviceId, options.requireExisting === true);
  } catch (error) {
    store.close();
    throw error instanceof Error && /^EC_[A-Z0-9_]+$/u.test(error.message) ? error : new Error("EC_EPORK_V1_AUTH_FAILED");
  }
}

async function loadDurable(store: DurableStore, accountId: string, deviceId: string, requireExisting = false) {
  let records: Record<StoreName, DurableRecord[]>;
  try { records = await store.readAll(); } catch { throw new Error("EC_RATCHET_STATE_PERSISTENCE_FAILED"); }
  // :8262 讀法：錯誤秘密與受保護位元組損毀不區分，一律 EC_EPORK_V1_AUTH_FAILED（最接近既有碼，建議新增本地解鎖專用碼）。
  const open = async <T>(storeName: StoreName, record: DurableRecord): Promise<T> => { try { return await store.unseal<T>(storeName, record); } catch { throw new Error("EC_EPORK_V1_AUTH_FAILED"); } };
  const check = records.profile.find((record) => record.k === "seal-check");
  // PREVIEW RECOVERY-1（R4）：既有設備解鎖時資料庫缺封裝檢查值或設備身分＝本機資料不完整；不寫入任何記錄、不建立新身分。
  if (requireExisting && (!check || !records.profile.some((record) => record.k === "device"))) throw new Error("EC_INVALID_REQUEST");
  if (check && (await open<{ check?: unknown }>("profile", check)).check !== SEAL_CHECK) throw new Error("EC_EPORK_V1_AUTH_FAILED");
  const profileRecord = records.profile.find((record) => record.k === "device");
  let identity: { seed: Uint8Array; publicKey: Uint8Array; bundle: Record<string, unknown> | null } | null = null;
  if (profileRecord) {
    const seed = unb64((await open<{ identitySeedPriv: string }>("profile", profileRecord)).identitySeedPriv);
    const publicKey = ed25519.getPublicKey(seed);
    if (b64(publicKey) !== profileRecord.pub.identityPublicBase64 || profileRecord.pub.accountId !== accountId || profileRecord.pub.deviceId !== deviceId) throw new Error("EC_EPORK_V1_AUTH_FAILED");
    identity = { seed, publicKey, bundle: (profileRecord.pub.bundle ?? null) as Record<string, unknown> | null };
  }
  // PREVIEW N-01b：設備加密金鑰（X25519，註冊時送出的 device_encryption_key_public）與身分同庫；公私鑰不符即視同損毀。
  const dekRecord = records.profile.find((record) => record.k === "device-encryption");
  let dekPublic: string | null = null;
  if (dekRecord) {
    const dekPriv = unb64((await open<{ deviceEncryptionPriv: string }>("profile", dekRecord)).deviceEncryptionPriv);
    dekPublic = b64(x25519.getPublicKey(dekPriv));
    dekPriv.fill(0);
    if (dekPublic !== dekRecord.pub.deviceEncryptionPublicBase64) throw new Error("EC_EPORK_V1_AUTH_FAILED");
  }
  const poolRecord = records.prekeys.find((record) => record.k === "pool");
  const poolSecretValue = poolRecord ? await open<PoolSecret>("prekeys", poolRecord) : null;
  const sessions = new Map<string, Session>();
  for (const record of records.dps) sessions.set(record.k, sessionFrom(await open<SessionSecret>("dps", record)));
  const ledgers = new Map<string, AttemptLedger>();
  for (const record of records.attempts) ledgers.set(record.k, ledgerFrom(await open<LedgerSecret>("attempts", record)));
  const receipts = new Map<string, AcceptanceReceipt>();
  for (const record of records.acceptances) receipts.set(record.k, acceptanceFrom(await open<AcceptanceSecret>("acceptances", record)));
  const sends = new Map<string, SendRecord>();
  for (const record of records.sends) sends.set(record.k, await open<SendRecord>("sends", record));
  // :14055-14061 重啟掃描：in_flight → poisoned(process_or_scheduler_loss)；有會話但 gate 缺漏或畸形 → poisoned(gate_record_uncertain)。
  const gates = new Map<string, Gate>();
  const writes: DurableWrite[] = [];
  const poisonedDps: Array<{ dpsIdBase64: string; reason: PoisonReason }> = [];
  for (const record of records.gates) {
    if (!validGate(record.pub)) continue;
    if (record.pub.gate_state === "in_flight") {
      const poisoned = poisonedGate(record.pub.state_version, "process_or_scheduler_loss");
      gates.set(record.k, poisoned); writes.push({ store: "gates", key: record.k, pub: poisoned }); poisonedDps.push({ dpsIdBase64: record.k, reason: "process_or_scheduler_loss" });
    } else {
      gates.set(record.k, record.pub);
    }
  }
  for (const key of sessions.keys()) {
    if (gates.has(key)) continue;
    const malformed = records.gates.find((record) => record.k === key)?.pub.state_version;
    const poisoned = poisonedGate(typeof malformed === "number" && Number.isSafeInteger(malformed) && malformed > 0 ? malformed : 0, "gate_record_uncertain");
    gates.set(key, poisoned); writes.push({ store: "gates", key, pub: poisoned }); poisonedDps.push({ dpsIdBase64: key, reason: "gate_record_uncertain" });
  }
  if (!check) writes.push({ store: "profile", key: "seal-check", pub: {}, secret: { check: SEAL_CHECK } });
  // 標記無法提交 → 啟動失敗關閉（:14061）。
  try { await store.commit(writes); } catch { throw new Error("EC_RATCHET_STATE_PERSISTENCE_FAILED"); }
  if (identity) { device.accountId = accountId; device.deviceId = deviceId; device.identitySeed = identity.seed; device.identityPublic = identity.publicKey; }
  if (poolRecord && poolSecretValue) applyPool(poolRecord.pub as PoolPublic, poolSecretValue);
  for (const [key, state] of sessions) dpsSessions.set(key, state);
  for (const [key, ledger] of ledgers) dpsAttempts.set(key, ledger);
  for (const [key, receipt] of receipts) dpsAcceptances.set(key, receipt);
  durable.gates = gates; durable.sends = sends; durable.store = store; durable.accountId = accountId; durable.deviceId = deviceId;
  durable.hasIdentity = identity !== null; durable.bundle = identity?.bundle ?? null; durable.dekPublic = dekPublic; durable.status = "ready";
  return { unlocked: true, database: store.name, restored: identity !== null, poisonedDps };
}

/** create-device 冪等（P3）：持久模式下已有身分即回傳首次 bundle 快照，不重新產生；首次產生時於回傳公鑰前與 PreKey 池同一交易落盤。 */
async function createDevice(payload: Record<string, unknown>) {
  if (durable.status !== "ready") return createDeviceInMemory(payload);
  if (String(payload.accountId) !== durable.accountId || String(payload.deviceId) !== durable.deviceId) throw new Error("EC_INVALID_REQUEST");
  if (durable.hasIdentity) {
    if (!durable.bundle) throw new Error("EC_INVALID_REQUEST");
    return JSON.parse(JSON.stringify(durable.bundle)) as Record<string, unknown>;
  }
  // PREVIEW RECOVERY-1（R4）：正式介面只在 genesis-commit 當下建立身分；已解鎖卻缺身分（儲存部分遺失）一律拒絕，不以同一 device_id 產生新身分。
  if (STRICT_VAULT && !identityCreation.allowed) throw new Error("EC_INVALID_REQUEST");
  const bundle = await createDeviceInMemory(payload);
  durable.bundle = JSON.parse(JSON.stringify(bundle)) as Record<string, unknown>;
  try { await durable.store!.commit(() => [profileWrite(), poolWrite()]); } catch { durable.bundle = null; wipeDevice(); throw new Error("EC_RATCHET_STATE_PERSISTENCE_FAILED"); }
  durable.hasIdentity = true;
  return bundle;
}
/** 持久模式下已有身分時拒絕以 provision-prekeys 替換身分（不得靜默重生）。 */
async function provisionPreKeys(payload: Record<string, unknown>) {
  if (durable.status !== "ready") return provisionPreKeysInMemory(payload);
  if (durable.hasIdentity || payload.accountId !== durable.accountId || payload.deviceId !== durable.deviceId) throw new Error("EC_INVALID_REQUEST");
  if (STRICT_VAULT) throw new Error("EC_INVALID_REQUEST");
  const result = await provisionPreKeysInMemory(payload);
  try { await durable.store!.commit(() => [profileWrite(), poolWrite()]); } catch { wipeDevice(); throw new Error("EC_RATCHET_STATE_PERSISTENCE_FAILED"); }
  durable.hasIdentity = true;
  return result;
}
async function durableTestArm(payload: Record<string, unknown>) {
  if (!TEST_HOOKS_ENABLED) throw new Error("EC_CRYPTO_TASK_UNIMPLEMENTED");
  if (payload.fault !== "halt-after-gate" && payload.fault !== "abort-send-state-commit" && payload.fault !== "abort-receive-commit" && payload.fault !== "abort-registration-finalize") throw new Error("EC_INVALID_REQUEST");
  durable.testFault = payload.fault;
  return { armed: payload.fault };
}

// PREVIEW MSG-1：歷史明文只存在 Worker 記憶體及 DSK 封裝；介面經訊息讀取。
type HistoryEntry = {
  conversationId: string; senderAccountId: string; messageId: string;
  direction: "in" | "out"; plaintext: string; sequence: string; createdAtMs: number;
  envelopeId: string | null; ciphertextHash: string | null;
  ack?: Record<string, string | number>;
};
function historyKey(conversationId: string, senderAccountId: string, messageId: string): string {
  return b64(sha256(encoder.encode(JSON.stringify(["exine-history-v1", conversationId, senderAccountId, messageId]))));
}
function conversationTag(conversationId: string): string {
  return b64(sha256(encoder.encode(JSON.stringify(["exine-history-conversation-v1", conversationId]))));
}
function historyPosition(payload: Record<string, unknown>): { sequence: string; createdAtMs: number } {
  if (typeof payload.sequence !== "string" || !/^[1-9][0-9]*$/u.test(payload.sequence)
    || !Number.isSafeInteger(payload.createdAtMs) || Number(payload.createdAtMs) < 0) throw new Error("EC_INVALID_REQUEST");
  return { sequence: payload.sequence, createdAtMs: Number(payload.createdAtMs) };
}
function parseHistoryInput(input: unknown, conversationId: string, senderAccountId: string) {
  // 未提供時保留既有低層測試入口；正式 messenger 每次解密必帶 history。
  if (input === undefined) {
    if (STRICT_VAULT) throw new Error("EC_INVALID_REQUEST");
    return null;
  }
  const value = input as Record<string, unknown>;
  if (!value || value.conversationId !== conversationId || value.senderAccountId !== senderAccountId) throw new Error("EC_X3DH_METADATA_MISMATCH");
  return { conversationId, senderAccountId, envelopeId: requireText(value.envelopeId), ...historyPosition(value) };
}
function envelopeHash(header: unknown, ciphertext: unknown, tag: unknown): string {
  return b64(sha256(concat(header == null ? new Uint8Array() : unb64(requireText(header)), unb64(requireText(ciphertext)), tag == null ? new Uint8Array() : unb64(requireText(tag)))));
}
function historyWrite(entry: HistoryEntry): DurableWrite {
  return { store: "history", key: historyKey(entry.conversationId, entry.senderAccountId, entry.messageId), pub: { c: conversationTag(entry.conversationId), sequence: entry.sequence }, secret: entry };
}
async function historyRead(payload: Record<string, unknown>): Promise<HistoryEntry | null> {
  if (durable.status !== "ready") return null;
  const key = historyKey(requireText(payload.conversationId), requireText(payload.senderAccountId), requireText(payload.messageId));
  try {
    const record = await durable.store!.getRecord("history", key);
    return record ? await durable.store!.unseal<HistoryEntry>("history", record) : null;
  } catch { throw new Error("EC_RATCHET_STATE_PERSISTENCE_FAILED"); }
}
async function historyList(payload: Record<string, unknown>) {
  if (durable.status !== "ready") return { messages: [] };
  const tag = conversationTag(requireText(payload.conversationId));
  try {
    const rows = (await durable.store!.listRecords("history")).filter((row) => row.pub.c === tag);
    const entries = await Promise.all(rows.map((row) => durable.store!.unseal<HistoryEntry>("history", row)));
    entries.sort((a, b) => BigInt(a.sequence) < BigInt(b.sequence) ? -1 : BigInt(a.sequence) > BigInt(b.sequence) ? 1 : a.messageId.localeCompare(b.messageId));
    // ACK 請求不隨歷史列表出 Worker。
    return { messages: entries.map(({ ack: _ack, ...entry }) => entry) };
  } catch { throw new Error("EC_RATCHET_STATE_PERSISTENCE_FAILED"); }
}
async function historyLookup(payload: Record<string, unknown>) {
  const entry = await historyRead(payload);
  if (!entry) return { status: "absent", durable: durable.status === "ready" };
  const envelope = payload.envelope as Record<string, unknown>;
  const hash = envelopeHash(envelope?.header, envelope?.ciphertext, envelope?.tag);
  const sameEnvelope = envelope.envelope_id === undefined || envelope.envelope_id === entry.envelopeId;
  return { status: hash === entry.ciphertextHash && sameEnvelope ? "match" : "conflict", durable: true };
}

// ── PREVIEW — ALPHA-1-UX-1-20261107（U1）：歷史分頁與未讀摘要 ────────────────────────────────────────────────────
// 依公開欄位（對話標籤、伺服器序號）篩選與排序，只解封需要的記錄；輸出只含畫面所需欄位（不含 ACK 簽章、信封識別、密文雜湊）。
// 未讀＝對方帳號送入（不含自己送出與同帳號其他設備的自我同步）且序號大於已讀標記者。序號以數值比較。未簽發；無 secure 宣稱。
type HistoryView = Pick<HistoryEntry, "messageId" | "senderAccountId" | "direction" | "plaintext" | "sequence" | "createdAtMs">;
const HISTORY_SEQUENCE = /^[1-9][0-9]*$/u;
const READ_MARKER = /^(0|[1-9][0-9]*)$/u;
function historyView(entry: HistoryEntry): HistoryView {
  return { messageId: entry.messageId, senderAccountId: entry.senderAccountId, direction: entry.direction, plaintext: entry.plaintext, sequence: entry.sequence, createdAtMs: entry.createdAtMs };
}
function compareSequence(left: string, right: string): number {
  const a = BigInt(left); const b = BigInt(right);
  return a < b ? -1 : a > b ? 1 : 0;
}
async function conversationHistoryRows(conversationId: string): Promise<DurableRecord[]> {
  const tag = conversationTag(conversationId);
  const rows = (await durable.store!.listRecords("history")).filter((row) => row.pub.c === tag && typeof row.pub.sequence === "string" && HISTORY_SEQUENCE.test(row.pub.sequence));
  return rows.sort((left, right) => compareSequence(String(left.pub.sequence), String(right.pub.sequence)) || (left.k < right.k ? -1 : left.k > right.k ? 1 : 0));
}
function sortEntries(entries: HistoryEntry[]): HistoryEntry[] {
  return entries.sort((a, b) => compareSequence(a.sequence, b.sequence) || a.messageId.localeCompare(b.messageId));
}
async function historyPage(payload: Record<string, unknown>) {
  const conversationId = requireText(payload.conversationId);
  const limit = payload.limit;
  const before = payload.beforeSequence;
  if (typeof limit !== "number" || !Number.isSafeInteger(limit) || limit < 1 || limit > 200) throw new Error("EC_INVALID_REQUEST");
  if (before !== undefined && (typeof before !== "string" || !HISTORY_SEQUENCE.test(before))) throw new Error("EC_INVALID_REQUEST");
  if (durable.status !== "ready") return { messages: [], hasMore: false };
  try {
    const rows = (await conversationHistoryRows(conversationId)).filter((row) => before === undefined || compareSequence(String(row.pub.sequence), before) < 0);
    const page = rows.slice(Math.max(0, rows.length - limit));
    const entries = sortEntries(await Promise.all(page.map((row) => durable.store!.unseal<HistoryEntry>("history", row))));
    return { messages: entries.map(historyView), hasMore: rows.length > page.length };
  } catch { throw new Error("EC_RATCHET_STATE_PERSISTENCE_FAILED"); }
}
async function historySummary(payload: Record<string, unknown>) {
  const conversationId = requireText(payload.conversationId);
  const after = payload.afterSequence;
  if (after !== undefined && (typeof after !== "string" || !READ_MARKER.test(after))) throw new Error("EC_INVALID_REQUEST");
  if (durable.status !== "ready") return { last: null, unread: 0 };
  try {
    const rows = await conversationHistoryRows(conversationId);
    if (rows.length === 0) return { last: null, unread: 0 };
    const unreadRows = after === undefined ? rows : rows.filter((row) => compareSequence(String(row.pub.sequence), after) > 0);
    const opened = await Promise.all(unreadRows.map((row) => durable.store!.unseal<HistoryEntry>("history", row)));
    const unread = opened.filter((entry) => entry.direction === "in" && entry.senderAccountId !== durable.accountId).length;
    const lastSequence = String(rows[rows.length - 1].pub.sequence);
    const tail = opened.length > 0 && opened.some((entry) => entry.sequence === lastSequence) ? opened.filter((entry) => entry.sequence === lastSequence)
      : await Promise.all(rows.filter((row) => row.pub.sequence === lastSequence).map((row) => durable.store!.unseal<HistoryEntry>("history", row)));
    const last = sortEntries(tail).at(-1)!;
    return { last: historyView(last), unread };
  } catch { throw new Error("EC_RATCHET_STATE_PERSISTENCE_FAILED"); }
}
function checkOutgoingOwner(payload: Record<string, unknown>) {
  if (durable.status !== "ready" || !device.accountId || durable.accountId !== device.accountId || durable.deviceId !== device.deviceId)
    throw new Error("EC_WORKER_KEYREF_INVALIDATED");
  if ((payload.accountId !== undefined && payload.accountId !== device.accountId) ||
      (payload.deviceId !== undefined && payload.deviceId !== device.deviceId)) throw new Error("EC_DEVICE_BINDING_INVALID");
}

async function openOutgoing(row: DurableRecord, conversationId: string) {
  const entry = await durable.store!.unseal<Record<string, unknown>>("outbox", row);
  checkOutgoingOwner(entry);
  if (entry.conversationId !== conversationId || row.pub.event_type !== "OUTGOING_MESSAGE" ||
      row.pub.room !== conversationTag(conversationId) ||
      row.k !== "outgoing:" + historyKey(conversationId, device.accountId!, requireText(entry.messageId)))
    throw new Error("EC_EPORK_V1_AUTH_FAILED");
  requireText(entry.plaintext);
  if (typeof entry.queued !== "boolean" || !Number.isSafeInteger(entry.createdAtMs)) throw new Error("EC_EPORK_V1_AUTH_FAILED");
  if (entry.packet !== undefined) {
    const packet = entry.packet as { idempotencyKey?: string; body?: Record<string, unknown>; rejected?: boolean };
    if (!packet?.idempotencyKey || typeof packet.rejected !== "boolean" || !packet.body ||
        packet.body.message_id !== entry.messageId || packet.body.sender_account_id !== device.accountId ||
        packet.body.sender_device_id !== device.deviceId || !Array.isArray(packet.body.envelopes))
      throw new Error("EC_EPORK_V1_AUTH_FAILED");
    // Legacy initial packets did not record whether the preceding handshake deposit had succeeded.
    if (entry.revision === undefined && packet.body.envelopes.some(env => env?.handshake_id)) entry.uncertainDeposit = true;
  }
  return entry;
}

function checkSent(existing: HistoryEntry, conversationId: string, messageId: string, plaintext: unknown) {
  historyPosition(existing);
  if (existing.conversationId !== conversationId || existing.senderAccountId !== device.accountId ||
      existing.messageId !== messageId || existing.direction !== "out" || existing.plaintext !== plaintext)
    throw new Error("EC_ENVELOPE_REPLAY");
}

async function historyRecordSent(payload: Record<string, unknown>) {
  if (durable.status !== "ready") return { recorded: false };
  checkOutgoingOwner(payload);
  const conversationId = requireText(payload.conversationId);
  const messageId = requireText(payload.messageId);
  const senderAccountId = device.accountId!;
  const key = historyKey(conversationId, senderAccountId, messageId);
  return withDpsLock(`history:${key}`, async () => {
    const existing = await historyRead({ conversationId, senderAccountId, messageId });
    const position = historyPosition(payload);
    const removal = { store: "outbox", key: "outgoing:" + key, remove: true } as const;
    const row = await durable.store!.getRecord("outbox", removal.key);
    if (row && (await openOutgoing(row, conversationId)).plaintext !== payload.plaintext) throw new Error("EC_ENVELOPE_REPLAY");
    const writes: DurableWrite[] = [removal];
    if (existing) {
      checkSent(existing, conversationId, messageId, payload.plaintext);
      if (existing.sequence !== position.sequence || existing.createdAtMs !== position.createdAtMs) throw new Error("EC_ENVELOPE_REPLAY");
      if (!row) return { recorded: true };
    } else {
      writes.push(historyWrite({ conversationId, senderAccountId, messageId, plaintext: requireText(payload.plaintext),
        direction: "out", envelopeId: null, ciphertextHash: null, ...position }));
    }
    try { await durable.store!.commit(writes); } catch { throw new Error("EC_RATCHET_STATE_PERSISTENCE_FAILED"); }
    return { recorded: true };
  });
}

async function saveOutgoing(payload: Record<string, unknown>) {
  checkOutgoingOwner(payload);
  const conversationId = requireText(payload.conversationId);
  const messageId = requireText(payload.messageId);
  requireText(payload.plaintext);
  const key = historyKey(conversationId, device.accountId!, messageId);
  return withDpsLock(`history:${key}`, async () => {
    const sent = await historyRead({ conversationId, senderAccountId: device.accountId, messageId });
    if (sent) {
      checkSent(sent, conversationId, messageId, payload.plaintext);
      throw new Error("EC_ENVELOPE_REPLAY");
    }
    const row = await durable.store!.getRecord("outbox", "outgoing:" + key);
    const { update, ...entry } = payload;
    if (Boolean(row) !== (update === true)) throw new Error("EC_ENVELOPE_REPLAY");
    const previous = row && await openOutgoing(row, conversationId);
    if (previous && (previous.plaintext !== entry.plaintext || previous.revision !== entry.revision || (previous.packet && !entry.packet) ||
        previous.createdAtMs !== entry.createdAtMs || previous.queued !== entry.queued))
      throw new Error("EC_ENVELOPE_REPLAY");
    const revision = Number(previous?.revision ?? 0) + 1;
    await durable.store!.commit([{ store: "outbox", key: "outgoing:" + key,
      pub: { event_type: "OUTGOING_MESSAGE", room: conversationTag(conversationId) }, secret: { ...entry, revision } }]);
    return { saved: true, revision };
  });
}

async function cancelOutgoing(payload: Record<string, unknown>) {
  checkOutgoingOwner(payload);
  if (payload.accountId !== device.accountId || payload.deviceId !== device.deviceId) throw new Error("EC_DEVICE_BINDING_INVALID");
  const conversationId = requireText(payload.conversationId), messageId = requireText(payload.messageId);
  const key = historyKey(conversationId, device.accountId!, messageId);
  return withDpsLock(`history:${key}`, async () => {
    const row = await durable.store!.getRecord("outbox", "outgoing:" + key);
    if (!row || await historyRead({ conversationId, senderAccountId: device.accountId, messageId })) throw new Error("EC_ENVELOPE_REPLAY");
    const entry = await openOutgoing(row, conversationId);
    const packet = entry.packet as { rejected?: boolean; deposit?: unknown } | undefined;
    if (entry.uncertainDeposit || (packet !== undefined && (packet?.rejected !== true || packet.deposit !== undefined))) throw new Error("EC_ENVELOPE_REPLAY");
    await durable.store!.commit([{ store: "outbox", key: row.k, remove: true }]);
    return { cancelled: true };
  });
}

async function listOutgoing(payload: Record<string, unknown>) {
  checkOutgoingOwner(payload);
  const room = requireText(payload.conversationId), tag = conversationTag(room);
  const records = (await durable.store!.listRecords("outbox")).filter(row => row.pub.event_type === "OUTGOING_MESSAGE" && row.pub.room === tag);
  const entries = [];
  for (const row of records) {
    const entry = await openOutgoing(row, room);
    const messageId = requireText(entry.messageId);
    const sent = await historyRead({ conversationId: room, senderAccountId: device.accountId, messageId });
    if (sent) {
      checkSent(sent, room, messageId, entry.plaintext);
      await historyRecordSent(sent);
    } else entries.push(entry);
  }
  return entries;
}
async function signEnvelopeAck(payload: Record<string, unknown>) {
  if (durable.status !== "ready" || !device.identitySeed) throw new Error("EC_ENVELOPE_ACK_INVALID");
  const key = historyKey(requireText(payload.conversationId), requireText(payload.senderAccountId), requireText(payload.messageId));
  return withDpsLock(`history:${key}`, async () => {
    const entry = await historyRead(payload);
    if (!entry || !entry.ciphertextHash || entry.envelopeId !== payload.envelopeId) throw new Error("EC_ENVELOPE_ACK_INVALID");
    // 時間窗內重用同一份簽章。超窗未 ACK 的重送信封重新簽章；已 ACK 信封由伺服器過濾，不會到此。
    if (entry.ack && Math.abs(Date.now() - Number(entry.ack.received_at_ms)) <= 4 * 60_000) return { body: entry.ack };
    const fields = { type: "envelope_ack", ack_id: newIdempotencyKeyV7(), envelope_id: entry.envelopeId!, recipient_device_id: device.deviceId!, ciphertext_hash: entry.ciphertextHash, received_at_ms: Date.now(), jti: b64(crypto.getRandomValues(new Uint8Array(32))) };
    const preimage = concat(encoder.encode("ECCP-SOVEREIGN-ENVELOPE-ACK-v1"), encoder.encode(jcsFlat(fields)));
    entry.ack = { ...fields, device_signature: b64(ed25519.sign(preimage, device.identitySeed!)) };
    try { await durable.store!.commit([historyWrite(entry)]); } catch { throw new Error("EC_RATCHET_STATE_PERSISTENCE_FAILED"); }
    return { body: entry.ack };
  });
}

// PREVIEW B-04c：§23.4.4 `ECCP-74-R11-SOVEREIGN-ACCEPT-SIGNATURE-001`（V7.4:17526-17552）。
// device_signature = Ed25519(UTF8("ECCP-SOVEREIGN-ACCEPT-v1") || RFC8785({八欄}))，以本裝置 Device Identity 私鑰在 Worker 內簽章；
// 私鑰不離開 Worker，只回傳 accept 請求本體。x3dh_initial_message_hash = SHA-256(收到的 X3DH 初始訊息位元組)（規格未定公式，PREVIEW 讀法）。
const SOVEREIGN_ACCEPT_DOMAIN = "ECCP-SOVEREIGN-ACCEPT-v1";
const ROOM_REFERENCE_PATTERN = /^osr_[A-Za-z0-9_-]{43}@[A-Za-z0-9.-]{1,255}$/u;
const LONE_SURROGATE = /[\ud800-\udbff](?![\udc00-\udfff])|(?<![\ud800-\udbff])[\udc00-\udfff]/u;

function jcsFlat(fields: Record<string, string | number | null>): string {
  // 本操作的欄位只有字串、安全整數與 null；依 RFC 8785 以 UTF-16 code unit 排序鍵並以 JSON.stringify 序列化值。
  return `{${Object.keys(fields).sort().map((key) => {
    const value = fields[key];
    if (typeof value === "string" && LONE_SURROGATE.test(value)) throw new Error("EC_INVALID_REQUEST");
    if (typeof value === "number" && !Number.isSafeInteger(value)) throw new Error("EC_INVALID_REQUEST");
    return `${JSON.stringify(key)}:${JSON.stringify(value)}`;
  }).join(",")}}`;
}

function signSovereignAccept(payload: Record<string, unknown>) {
  if (!device.identitySeed || !device.deviceId || !device.accountId) throw new Error("EC_WORKER_KEYREF_INVALIDATED");
  const opaqueRoomRef = payload.opaqueRoomRef;
  const prekeyBundleId = payload.prekeyBundleId;
  const inviteRedemptionJti = payload.inviteRedemptionJti ?? null;
  const initialMessage = typeof payload.initialMessageBase64 === "string" && payload.initialMessageBase64.length > 0
    ? unb64(payload.initialMessageBase64) : new Uint8Array();
  if (typeof opaqueRoomRef !== "string" || !ROOM_REFERENCE_PATTERN.test(opaqueRoomRef)
    || payload.counterpartAccountId !== device.accountId
    || typeof prekeyBundleId !== "string" || prekeyBundleId.length === 0 || prekeyBundleId.length > 256
    || (inviteRedemptionJti !== null && typeof inviteRedemptionJti !== "string")
    || initialMessage.length === 0) {
    throw new Error("EC_INVALID_REQUEST");
  }
  const body = {
    counterpart_account_id: device.accountId,
    counterpart_device_id: device.deviceId,
    prekey_bundle_id: prekeyBundleId,
    x3dh_initial_message_hash: b64(sha256(initialMessage)),
    accepted_at_ms: Date.now(),
    jti: b64(crypto.getRandomValues(new Uint8Array(32))),
    invite_redemption_jti: inviteRedemptionJti as string | null,
  };
  const preimage = concat(encoder.encode(SOVEREIGN_ACCEPT_DOMAIN), encoder.encode(jcsFlat({ opaque_room_ref: opaqueRoomRef, ...body })));
  return { body: { ...body, device_signature: b64(ed25519.sign(preimage, device.identitySeed)) } };
}

// ── PREVIEW — ALPHA-1-N01B-UI-ACCEPT-LOOP-20261102：PIN／口令 Recovery Key 信封、genesis 與解鎖 ───────────────
// §7.3（V7.4:8013-8051）唯一允許的開機來源 (a)：§4.4 以 PIN／口令包裝的 RK 信封，存於 DSK 資料庫之外（durable-store.ts）。
// 主執行緒只傳口令字串與帳號／設備識別；RK.private、Local KEK、DSK、設備加密私鑰不出 Worker。
// 信封位元組沿用 §15.5 .epork v1（:12455-12534，讀法 A）：AAD = F[0:38]、Argon2id m=65536 KiB／t=3／p=4／32 位元組；
// 單一有序失敗管線 FORMAT → CREDENTIAL → AUTH。JS 字串無法歸零，口令位元組於 KDF 後歸零（已登記）。未簽發；無 secure 宣稱。
const EPORK_MAGIC = encoder.encode("EPORK");
const EPORK_LENGTH = 86;
/** 正式介面 Worker（vault.ts 以 exine-vault 為名建立）：未解鎖前拒絕一切金鑰操作，絕不退回記憶體路徑。 */
const STRICT_VAULT = typeof (globalThis as { name?: unknown }).name === "string" && String((globalThis as { name?: unknown }).name).startsWith("exine-vault");
/** genesis 期間的 RK 與設備加密金鑰：只在 Worker 記憶體，commit 落盤後歸零移除。 */
const genesis = {
  rk: null as Uint8Array | null, dek: null as Pair | null,
  // PREVIEW RECOVERY-1：§4.4.1 Phase 1。verified 前 RK 不得落盤；quiz 只在 Worker；views 為待寫入 outbox 的 KEY_EXPORT_VIEWED 時間。
  verified: false, viewed: false, quiz: null as Quiz | null, views: [] as number[],
  // 註冊表單送出時即在 Worker 內以口令推導好信封金鑰（不可匯出），介面不必在顯示／抽查期間續存口令。
  envelope: null as { header: Uint8Array; key: CryptoKey } | null,
};

function owned(bytes: Uint8Array): Uint8Array<ArrayBuffer> { const copy = new Uint8Array(bytes.length); copy.set(bytes); return copy; }

/** §15.5 :12477-12503：嚴格 Unicode、NFC、不 trim；純數字為 PIN（≥8），其餘為口令（≥10 純量值）。違反者在 Argon2id 前拒絕。 */
function credentialBytes(value: unknown): { bytes: Uint8Array; kind: "pin" | "passphrase" } {
  if (typeof value !== "string" || LONE_SURROGATE.test(value)) throw new Error("EC_EPORK_V1_CREDENTIAL_INVALID");
  const normalized = value.normalize("NFC");
  const kind = /^[0-9]+$/u.test(normalized) ? "pin" : "passphrase";
  if ([...normalized].length < (kind === "pin" ? 8 : 10)) throw new Error("EC_EPORK_V1_CREDENTIAL_INVALID");
  return { bytes: encoder.encode(normalized), kind };
}

async function eporkKey(password: Uint8Array, salt: Uint8Array): Promise<CryptoKey> {
  // asyncTick：約 64 MiB 的 Argon2id 期間讓出事件迴圈，使 Worker 仍能回應健康檢查 ping（§7.3 每 10 秒、逾時 5 秒）。
  const raw = await argon2idAsync(password, salt, { m: 65536, t: 3, p: 4, dkLen: 32, asyncTick: 10 });
  const keyBytes = owned(raw);
  try {
    return await crypto.subtle.importKey("raw", keyBytes, "AES-GCM", false, ["encrypt", "decrypt"]);
  } finally {
    raw.fill(0); keyBytes.fill(0); password.fill(0);
  }
}

async function sealEpork(rk: Uint8Array, password: Uint8Array): Promise<Uint8Array> {
  const header = eporkHeader();
  return sealEporkWith(rk, header, await eporkKey(password, header.slice(6, 22)));
}

/** §15.5 v1 標頭：magic、版本、隨機 16 位元組 salt 與 12 位元組 nonce、4 個零保留位元組。 */
function eporkHeader(): Uint8Array {
  const header = new Uint8Array(38);
  header.set(EPORK_MAGIC, 0);
  header[5] = 0x01;
  header.set(crypto.getRandomValues(new Uint8Array(16)), 6);
  header.set(crypto.getRandomValues(new Uint8Array(12)), 22);
  return header;
}

async function sealEporkWith(rk: Uint8Array, header: Uint8Array, key: CryptoKey): Promise<Uint8Array> {
  const plain = owned(rk);
  try {
    const sealed = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv: header.slice(22, 34), additionalData: owned(header), tagLength: 128 }, key, plain));
    return concat(header, sealed);
  } finally {
    plain.fill(0);
  }
}

async function openEpork(file: Uint8Array, credential: unknown): Promise<Uint8Array> {
  if (file.length !== EPORK_LENGTH || !sameBytes(file.subarray(0, 5), EPORK_MAGIC) || file[5] !== 0x01 || file.subarray(34, 38).some((byte) => byte !== 0)) {
    throw new Error("EC_EPORK_V1_FORMAT_INVALID");
  }
  const { bytes } = credentialBytes(credential);
  const key = await eporkKey(bytes, file.slice(6, 22));
  let plain: Uint8Array;
  try {
    plain = new Uint8Array(await crypto.subtle.decrypt({ name: "AES-GCM", iv: file.slice(22, 34), additionalData: file.slice(0, 38), tagLength: 128 }, key, file.slice(38)));
  } catch {
    throw new Error("EC_EPORK_V1_AUTH_FAILED");
  }
  if (plain.length !== 32) { plain.fill(0); throw new Error("EC_EPORK_V1_AUTH_FAILED"); }
  return plain;
}

function vaultIds(payload: Record<string, unknown>): { accountId: string; deviceId: string; key: string } {
  const accountId = typeof payload.accountId === "string" ? payload.accountId : "";
  const deviceId = typeof payload.deviceId === "string" ? payload.deviceId : "";
  if (!accountId || !deviceId || accountId.length > 512 || deviceId.length > 512) throw new Error("EC_INVALID_REQUEST");
  return { accountId, deviceId, key: durableDatabaseName(accountId, deviceId) };
}

async function envelopeFor(key: string): Promise<Uint8Array | null> {
  try { return await readRkEnvelope(key); } catch { throw new Error("EC_RATCHET_STATE_PERSISTENCE_FAILED"); }
}

function vaultInfo(restored: boolean, poisonedDps: unknown[] = []) {
  return {
    unlocked: true,
    database: durable.store!.name,
    restored,
    poisonedDps,
    deviceEncryptionKeyPublicBase64: durable.dekPublic,
    identityPublicBase64: typeof durable.bundle?.identityPublicBase64 === "string" ? durable.bundle.identityPublicBase64 : null,
  };
}

/** §7.3 狀態投影：ready／unlock_required（本瀏覽器有信封）／recovery_required（無開機來源，:8030）。 */
async function vaultStatus(payload: Record<string, unknown>) {
  const { accountId, deviceId, key } = vaultIds(payload);
  if (durable.status === "ready") {
    if (durable.accountId !== accountId || durable.deviceId !== deviceId) throw new Error("EC_INVALID_REQUEST");
    return { state: "ready" };
  }
  if (!(await envelopeFor(key))) return { state: "recovery_required" };
  // PREVIEW RECOVERY-1（R4）：信封還在但 DSK 資料庫已不存在（儲存部分被清除）＝ :8040 permanent loss → RECOVERY_REQUIRED。
  return { state: await deviceStoreExists(key) ? "unlock_required" : "recovery_required" };
}

/**
 * genesis 第一步：在 Worker 內產生 RK.private 與 X25519 設備加密金鑰；只回傳設備加密公鑰供註冊。重送回同一把公鑰。
 * PREVIEW RECOVERY-1：帶 credential 時先檢查文法，並以新 salt／nonce 推導 .epork 信封金鑰保留在 Worker（不可匯出）。
 */
async function genesisPrepare(payload: Record<string, unknown>) {
  if (durable.status !== "locked" || device.identitySeed !== null) throw new Error("EC_INVALID_REQUEST");
  if (payload.credential !== undefined) {
    const { bytes } = credentialBytes(payload.credential);
    const header = eporkHeader();
    genesis.envelope = { header, key: await eporkKey(bytes, header.slice(6, 22)) };
  }
  if (!genesis.rk || !genesis.dek) {
    genesis.rk = crypto.getRandomValues(new Uint8Array(32));
    genesis.dek = randomPair();
  }
  return { deviceEncryptionKeyPublicBase64: b64(genesis.dek.publicKey), phraseVerified: genesis.verified };
}

// ── PREVIEW — ALPHA-1-RECOVERY-1-20261107：§4.4 Controlled Ephemeral Export 與 §4.4.1 Phase 1 ──────────────────
// 只有尚未驗證的 genesis 種子可放出 24 詞字串（不放 RK 位元組）；每把種子第一次顯示記一筆 KEY_EXPORT_VIEWED，commit 時寫入
// 本地 outbox（不轉發）。抽查答案只在 Worker；答錯或明示重來即 Foolproof Reset（L5101-L5109）：歸零並以 getRandomValues 換新種子。
function requireUnverifiedGenesis(): Uint8Array {
  if (!genesis.rk || genesis.verified || durable.status !== "locked") throw new Error("EC_INVALID_REQUEST");
  return genesis.rk;
}

function randomBelow(bound: number): number {
  const limit = Math.floor(0x1_0000_0000 / bound) * bound;
  for (;;) {
    const [value] = crypto.getRandomValues(new Uint32Array(1));
    if (value < limit) return value % bound;
  }
}

function foolproofReset(): void {
  genesis.rk?.fill(0);
  genesis.rk = crypto.getRandomValues(new Uint8Array(32));
  genesis.viewed = false; genesis.quiz = null; genesis.verified = false;
}

function genesisPhraseShow() {
  const words = phraseWords(phraseIndexes(requireUnverifiedGenesis()));
  if (!genesis.viewed) { genesis.views.push(Date.now()); genesis.viewed = true; }
  return { words, softCapMs: 60_000 };
}

function genesisQuizStart() {
  genesis.quiz = buildQuiz(phraseIndexes(requireUnverifiedGenesis()), randomBelow);
  return { prompts: genesis.quiz.prompts };
}

function genesisQuizAnswer(payload: Record<string, unknown>) {
  requireUnverifiedGenesis();
  const quiz = genesis.quiz;
  genesis.quiz = null;
  if (!quiz) throw new Error("EC_INVALID_REQUEST");
  if (!checkQuiz(quiz, payload.answers)) { foolproofReset(); throw new Error("EC_MNEMONIC_VERIFICATION_FAILED"); }
  genesis.verified = true;
  return { verified: true };
}

/** genesis 第二步（伺服器已指派 device_id）：寫信封（只新增不覆寫）→ 以 RK 開 DSK 容器 → 設備加密金鑰、身分與 PreKey 落盤。 */
async function genesisCommit(payload: Record<string, unknown>) {
  const { accountId, deviceId, key } = vaultIds(payload);
  // PREVIEW RECOVERY-1：未通過 Phase 1 抽查的種子不得進入持久保護儲存（L5105-L5106）。
  if (genesis.rk && !genesis.verified) throw new Error("EC_MNEMONIC_VERIFICATION_FAILED");
  if (!await acquireDeviceWriteLock(deviceId)) throw new Error("EC_WORKER_KEYREF_INVALIDATED");
  const prepared = payload.credential === undefined ? genesis.envelope : null;
  const bytes = prepared ? null : credentialBytes(payload.credential).bytes;
  if (!genesis.rk || !genesis.dek || durable.status !== "locked" || (await envelopeFor(key))) { bytes?.fill(0); throw new Error("EC_INVALID_REQUEST"); }
  const epork = prepared ? await sealEporkWith(genesis.rk, prepared.header, prepared.key) : await sealEpork(genesis.rk, bytes!);
  try {
    await writeRkEnvelope(key, epork);
  } catch (error) {
    throw new Error(error instanceof DOMException && error.name === "ConstraintError" ? "EC_INVALID_REQUEST" : "EC_RATCHET_STATE_PERSISTENCE_FAILED");
  }
  const rk = genesis.rk; const dek = genesis.dek; const views = genesis.views;
  Object.assign(genesis, { rk: null, dek: null, verified: false, viewed: false, quiz: null, views: [], envelope: null });
  const unlocked = await unlockWithRoot(rk, accountId, deviceId);
  try {
    // §12.3 L10294 KEY_EXPORT_VIEWED：actor_account_id, device_id, trigger_reason, maturity_status；不含任何詞、索引或金鑰。
    const events: DurableWrite[] = views.map((occurredAtMs) => ({ store: "outbox", key: `KEY_EXPORT_VIEWED:${newIdempotencyKeyV7()}`, pub: { event_type: "KEY_EXPORT_VIEWED", actor_account_id: accountId, device_id: deviceId, trigger_reason: "account_genesis", maturity_status: "genesis_exception", occurred_at_ms: occurredAtMs, forwarded: false } }));
    if (payload.resumeKey !== undefined) events.push({ store: "profile", key: "pending-enrollment", pub: {}, secret: { resumeKey: b64(requireBytes(payload.resumeKey, 32)) } });
    await durable.store!.commit([{ store: "profile", key: "device-encryption", pub: { deviceEncryptionPublicBase64: b64(dek.publicKey) }, secret: { deviceEncryptionPriv: b64(dek.privateKey) } }, ...events]);
  } catch {
    throw new Error("EC_RATCHET_STATE_PERSISTENCE_FAILED");
  } finally {
    dek.privateKey.fill(0);
  }
  durable.dekPublic = b64(dek.publicKey);
  identityCreation.allowed = true;
  try {
    const bundle = await createDevice({ accountId, deviceId });
    return { bundle, deviceEncryptionKeyPublicBase64: durable.dekPublic, database: unlocked.database };
  } finally {
    identityCreation.allowed = false;
  }
}

/** UNLOCK_REQUIRED → BOOTSTRAPPING → READY（:8026-8035）。錯誤口令回 EC_EPORK_V1_AUTH_FAILED 並維持鎖定、不建立 keyRef。 */
async function credentialUnlock(payload: Record<string, unknown>) {
  const { accountId, deviceId, key } = vaultIds(payload);
  if (durable.status === "ready") {
    if (durable.accountId !== accountId || durable.deviceId !== deviceId) throw new Error("EC_INVALID_REQUEST");
    return vaultInfo(durable.hasIdentity);
  }
  const file = await envelopeFor(key);
  if (!file) throw new Error("EC_INVALID_REQUEST");
  // PREVIEW RECOVERY-1（R4）：資料庫已不存在時不解鎖（否則會建立空資料庫並在其中產生新身分）。
  if (!await deviceStoreExists(key).catch(() => true)) throw new Error("EC_INVALID_REQUEST");
  const rk = await openEpork(file, payload.credential);
  const unlocked = await unlockWithRoot(rk, accountId, deviceId, { requireExisting: true });
  return vaultInfo(unlocked.restored, unlocked.poisonedDps);
}

async function resumeRegistration(payload: Record<string, unknown>) {
  const { accountId, deviceId, key } = vaultIds(payload);
  const file = await envelopeFor(key);
  if (!file) throw new Error("EC_INVALID_REQUEST");
  const rk = await openEpork(file, payload.credential);
  await unlockWithRoot(rk, accountId, deviceId, { requireExisting: true });
  const record = await durable.store!.getRecord("profile", "pending-enrollment");
  if (!record) throw new Error("EC_INVALID_REQUEST");
  const { resumeKey } = await durable.store!.unseal<{ resumeKey: string }>("profile", record);
  return { identityPublicBase64: b64(device.identityPublic!), resumeKey };
}

// ── PREVIEW — ALPHA-1-RECOVERY-1-20261107：忘記口令（R2）──────────────────────────────────────────────────────
// 以 24 詞重建 RK → 推 DSK 驗封裝檢查值與設備身分（不改寫任何 DSK 記錄）→ 以新口令封裝新 .epork，CAS 取代信封 → 正常載入。
// 不重新 genesis、不改 device_id 與身分。錯誤助記詞計入持久退避（5 秒起倍增、上限 300 秒），未到時間即 EC_RATE_LIMITED 且不嘗試。
const RESET_BACKOFF_BASE_MS = 5_000;
const RESET_BACKOFF_MAX_MS = 300_000;

async function throttleFor(key: string) {
  try { return await readRecoveryThrottle(key); } catch { throw new Error("EC_RATCHET_STATE_PERSISTENCE_FAILED"); }
}

async function recoveryThrottle(payload: Record<string, unknown>) {
  const { key } = vaultIds(payload);
  return { retryAfterMs: Math.max(0, (await throttleFor(key)).notBeforeMs - Date.now()) };
}

/** 以候選 RK 推得的 DSK 打開封裝檢查值與設備身分記錄；不符即 EC_MNEMONIC_VERIFICATION_FAILED。只讀、不建立資料庫。 */
async function verifyRootAgainstStore(rk: Uint8Array, accountId: string, deviceId: string): Promise<void> {
  const name = durableDatabaseName(accountId, deviceId);
  if (!await deviceStoreExists(name).catch(() => false)) throw new Error("EC_MNEMONIC_VERIFICATION_FAILED");
  let store: DurableStore;
  try { store = await DurableStore.open(name, await deriveDeviceSealKey(rk, accountId, deviceId)); } catch { throw new Error("EC_RATCHET_STATE_PERSISTENCE_FAILED"); }
  try {
    const [check, profile] = await Promise.all([store.getRecord("profile", "seal-check"), store.getRecord("profile", "device")]);
    if (!check || !profile) throw new Error("EC_MNEMONIC_VERIFICATION_FAILED");
    const opened = await Promise.all([store.unseal<{ check?: unknown }>("profile", check), store.unseal<{ identitySeedPriv: string }>("profile", profile)]).catch(() => null);
    if (!opened || opened[0].check !== SEAL_CHECK) throw new Error("EC_MNEMONIC_VERIFICATION_FAILED");
    const seed = unb64(opened[1].identitySeedPriv);
    const matches = b64(ed25519.getPublicKey(seed)) === profile.pub.identityPublicBase64 && profile.pub.accountId === accountId && profile.pub.deviceId === deviceId;
    seed.fill(0);
    if (!matches) throw new Error("EC_MNEMONIC_VERIFICATION_FAILED");
  } finally {
    store.close();
  }
}

async function credentialResetPhrase(payload: Record<string, unknown>) {
  const { accountId, deviceId, key } = vaultIds(payload);
  if (durable.status === "ready" || genesis.rk || linkFlow.rk) throw new Error("EC_INVALID_REQUEST");
  const throttle = await throttleFor(key);
  if (throttle.notBeforeMs > Date.now()) throw new Error("EC_RATE_LIMITED");
  const { bytes } = credentialBytes(payload.credential);
  const file = await envelopeFor(key);
  if (!file) { bytes.fill(0); throw new Error("EC_INVALID_REQUEST"); }
  if (!await acquireDeviceWriteLock(deviceId)) { bytes.fill(0); throw new Error("EC_WORKER_KEYREF_INVALIDATED"); }
  let rk: Uint8Array | null = null;
  try {
    rk = phraseSeed(parsePhrase(payload.phrase));
    await verifyRootAgainstStore(rk, accountId, deviceId);
  } catch (error) {
    rk?.fill(0); bytes.fill(0);
    if (!(error instanceof Error) || error.message !== "EC_MNEMONIC_VERIFICATION_FAILED") throw error;
    const failures = throttle.failures + 1;
    await writeRecoveryThrottle(key, { failures, notBeforeMs: Date.now() + Math.min(RESET_BACKOFF_BASE_MS * 2 ** (failures - 1), RESET_BACKOFF_MAX_MS) }).catch(() => undefined);
    throw error;
  }
  await writeRecoveryThrottle(key, null).catch(() => undefined);
  const epork = await sealEpork(rk, bytes);
  let replaced = false;
  try { replaced = await replaceRkEnvelope(key, file, epork); } catch { replaced = false; }
  if (!replaced) { rk.fill(0); throw new Error("EC_RATCHET_STATE_PERSISTENCE_FAILED"); }
  const unlocked = await unlockWithRoot(rk, accountId, deviceId, { requireExisting: true });
  return vaultInfo(unlocked.restored, unlocked.poisonedDps);
}

// ── PREVIEW — ALPHA-1-UX-1-20261107（U2）：已解鎖時修改解鎖口令 ─────────────────────────────────────────────────────
// 只能由已解鎖、且為同一設備的 Worker 執行：先檢查新口令文法（§15.5，Argon2id 之前）→ 以目前口令開本機 .epork 信封
// （錯誤即 EC_EPORK_V1_AUTH_FAILED，不區分口令錯或檔案損毀）→ 以新口令新 salt／nonce 重新封裝同一把 RK → CAS 取代信封。
// RK、DSK、DSK 記錄與設備身分全部不變；已匯出的 .epork 仍用匯出時的口令。未簽發；無 secure 宣稱。
async function credentialChange(payload: Record<string, unknown>) {
  const { accountId, deviceId, key } = vaultIds(payload);
  if (durable.status !== "ready" || durable.accountId !== accountId || durable.deviceId !== deviceId) throw new Error("EC_WORKER_KEYREF_INVALIDATED");
  if (!await acquireDeviceWriteLock(deviceId)) throw new Error("EC_WORKER_KEYREF_INVALIDATED");
  const next = credentialBytes(payload.next).bytes;
  const file = await envelopeFor(key);
  if (!file) { next.fill(0); throw new Error("EC_INVALID_REQUEST"); }
  let rk: Uint8Array;
  try { rk = await openEpork(file, payload.current); } catch (error) { next.fill(0); throw error; }
  try {
    // 兩次 Argon2id 之間讓出一次事件迴圈（setTimeout 0，巨集任務）：@noble/hashes 的 asyncTick 只讓出微任務，
    // 健康檢查 ping 只能在兩次之間被處理；不讓出時 ping 要等兩次都算完，可能超過 5 秒而被判定 Worker 遺失。
    await new Promise<void>((resolve) => { setTimeout(resolve, 0); });
    const epork = await sealEpork(rk, next);
    let replaced = false;
    try { replaced = await replaceRkEnvelope(key, file, epork); } catch { replaced = false; }
    if (!replaced) throw new Error("EC_RATCHET_STATE_PERSISTENCE_FAILED");
    return { changed: true };
  } finally {
    rk.fill(0); next.fill(0);
  }
}

// ── PREVIEW — ALPHA-1-RECOVERY-1-20261107：加密備份匯出／匯入（R3）─────────────────────────────────────────────
// 匯出：以口令重開信封取得 RK → 單一 readonly 交易讀出 DSK 封裝記錄原樣（不解封；不含重傳快取 sends 與 outbox）→ .epbak（BEK）
// ＋以同口令新封裝的 .epork（Form B）。匯入（空儲存）：.epbak 結構 → RK（.epork＋口令或 24 詞）→ 指紋與 AEAD → payload 結構
// → 以 DSK 解封並檢查每一筆記錄 → 才寫入（單一交易）→ 信封 → 正常載入。任何一步失敗都不留下資料；已有本機資料即拒絕。
// 所有者裁決「保守續傳」：還原的 DPS 不沿用備份當下的送訊鏈（§5.4 快照回滾失敗關閉）——ns=0 且有 recvRoot 者以新鮮 DH 重算，
// 其餘清除送訊鏈直到對方帶新棘輪公鑰；仍為 prepared 的發起 attempt 轉 superseded。未簽發；無 secure 宣稱。
const BACKUP_FORMAT = "exine-epbak-idb-v1";
const BACKUP_STORES = ["profile", "prekeys", "dps", "attempts", "acceptances", "gates", "history"] as const;
type BackupStores = Record<(typeof BACKUP_STORES)[number], DurableRecord[]>;
type PendingRestore = { rk: Uint8Array; dsk: CryptoKey; accountId: string; deviceId: string; stores: BackupStores; envelope: { header: Uint8Array; key: CryptoKey } };
const restoreFlow = { pending: null as PendingRestore | null };

function cancelRestore(): void {
  restoreFlow.pending?.rk.fill(0);
  restoreFlow.pending = null;
}

async function backupExport(payload: Record<string, unknown>) {
  const file = await envelopeFor(durableDatabaseName(durable.accountId, durable.deviceId));
  if (!file || !durable.store) throw new Error("EC_INVALID_REQUEST");
  const rk = await openEpork(file, payload.credential);
  try {
    let stores: Record<string, DurableRecord[]>;
    try { stores = await durable.store.readStores(BACKUP_STORES); } catch { throw new Error("EC_RATCHET_STATE_PERSISTENCE_FAILED"); }
    stores.profile = stores.profile.filter(record => record.k !== "pending-enrollment");
    const timestampMs = Date.now();
    const plaintext = encoder.encode(JSON.stringify({ format: BACKUP_FORMAT, account_id: durable.accountId, device_id: durable.deviceId, exported_at_ms: timestampMs, stores }));
    let epbak: Uint8Array;
    try { epbak = await sealEpbak(rk, plaintext, { timestampMs }); } finally { plaintext.fill(0); }
    const epork = await sealEpork(rk, credentialBytes(payload.credential).bytes);
    return { epbakBase64: b64(epbak), eporkBase64: b64(epork), backupTimestampMs: timestampMs };
  } finally {
    rk.fill(0);
  }
}

function backupBytes(value: unknown): Uint8Array {
  try { return unb64(requireText(value)); } catch { throw new Error("EC_EPORK_V1_FORMAT_INVALID"); }
}

function backupInspect(payload: Record<string, unknown>) {
  return { backupTimestampMs: parseEpbak(backupBytes(payload.epbakBase64)).timestampMs };
}

/** payload 結構：格式字串、帳號／設備、恰為七個倉庫，每筆記錄 {k, pub, sealed?}。不符即 FORMAT（AEAD 已通過，表示產生端錯誤）。 */
function backupStoresFrom(value: unknown): { accountId: string; deviceId: string; stores: BackupStores } {
  const fail = (): never => { throw new Error("EC_EPORK_V1_FORMAT_INVALID"); };
  const root = value as Record<string, unknown> | null;
  if (!root || root.format !== BACKUP_FORMAT || typeof root.account_id !== "string" || typeof root.device_id !== "string" || !root.account_id || !root.device_id) fail();
  const raw = root!.stores as Record<string, unknown> | null;
  if (!raw || typeof raw !== "object" || Object.keys(raw).sort().join() !== [...BACKUP_STORES].sort().join()) fail();
  const stores = {} as BackupStores;
  for (const name of BACKUP_STORES) {
    const list = raw![name];
    if (!Array.isArray(list)) fail();
    stores[name] = (list as unknown[]).map((entry) => {
      const record = entry as DurableRecord;
      const sealedOk = record?.sealed === undefined || (typeof record.sealed?.iv === "string" && typeof record.sealed?.ct === "string");
      if (!record || typeof record.k !== "string" || !record.k || !record.pub || typeof record.pub !== "object" || !sealedOk) fail();
      return { k: record.k, pub: record.pub, ...(record.sealed ? { sealed: { iv: record.sealed.iv, ct: record.sealed.ct } } : {}) };
    });
  }
  return { accountId: root!.account_id as string, deviceId: root!.device_id as string, stores };
}

/** 寫入前以 DSK 解封全部封裝記錄，並做與 loadDurable 相同的一致性檢查（不動任何全域狀態）。 */
async function validateBackupStores(dsk: CryptoKey, stores: BackupStores, accountId: string, deviceId: string): Promise<void> {
  const open = async <T>(store: StoreName, record: DurableRecord): Promise<T> => { try { return await unsealRecord<T>(dsk, store, record); } catch { throw new Error("EC_EPORK_V1_AUTH_FAILED"); } };
  for (const name of BACKUP_STORES) for (const record of stores[name]) {
    if (record.sealed || (name === "profile" && record.k === "pending-enrollment")) await open(name, record);
  }
  const check = stores.profile.find((record) => record.k === "seal-check");
  const profile = stores.profile.find((record) => record.k === "device");
  if (!check || !profile || (await open<{ check?: unknown }>("profile", check)).check !== SEAL_CHECK) throw new Error("EC_EPORK_V1_AUTH_FAILED");
  const seed = unb64((await open<{ identitySeedPriv: string }>("profile", profile)).identitySeedPriv);
  const identityMatches = b64(ed25519.getPublicKey(seed)) === profile.pub.identityPublicBase64 && profile.pub.accountId === accountId && profile.pub.deviceId === deviceId;
  seed.fill(0);
  if (!identityMatches) throw new Error("EC_EPORK_V1_AUTH_FAILED");
  const dekRecord = stores.profile.find((record) => record.k === "device-encryption");
  if (dekRecord) {
    const dekPriv = unb64((await open<{ deviceEncryptionPriv: string }>("profile", dekRecord)).deviceEncryptionPriv);
    const matches = b64(x25519.getPublicKey(dekPriv)) === dekRecord.pub.deviceEncryptionPublicBase64;
    dekPriv.fill(0);
    if (!matches) throw new Error("EC_EPORK_V1_AUTH_FAILED");
  }
  const pool = stores.prekeys.find((record) => record.k === "pool");
  if (pool) {
    const secret = await open<PoolSecret>("prekeys", pool);
    const pub = pool.pub as PoolPublic;
    const privates = new Map<string, string>([...secret.spk.map((entry) => [`spk:${entry.spkId}`, entry.spkPriv] as const), ...secret.opk.map((entry) => [`opk:${entry.opkId}`, entry.opkPriv] as const)]);
    const expected = [...pub.spk.map((entry) => [`spk:${entry.spkId}`, entry.spkPublicBase64] as const), ...pub.opk.map((entry) => [`opk:${entry.opkId}`, entry.opkPublicBase64] as const)];
    for (const [id, publicBase64] of expected) {
      const privateBase64 = privates.get(id);
      if (!privateBase64) throw new Error("EC_EPORK_V1_AUTH_FAILED");
      const privateKey = unb64(privateBase64);
      const matches = b64(x25519.getPublicKey(privateKey)) === publicBase64;
      privateKey.fill(0);
      if (!matches) throw new Error("EC_EPORK_V1_AUTH_FAILED");
    }
  }
  for (const record of stores.dps) zeroizeSession(sessionFrom(await open<SessionSecret>("dps", record)));
  for (const record of stores.attempts) ledgerFrom(await open<LedgerSecret>("attempts", record));
  for (const record of stores.acceptances) acceptanceFrom(await open<AcceptanceSecret>("acceptances", record));
}

async function backupOpen(payload: Record<string, unknown>) {
  if (durable.status === "ready" || genesis.rk || linkFlow.rk) throw new Error("EC_INVALID_REQUEST");
  cancelRestore();
  const file = backupBytes(payload.epbakBase64);
  parseEpbak(file);
  let rk: Uint8Array | null = null;
  let bytes: Uint8Array | null = null;
  try {
    // .epork 依 §15.5 有序管線（FORMAT → CREDENTIAL → AUTH）；24 詞路徑先檢查新口令文法，再解析助記詞。
    if (payload.eporkBase64 !== undefined) {
      rk = await openEpork(backupBytes(payload.eporkBase64), payload.credential);
      bytes = credentialBytes(payload.credential).bytes;
    } else {
      bytes = credentialBytes(payload.credential).bytes;
      rk = phraseSeed(parsePhrase(payload.phrase));
    }
    const plaintext = await openEpbak(file, rk);
    let snapshot: unknown;
    try { snapshot = JSON.parse(decoder.decode(plaintext)); } catch { throw new Error("EC_EPORK_V1_FORMAT_INVALID"); } finally { plaintext.fill(0); }
    const { accountId, deviceId, stores } = backupStoresFrom(snapshot);
    // 備份不屬於此瀏覽器正要恢復的帳號／設備：無專用碼，借 EC_DEVICE_NOT_FOUND（建議新增已登記）。
    if ((payload.accountId !== undefined && payload.accountId !== accountId) || (payload.deviceId !== undefined && payload.deviceId !== deviceId)) throw new Error("EC_DEVICE_NOT_FOUND");
    const dsk = await deriveDeviceSealKey(rk, accountId, deviceId);
    await validateBackupStores(dsk, stores, accountId, deviceId);
    const header = eporkHeader();
    const key = await eporkKey(bytes, header.slice(6, 22));
    bytes = null;
    restoreFlow.pending = { rk, dsk, accountId, deviceId, stores, envelope: { header, key } };
    rk = null;
    return { accountId, deviceId, backupTimestampMs: parseEpbak(file).timestampMs, historyCount: stores.history.length, conversationCount: stores.dps.length };
  } finally {
    rk?.fill(0); bytes?.fill(0);
  }
}

/** 保守續傳：ns=0 且有 recvRoot → 新鮮 DH 對目前 dhr 重算送訊鏈（線上格式不變）；否則清除送訊鏈，待對方新棘輪公鑰。 */
function sanitizeRestoredSession(state: Session): Session {
  if (state.cks && state.ns === 0 && state.recvRoot) {
    const fresh = randomPair();
    let step: Uint8Array | null = null;
    try { step = hkdf32(ratchetShared(fresh.privateKey, state.dhr), state.recvRoot, rootInfo, 64); } catch { fresh.privateKey.fill(0); }
    if (step) {
      state.dhs.privateKey.fill(0); state.rootKey.fill(0); state.cks.fill(0);
      return { ...state, dhs: fresh, rootKey: step.slice(0, 32), cks: step.slice(32) };
    }
  }
  state.cks?.fill(0);
  return { ...state, cks: null };
}

async function restoreWrites(pending: PendingRestore): Promise<DurableWrite[]> {
  const open = <T>(store: StoreName, record: DurableRecord) => unsealRecord<T>(pending.dsk, store, record);
  const writes: DurableWrite[] = [];
  for (const name of BACKUP_STORES) {
    for (const record of pending.stores[name]) {
      if (name === "profile" && record.k === "pending-enrollment") continue;
      if (name === "dps") {
        const state = sanitizeRestoredSession(sessionFrom(await open<SessionSecret>("dps", record)));
        writes.push(sessionWrite(record.k, state));
        zeroizeSession(state);
      } else if (name === "attempts") {
        // 仍為 prepared 的發起候選保留原容器（可原位元組重送），但其送訊鏈同樣依保守續傳處理。
        const ledger = ledgerFrom(await open<LedgerSecret>("attempts", record));
        for (const attempt of ledger.attempts) if (attempt.candidate) attempt.candidate = sanitizeRestoredSession(attempt.candidate);
        writes.push({ store: "attempts", key: record.k, pub: record.pub, secret: ledgerSecret(ledger) });
      } else {
        writes.push({ store: name, key: record.k, raw: record });
      }
    }
  }
  return writes;
}

async function backupRestoreCommit(payload: Record<string, unknown>) {
  const { accountId, deviceId, key } = vaultIds(payload);
  const pending = restoreFlow.pending;
  if (!pending || pending.accountId !== accountId || pending.deviceId !== deviceId || durable.status !== "locked") throw new Error("EC_INVALID_REQUEST");
  // 只還原到空儲存：已有信封或資料庫即拒絕，不覆寫、不混合。
  if (await envelopeFor(key) || await deviceStoreExists(key).catch(() => true)) throw new Error("EC_INVALID_REQUEST");
  if (!await acquireDeviceWriteLock(deviceId)) throw new Error("EC_WORKER_KEYREF_INVALIDATED");
  let writes: DurableWrite[];
  try { writes = await restoreWrites(pending); } catch { throw new Error("EC_EPORK_V1_AUTH_FAILED"); }
  const epork = await sealEporkWith(pending.rk, pending.envelope.header, pending.envelope.key);
  let store: DurableStore;
  try { store = await DurableStore.open(key, pending.dsk); } catch { throw new Error("EC_RATCHET_STATE_PERSISTENCE_FAILED"); }
  try {
    await store.commit(writes);
  } catch {
    store.close();
    await deleteDeviceStore(key).catch(() => undefined);
    throw new Error("EC_RATCHET_STATE_PERSISTENCE_FAILED");
  }
  store.close();
  try {
    await writeRkEnvelope(key, epork);
  } catch {
    await deleteDeviceStore(key).catch(() => undefined);
    throw new Error("EC_RATCHET_STATE_PERSISTENCE_FAILED");
  }
  restoreFlow.pending = null;
  try {
    const unlocked = await unlockWithRoot(pending.rk, accountId, deviceId, { requireExisting: true });
    return vaultInfo(unlocked.restored, unlocked.poisonedDps);
  } catch (error) {
    durable.status = "locked";
    await discardUnactivatedDevice(key).catch(() => undefined);
    throw error;
  }
}

// ── PREVIEW — ALPHA-1-DEVICE-ADD-1-20261107：§16 Path A／§16.1 場景 A 新增設備 ─────────────────────────────────────
// 新設備：預置自有身分、設備加密金鑰、SPK／OPK 與 OOB（私鑰與 RK 不出 Worker）→ 核准後解 ETV1 匯入 RK → 以本設備口令寫信封並落盤。
// 既有設備：以口令重開信封取得 RK（RK 平時不常駐記憶體）→ 封裝 ETV1 → 以 Device Identity Key 簽核准。
// Bundle 只含 rk_private_seed（L12851-L12856），不含任何舊設備專屬金鑰或棘輪狀態。未簽發；無 secure 宣稱。
const linkFlow = {
  transferRequestId: "", oob: "", accountId: "", deviceId: "", dek: null as Pair | null, rk: null as Uint8Array | null,
  approver: null as { accountId: string; deviceId: string; identityKey: string; transferRequestId: string } | null,
  bundle: null as Record<string, unknown> | null, committed: false,
};

function resetLinkFlow(): void {
  linkFlow.dek?.privateKey.fill(0); linkFlow.rk?.fill(0);
  Object.assign(linkFlow, { transferRequestId: "", oob: "", accountId: "", deviceId: "", dek: null, rk: null, approver: null, bundle: null, committed: false });
  wipeDevice();
}

/** OOB：6 位數，以拒絕取樣避免偏差；只顯示在新設備，不送 ECAS（L12832）。 */
function randomOob(): string {
  const limit = Math.floor(0xffffffff / 1_000_000) * 1_000_000;
  for (;;) {
    const [value] = crypto.getRandomValues(new Uint32Array(1));
    if (value < limit) return String(value % 1_000_000).padStart(6, "0");
  }
}

function fingerprintPair(oldDek: Uint8Array, newDek: Uint8Array) {
  return { oldDeviceKey: keyFingerprint(oldDek), newDeviceKey: keyFingerprint(newDek) };
}

type PairedDevice = {
  account_id: string; transfer_request_id: string;
  approver_device_id: string; approver_identity_key: string;
  new_device_id: string; new_identity_key: string;
};

function pairWitness(tag: Uint8Array, approval: Uint8Array): Uint8Array {
  return sha256(concat(encoder.encode("ECCP-PAIR-WITNESS-PREVIEW-v1"), tag, approval));
}

function pairStatement(context: PairedDevice, approval: Uint8Array, witness: Uint8Array): Uint8Array {
  return concat(encoder.encode("ECCP-PAIR-DEVICE-ENDORSEMENT-PREVIEW-v1"), encoder.encode(jcsFlat({
    ...context, approval_signature: b64(approval), witness_commitment: b64(sha256(witness)),
  })));
}

function completionPreimage(endorsement: Uint8Array, witness: Uint8Array): Uint8Array {
  return concat(encoder.encode("ECCP-PAIR-COMPLETE-PREVIEW-v1"), endorsement, witness);
}

function verifyPairEndorsement(proof: Record<string, unknown>, expected: PairedDevice): void {
  const invalid = () => new Error("EC_DEVICE_BINDING_INVALID");
  if (expected.approver_device_id === expected.new_device_id || expected.approver_identity_key === expected.new_identity_key
      || Object.entries(expected).some(([key, value]) => proof[key] !== value)) throw invalid();
  const signer = canonicalB64u(expected.approver_identity_key, 32);
  const subject = canonicalB64u(expected.new_identity_key, 32);
  const approval = canonicalB64u(proof.approval_signature, 64);
  const endorsement = canonicalB64u(proof.endorsement_signature, 64);
  const witness = canonicalB64u(proof.completion_witness, 32);
  const completion = canonicalB64u(proof.completion_signature, 64);
  if (!signer || !subject || !approval || !endorsement || !witness || !completion
      || b64(sha256(witness)) !== proof.witness_commitment
      || !ed25519.verify(endorsement, pairStatement(expected, approval, witness), signer, { zip215: false })
      || !ed25519.verify(completion, completionPreimage(endorsement, witness), subject, { zip215: false })) throw invalid();
}

// The local signing key and the joining device's confirmation establish this direct pairing.
async function confirmPairedDevice(payload: Record<string, unknown>) {
  const proof = payload.proof as Record<string, unknown> | null;
  if (!proof || !device.identityPublic || !durable.store) throw new Error("EC_DEVICE_BINDING_INVALID");
  const context = {
    account_id: device.accountId, approver_device_id: device.deviceId, approver_identity_key: b64(device.identityPublic),
    new_device_id: requireText(payload.deviceId), new_identity_key: requireText(proof.new_identity_key),
    transfer_request_id: requireText(payload.transferRequestId),
  };
  verifyPairEndorsement(proof, context);
  const key = `paired-device-v1/${context.new_device_id}`;
  const stored = await durable.store.getRecord("profile", key);
  if (stored) {
    const prior = await durable.store.unseal<PairedDevice>("profile", stored);
    if (Object.entries(context).some(([k, v]) => prior[k as keyof PairedDevice] !== v)) throw new Error("EC_DEVICE_BINDING_INVALID");
  } else {
    await durable.store.commit([{ store: "profile", key, pub: {}, secret: context }]);
  }
  return { verified: true };
}

type RoomPeerPin = {
  version: 1; purpose: "room_peer_pin"; source: "direct_oob"; source_id: string; opaque_room_ref: string;
  signer_account_id: string; signer_device_id: string; signer_ik: string;
  subject_account_id: string; subject_device_id: string; subject_ik: string; signature: string;
};
type LiveDevice = { account_id: string; device_id: string; identity_key: string };
const roomPinDomain = encoder.encode("ECCP-ROOM-PEER-PIN-PREVIEW-v1");
const transientRoomPins = new Map<string, RoomPeerPin>();
const bindingFailure = (): never => { throw new Error("EC_DEVICE_BINDING_INVALID"); };

function pinRecordKey(room: string, account: string, id: string): string {
  return "room-pin-v1/" + b64(sha256(encoder.encode(JSON.stringify([room, account, id]))));
}

async function sealedProfile<T>(key: string): Promise<T | null> {
  if (!durable.store) return null;
  const row = await durable.store.getRecord("profile", key);
  return row ? durable.store.unseal<T>("profile", row) : null;
}

async function readDirectPin(room: string, account: string, id: string): Promise<RoomPeerPin | null> {
  const key = pinRecordKey(room, account, id);
  return durable.store ? sealedProfile<RoomPeerPin>(key) : transientRoomPins.get(key) ?? null;
}

function validRoomPin(pin: RoomPeerPin, signer: LiveDevice, subject: LiveDevice, room: string): boolean {
  if (!pin || pin.version !== 1 || pin.source !== "direct_oob" || pin.purpose !== "room_peer_pin"
      || pin.opaque_room_ref !== room || pin.signer_account_id !== signer.account_id
      || pin.signer_device_id !== signer.device_id || pin.signer_ik !== signer.identity_key
      || pin.subject_account_id !== subject.account_id || pin.subject_device_id !== subject.device_id
      || pin.subject_ik !== subject.identity_key || Object.keys(pin).length !== 12) return false;
  const signature = canonicalB64u(pin.signature, 64), publicKey = canonicalB64u(signer.identity_key, 32);
  if (!signature || !publicKey) return false;
  try {
    uuidV7Bytes(pin.source_id);
    const { signature: unused, ...fields } = pin;
    return ed25519.verify(signature, concat(roomPinDomain, encoder.encode(jcsFlat(fields))), publicKey, { zip215: false });
  } catch { return false; }
}

function localIdentity(): LiveDevice {
  ensureDevice();
  return { account_id: device.accountId, device_id: device.deviceId, identity_key: b64(device.identityPublic!) };
}

// This operation is called only for an explicitly supplied out-of-band contact.
// Network bundles and received credentials go through resolveRoomIdentity instead.
async function confirmRoomPin(payload: Record<string, unknown>) {
  const room = payload.conversationId, account = payload.peerAccountId, id = payload.peerDeviceId, ik = payload.peerIdentityKey;
  if (!acceptanceRoomRef(room) || !acceptanceDeviceId(account) || !acceptanceDeviceId(id)
      || typeof ik !== "string" || !canonicalB64u(ik, 32) || id === device.deviceId) return bindingFailure();
  const signer = localIdentity(), subject = { account_id: account, device_id: id, identity_key: ik };
  if (payload.initialMessageBase64 !== undefined) {
    const initial = parseInitialMessageV2(unb64(requireText(payload.initialMessageBase64)));
    if (b64(initial.identity) !== ik) return bindingFailure();
  }
  const key = pinRecordKey(room, account, id);
  return withDpsLock(key, async () => {
    const previous = await readDirectPin(room, account, id);
    if (previous) {
      if (!validRoomPin(previous, signer, subject, room)) return bindingFailure();
      return previous;
    }
    const fields = { version: 1, source: "direct_oob", purpose: "room_peer_pin", source_id: newIdempotencyKeyV7(), opaque_room_ref: room,
      signer_account_id: signer.account_id, signer_device_id: signer.device_id, signer_ik: signer.identity_key,
      subject_account_id: account, subject_device_id: id, subject_ik: ik } as const;
    const pin = { ...fields, signature: b64(ed25519.sign(concat(roomPinDomain, encoder.encode(jcsFlat(fields))), device.identitySeed!)) };
    if (durable.store) {
      try { await durable.store.commit([{ store: "profile", key, pub: {}, secret: pin }]); }
      catch { throw new Error("EC_RATCHET_STATE_PERSISTENCE_FAILED"); }
    } else transientRoomPins.set(key, pin);
    return pin;
  });
}

async function localPairAnchor(sibling: LiveDevice, self: LiveDevice): Promise<boolean> {
  if (sibling.account_id !== self.account_id || sibling.device_id === self.device_id || sibling.identity_key === self.identity_key) return false;
  const parent = await sealedProfile<{accountId: string; deviceId: string; identityKey: string; localDeviceId: string; localIdentityKey: string}>("pairing-approver-v1");
  if (parent?.localDeviceId === self.device_id && parent.localIdentityKey === self.identity_key && parent.accountId === self.account_id
      && parent.deviceId === sibling.device_id && parent.identityKey === sibling.identity_key) return true;
  const child = await sealedProfile<PairedDevice>("paired-device-v1/" + sibling.device_id);
  return child?.account_id === self.account_id && child.approver_device_id === self.device_id
    && child.approver_identity_key === self.identity_key && child.new_device_id === sibling.device_id && child.new_identity_key === sibling.identity_key;
}

async function resolveRoomIdentity(payload: Record<string, unknown>): Promise<LiveDevice> {
  const room = payload.conversationId, peerAccount = payload.peerAccountId, peerId = payload.peerDeviceId;
  const material = payload.trust as { devices?: LiveDevice[]; pins?: RoomPeerPin[]; pair?: Record<string, unknown> } | undefined;
  const self = localIdentity();
  if (!acceptanceRoomRef(room) || !acceptanceDeviceId(peerAccount) || !acceptanceDeviceId(peerId)
      || peerId === self.device_id || !material || !Array.isArray(material.devices) || !Array.isArray(material.pins)) return bindingFailure();
  const devices = material.devices;
  const find = (account: string, id: string) => {
    const matches = devices.filter(d => d?.account_id === account && d.device_id === id);
    return matches.length === 1 && canonicalB64u(matches[0].identity_key, 32) ? matches[0] : null;
  };
  const target = find(peerAccount, peerId);
  if (!target || find(self.account_id, self.device_id)?.identity_key !== self.identity_key) return bindingFailure();
  if ((payload.trust as Record<string, unknown>).directOnly === true) {
    const pin = await readDirectPin(room, peerAccount, peerId);
    if (!pin || !validRoomPin(pin, self, target, room)) return bindingFailure();
    return target;
  }
  const authenticated = async (who: LiveDevice): Promise<boolean> => {
    const direct = await readDirectPin(room, who.account_id, who.device_id);
    if (direct) return validRoomPin(direct, self, who, room);
    if (who.account_id === self.account_id) return localPairAnchor(who, self);
    for (const pin of material.pins!) {
      if (pin?.subject_account_id !== who.account_id || pin.subject_device_id !== who.device_id) continue;
      const signer = find(self.account_id, pin.signer_device_id);
      if (signer && await localPairAnchor(signer, self) && validRoomPin(pin, signer, who, room)) return true;
    }
    return false;
  };
  if (await authenticated(target)) return target;
  const proof = material.pair;
  if (!proof || proof.account_id !== target.account_id || typeof proof.approver_device_id !== "string"
      || typeof proof.transfer_request_id !== "string") return bindingFailure();
  const signer = find(target.account_id, proof.approver_device_id);
  if (!signer || !(signer.device_id === self.device_id && signer.account_id === self.account_id
      || await authenticated(signer))) return bindingFailure();
  verifyPairEndorsement(proof, { account_id: peerAccount, transfer_request_id: proof.transfer_request_id,
    approver_device_id: signer.device_id, approver_identity_key: signer.identity_key, new_device_id: peerId, new_identity_key: target.identity_key });
  return target;
}

async function linkNewPrepare(payload: Record<string, unknown>) {
  const { accountId, deviceId } = vaultIds(payload);
  if (durable.status !== "locked" || genesis.rk) throw new Error("EC_INVALID_REQUEST");
  resetLinkFlow();
  const bundle = await createDeviceInMemory({ accountId, deviceId });
  linkFlow.accountId = accountId; linkFlow.deviceId = deviceId;
  linkFlow.dek = randomPair();
  linkFlow.transferRequestId = newIdempotencyKeyV7();
  linkFlow.oob = randomOob();
  linkFlow.bundle = JSON.parse(JSON.stringify(bundle)) as Record<string, unknown>;
  return { transferRequestId: linkFlow.transferRequestId, oob: linkFlow.oob, deviceEncryptionKeyPublicBase64: b64(linkFlow.dek.publicKey), bundle };
}

function linkNewTranscript(payload: Record<string, unknown>): { t112: Uint8Array; approverDek: Uint8Array } {
  if (!linkFlow.dek) throw new Error("EC_INVALID_REQUEST");
  const approverDek = requireBytes(payload.approverDekBase64, 32);
  return { approverDek, t112: transcript112({ transferRequestId: linkFlow.transferRequestId, oldDeviceId: requireText(payload.approverDeviceId), newDeviceId: linkFlow.deviceId, oldDek: approverDek, newDek: linkFlow.dek.publicKey }) };
}

function linkNewView(payload: Record<string, unknown>) {
  const { t112, approverDek } = linkNewTranscript(payload);
  return { sas: sas12(t112), fingerprints: fingerprintPair(approverDek, linkFlow.dek!.publicKey) };
}

/** 依序五段驗證 ETV1（device-link-crypto）→ 暫存 RK（待本設備口令落盤）→ 回傳金鑰確認標籤。 */
async function linkNewOpen(payload: Record<string, unknown>) {
  linkFlow.rk?.fill(0);
  linkFlow.rk = null;
  linkFlow.approver = null;
  const { t112, approverDek } = linkNewTranscript(payload);
  let etv1: Uint8Array;
  try { etv1 = unb64(requireText(payload.etv1Base64)); } catch { throw new Error("EC_ETV1_FORMAT_INVALID"); }
  validateEtv1AContext(etv1, t112);
  const approverIdentity = requireBytes(payload.approverIdentityBase64, 32);
  const secret = linkSharedSecret(linkFlow.dek!.privateKey, approverDek);
  try {
    const rk = await openEtv1A({ etv1, expectedT112: t112, sharedSecret: secret, oob: linkFlow.oob });
    try {
      const tag = confirmationTag(secret, t112, linkFlow.oob, device.identityPublic!, approverIdentity);
      const approverDeviceId = requireText(payload.approverDeviceId);
      const signature = canonicalB64u(payload.approvalSignature, 64);
      const signed = approvalPreimage({
        account_id: linkFlow.accountId, new_device_id: linkFlow.deviceId, approver_device_id: approverDeviceId,
        transfer_request_id: linkFlow.transferRequestId, approver_device_encryption_key_public: b64(approverDek),
        new_device_encryption_key_public: b64(linkFlow.dek!.publicKey), new_identity_key_public: b64(device.identityPublic!),
        etv1_sha256: b64(sha256(etv1)), approved_at_ms: requireUint(payload.approvedAtMs, Number.MAX_SAFE_INTEGER),
        confirmation_commitment: b64(confirmationCommitment(tag)),
      });
      if (!signature || !ed25519.verify(signature, signed, approverIdentity, { zip215: false }))
        throw new Error("EC_INVITE_SIGNATURE_INVALID");
      let completionSignature: string | undefined;
      if (payload.endorsementSignature !== undefined) {
        const endorsement = canonicalB64u(payload.endorsementSignature, 64);
        const witness = pairWitness(tag, signature);
        const statement = pairStatement({
          account_id: linkFlow.accountId, transfer_request_id: linkFlow.transferRequestId,
          approver_device_id: approverDeviceId, approver_identity_key: b64(approverIdentity),
          new_device_id: linkFlow.deviceId, new_identity_key: b64(device.identityPublic!),
        }, signature, witness);
        if (!endorsement || !ed25519.verify(endorsement, statement, approverIdentity, { zip215: false }))
          throw new Error("EC_INVITE_SIGNATURE_INVALID");
        completionSignature = b64(ed25519.sign(completionPreimage(endorsement, witness), device.identitySeed!));
      }
      linkFlow.approver = { accountId: linkFlow.accountId, deviceId: approverDeviceId, identityKey: b64(approverIdentity), transferRequestId: linkFlow.transferRequestId };
      linkFlow.rk = rk.slice();
      return { confirmationTag: b64(tag), completionSignature };
    } finally { rk.fill(0); }
  } finally {
    secret.fill(0);
  }
}

/** 新設備先在空庫以同一交易保存金鑰與配對錨點，再發布可解鎖信封。 */
async function linkNewCommit(payload: Record<string, unknown>) {
  if (linkFlow.committed && durable.status === "ready") return { identityPublicBase64: b64(device.identityPublic!) };
  const { bytes } = credentialBytes(payload.credential);
  const { rk, dek, accountId, deviceId } = linkFlow;
  const key = durableDatabaseName(accountId, deviceId);
  const approver = linkFlow.approver;
  if (!rk || !dek || !approver || !device.identitySeed || durable.status !== "locked") { bytes.fill(0); throw new Error("EC_INVALID_REQUEST"); }
  if (!await acquireDeviceWriteLock(deviceId)) { bytes.fill(0); throw new Error("EC_WORKER_KEYREF_INVALIDATED"); }
  let store: DurableStore | undefined;
  try {
    if (await deviceStoreExists(key) || await readRkEnvelope(key)) throw new Error("EC_INVALID_REQUEST");
    const epork = await sealEpork(rk, bytes);
    store = await DurableStore.open(key, await deriveDeviceSealKey(rk, accountId, deviceId));
    await store.commit(() => [
      { store: "profile", key: "seal-check", pub: {}, secret: { check: SEAL_CHECK } },
      { store: "profile", key: "device-encryption", pub: { deviceEncryptionPublicBase64: b64(dek.publicKey) }, secret: { deviceEncryptionPriv: b64(dek.privateKey) } },
      { store: "profile", key: "pairing-approver-v1", pub: {}, secret: { ...approver, localDeviceId: deviceId, localIdentityKey: b64(device.identityPublic!) } },
      profileWrite(linkFlow.bundle),
      poolWrite(),
    ]);
    await writeRkEnvelope(key, epork);
  } catch (error) {
    if (store) {
      store.close();
      await deleteDeviceStore(key).catch(() => undefined);
    }
    if (error instanceof Error && error.message === "EC_INVALID_REQUEST") throw error;
    throw new Error("EC_RATCHET_STATE_PERSISTENCE_FAILED");
  } finally {
    bytes.fill(0);
  }
  Object.assign(durable, { store, accountId, deviceId, bundle: linkFlow.bundle, dekPublic: b64(dek.publicKey), hasIdentity: true, status: "ready" });
  rk.fill(0); linkFlow.rk = null;
  dek.privateKey.fill(0); linkFlow.dek = null;
  linkFlow.committed = true;
  return { identityPublicBase64: b64(device.identityPublic!) };
}

/** 伺服器明確拒絕啟用（complete 4xx）：移除本次剛寫入的信封與資料庫。呼叫端隨後換新 Worker。 */
async function linkNewDiscard() {
  const { accountId, deviceId, committed } = linkFlow;
  if (committed) {
    durable.store?.close();
    durable.store = null;
    durable.status = "locked";
    await discardUnactivatedDevice(durableDatabaseName(accountId, deviceId));
  }
  resetLinkFlow();
  return { discarded: committed };
}

function linkApproverTranscript(payload: Record<string, unknown>): { t112: Uint8Array; newDek: Uint8Array; oldDek: Uint8Array } {
  if (!durable.dekPublic) throw new Error("EC_INVALID_REQUEST");
  const newDek = requireBytes(payload.newDekBase64, 32);
  const oldDek = unb64(durable.dekPublic);
  return { newDek, oldDek, t112: transcript112({ transferRequestId: requireText(payload.transferRequestId), oldDeviceId: durable.deviceId, newDeviceId: requireText(payload.newDeviceId), oldDek, newDek }) };
}

function linkApproverView(payload: Record<string, unknown>) {
  const { t112, oldDek, newDek } = linkApproverTranscript(payload);
  return { sas: sas12(t112), fingerprints: fingerprintPair(oldDek, newDek) };
}

async function linkApproverSeal(payload: Record<string, unknown>) {
  const { t112, oldDek, newDek } = linkApproverTranscript(payload);
  const newIdentity = requireBytes(payload.newIdentityBase64, 32);
  const oob = typeof payload.oob === "string" && /^\d{6}$/u.test(payload.oob) ? payload.oob : null;
  const approvedAtMs = requireUint(payload.approvedAtMs, Number.MAX_SAFE_INTEGER);
  if (oob === null || !device.identitySeed || !device.identityPublic) throw new Error("EC_INVALID_REQUEST");
  const file = await envelopeFor(durableDatabaseName(durable.accountId, durable.deviceId));
  if (!file) throw new Error("EC_INVALID_REQUEST");
  const rk = await openEpork(file, payload.credential);
  let dekPriv: Uint8Array | null = null;
  let secret: Uint8Array | null = null;
  let key: Uint8Array | null = null;
  let bundle: Uint8Array | null = null;
  try {
    const record = await durable.store!.getRecord("profile", "device-encryption");
    if (!record) throw new Error("EC_INVALID_REQUEST");
    dekPriv = unb64((await durable.store!.unseal<{ deviceEncryptionPriv: string }>("profile", record)).deviceEncryptionPriv);
    secret = linkSharedSecret(dekPriv, newDek);
    if (secret.every((byte) => byte === 0)) throw new Error("EC_ETV1_ALL_ZERO_DH");
    key = transferKey(secret, t112, oob);
    bundle = encodeKeystoreBundle(rk);
    const etv1 = await sealEtv1A({ t112, key, plaintext: bundle });
    const tag = confirmationTag(secret, t112, oob, newIdentity, device.identityPublic);
    const commitment = b64(confirmationCommitment(tag));
    const signature = ed25519.sign(approvalPreimage({
      account_id: durable.accountId,
      approver_device_id: durable.deviceId,
      new_device_id: requireText(payload.newDeviceId),
      transfer_request_id: requireText(payload.transferRequestId),
      approver_device_encryption_key_public: b64(oldDek),
      new_device_encryption_key_public: b64(newDek),
      new_identity_key_public: b64(newIdentity),
      etv1_sha256: b64(sha256(etv1)),
      confirmation_commitment: commitment,
      approved_at_ms: approvedAtMs,
    }), device.identitySeed);
    const witness = pairWitness(tag, signature);
    const statement = pairStatement({
      account_id: durable.accountId, transfer_request_id: requireText(payload.transferRequestId),
      approver_device_id: durable.deviceId, approver_identity_key: b64(device.identityPublic),
      new_device_id: requireText(payload.newDeviceId), new_identity_key: b64(newIdentity),
    }, signature, witness);
    return { transfer_request_id: requireText(payload.transferRequestId), approved_at_ms: approvedAtMs,
      confirmation_commitment: commitment, etv1: b64(etv1), approval_signature: b64(signature),
      witness_commitment: b64(sha256(witness)), endorsement_signature: b64(ed25519.sign(statement, device.identitySeed)) };
  } finally {
    rk.fill(0); dekPriv?.fill(0); secret?.fill(0); key?.fill(0); bundle?.fill(0);
  }
}

async function handle(request: Request): Promise<unknown> {
  if (request.op === "ping") return { pong: true };
  if (request.op === "link-new-prepare") return linkNewPrepare(request.payload ?? {});
  if (request.op === "link-new-view") return linkNewView(request.payload ?? {});
  if (request.op === "link-new-open") return linkNewOpen(request.payload ?? {});
  if (request.op === "link-new-commit") return linkNewCommit(request.payload ?? {});
  if (request.op === "link-new-discard") return linkNewDiscard();
  if (request.op === "hs1-observe-writes" && TEST_HOOKS_ENABLED) { observeDeviceWrites(); return { observing: true }; }
  if (request.op === "device-write-lock") return { acquired: await acquireDeviceWriteLock(requireText(request.payload?.deviceId)) };
  if (request.op === "credential-check") { const { bytes, kind } = credentialBytes(request.payload?.credential); bytes.fill(0); return { valid: true, kind }; }
  if (request.op === "vault-status") return vaultStatus(request.payload ?? {});
  if (request.op === "registration-resume") return resumeRegistration(request.payload ?? {});
  if (request.op === "registration-device") return registrationDevice(requireText(request.payload?.accountId));
  if (request.op === "genesis-prepare") return genesisPrepare(request.payload ?? {});
  if (request.op === "genesis-phrase-show") return genesisPhraseShow();
  if (request.op === "genesis-quiz-start") return genesisQuizStart();
  if (request.op === "genesis-quiz-answer") return genesisQuizAnswer(request.payload ?? {});
  if (request.op === "genesis-phrase-reset") { requireUnverifiedGenesis(); foolproofReset(); return { reset: true }; }
  if (request.op === "genesis-commit") return genesisCommit(request.payload ?? {});
  if (request.op === "credential-unlock") return credentialUnlock(request.payload ?? {});
  if (request.op === "credential-reset-phrase") return credentialResetPhrase(request.payload ?? {});
  if (request.op === "credential-change") return credentialChange(request.payload ?? {});
  if (request.op === "recovery-throttle") return recoveryThrottle(request.payload ?? {});
  if (request.op === "backup-inspect") return backupInspect(request.payload ?? {});
  if (request.op === "backup-open") return backupOpen(request.payload ?? {});
  if (request.op === "backup-restore-commit") return backupRestoreCommit(request.payload ?? {});
  if (request.op === "backup-cancel") { cancelRestore(); return { cancelled: true }; }
  // PREVIEW N-01b：以 32 位元組秘密直接解鎖只保留給測試頁 Worker；正式介面只能經口令信封開機（§7.3 :8017-8021）。
  if (request.op === "storage-unlock") {
    if (!TEST_HOOKS_ENABLED) throw new Error("EC_CRYPTO_TASK_UNIMPLEMENTED");
    return storageUnlock(request.payload ?? {});
  }
  if (STRICT_VAULT && durable.status !== "ready") throw new Error("EC_WORKER_KEYREF_INVALIDATED");
  if (durable.status === "ready") assertDeviceWriteLock();
  if (request.op === "registration-pending" || request.op === "registration-finalize") {
    const { accountId, deviceId } = vaultIds(request.payload ?? {});
    if (durable.status !== "ready" || !durable.store || accountId !== durable.accountId || deviceId !== durable.deviceId)
      throw new Error("EC_WORKER_KEYREF_INVALIDATED");
    if (request.op === "registration-pending") return Boolean(await durable.store.getRecord("profile", "pending-enrollment"));
    const abortAfterPuts = TEST_HOOKS_ENABLED && durable.testFault === "abort-registration-finalize";
    if (abortAfterPuts) durable.testFault = null;
    await durable.store.commit([{ store: "profile", key: "pending-enrollment", remove: true }], { abortAfterPuts });
    return {};
  }
  if (request.op === "durable-test-arm") return durableTestArm(request.payload ?? {});
  // PREVIEW N-01a：解鎖嘗試失敗後進入 UNLOCK_REQUIRED（:8025-8031），除公開狀態查詢外一律拒絕，不退回記憶體路徑重生身分。
  if (durable.status === "unlock_required" && request.op !== "get-prekey-public-state") throw new Error("EC_WORKER_KEYREF_INVALIDATED");
  if (request.op === "sign-sovereign-accept") return signSovereignAccept(request.payload ?? {});
  if (request.op === "backup-export") { if (durable.status !== "ready") throw new Error("EC_WORKER_KEYREF_INVALIDATED"); return backupExport(request.payload ?? {}); }
  if (request.op === "link-approver-view") return linkApproverView(request.payload ?? {});
  if (request.op === "link-confirm-device") return confirmPairedDevice(request.payload ?? {});
  if (request.op === "link-approver-seal") return linkApproverSeal(request.payload ?? {});
  if (request.op === "history-list") return historyList(request.payload ?? {});
  if (request.op === "outgoing-save") return saveOutgoing(request.payload ?? {});
  if (request.op === "outgoing-cancel") return cancelOutgoing(request.payload ?? {});
  if (request.op === "outgoing-list") return listOutgoing(request.payload ?? {});
  if (request.op === "history-lookup") return historyLookup(request.payload ?? {});
  if (request.op === "history-record-sent") return historyRecordSent(request.payload ?? {});
  if (request.op === "history-page") return historyPage(request.payload ?? {});
  if (request.op === "history-summary") return historySummary(request.payload ?? {});
  if (request.op === "envelope-ack-sign") return signEnvelopeAck(request.payload ?? {});
  if (request.op === "dps-has") return dpsHas(request.payload ?? {});
  if (request.op === "room-pin-confirm") return confirmRoomPin(request.payload ?? {});
  if (request.op === "room-pin-read") {
    const p = request.payload ?? {};
    return readDirectPin(requireText(p.conversationId), requireText(p.peerAccountId), requireText(p.peerDeviceId));
  }
  if (request.op === "room-pin-check-initial") {
    const p = request.payload ?? {};
    const room = requireText(p.conversationId), account = requireText(p.peerAccountId), id = requireText(p.peerDeviceId);
    const pin = await readDirectPin(room, account, id);
    const ik = b64(parseInitialMessageV2(unb64(requireText(p.initialMessageBase64))).identity);
    if (!pin || !validRoomPin(pin, localIdentity(), { account_id: account, device_id: id, identity_key: ik }, room)) return bindingFailure();
    return { verified: true };
  }
  if (request.op === "room-trust-verify") { await resolveRoomIdentity(request.payload ?? {}); return { verified: true }; }
  if (request.op === "dps-initiate") return dpsInitiate(request.payload ?? {});
  if (request.op === "dps-allocate-attempt") return dpsAllocateAttempt(request.payload ?? {});
  if (request.op === "dps-accept-initial") return dpsAcceptInitial(request.payload ?? {});
  if (request.op === "dps-sign-acceptance-receipt" && !STRICT_VAULT) return dpsSignAcceptanceReceipt(request.payload ?? {});
  if (request.op === "dps-prepare-acceptance-receipt") return dpsPrepareAcceptanceReceipt(request.payload ?? {});
  if (request.op === "dps-apply-acceptance-receipt") return dpsApplyAcceptanceReceipt(request.payload ?? {});
  if (request.op === "dps-receipt-state") return dpsReceiptState(request.payload ?? {});
  if (request.op === "dps-winning-acceptance-delivery") return dpsWinningAcceptanceDelivery(request.payload ?? {});
  if (request.op === "dps-attempt-enqueued") return dpsAttemptEnqueued(request.payload ?? {});
  if (request.op === "dps-attempt-state") return dpsAttemptState(request.payload ?? {});
  if (request.op === "dps-encrypt") return dpsEncrypt(request.payload ?? {});
  if (request.op === "dps-decrypt") return dpsDecrypt(request.payload ?? {});
  if (request.op === "dps-skip-stats") return dpsSkipStats(request.payload ?? {});
  if (request.op === "create-device") return createDevice(request.payload ?? {});
  if (request.op === "provision-prekeys") return provisionPreKeys(request.payload ?? {});
  if (request.op === "get-prekey-public-state") return getPreKeyPublicState();
  if (request.op === "prepare-opk-replenishment") return withPoolPersistence(() => prepareOpkReplenishment(request.payload ?? {}));
  if (request.op === "prepare-spk-rotation") return withPoolPersistence(() => prepareSpkRotation(request.payload ?? {}));
  if (request.op === "commit-prekey-upload") return withPoolPersistence(() => commitPreKeyUpload(request.payload ?? {}));
  if (request.op === "initiate") return initiate(request.payload ?? {});
  if (request.op === "respond") return respond(request.payload ?? {});
  if (request.op === "encrypt") return encrypt(request.payload ?? {});
  if (request.op === "decrypt") return decryptOne(request.payload as Record<string, string>);
  if (request.op === "advance") { if (!session) throw new Error("EC_WORKER_KEYREF_INVALIDATED"); await advance(session, unb64(String(request.payload?.remoteDhPublicBase64))); return { ratchetPublicBase64: b64(session.dhs.publicKey) }; }
  throw new Error("EC_CRYPTO_TASK_UNIMPLEMENTED");
}

self.addEventListener("message", (event: MessageEvent<Request>) => {
  const request = event.data;
  void handle(request).then((result) => { const response: Response = { id: request.id, ok: true, result }; self.postMessage(response); }).catch((error: unknown) => { const response: Response = { id: request.id, ok: false, error: error instanceof Error && error.message ? error.message : String(error) }; self.postMessage(response); });
});
