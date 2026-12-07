import { hkdf } from "@noble/hashes/hkdf.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { assertDeviceWriteLock, protectDeviceTransaction, reportDeviceWrite } from "./device-write-lock";

// ── PREVIEW — ALPHA-1-N01A-DURABLE-WORKER-20261102：Worker 內 IndexedDB 持久化層 ─────────────────────────
// 只在 crypto-worker 內使用；主執行緒不載入本模組。私密欄位以 DSK（V7.4 :8324，Local KEK 子金鑰）AES-256-GCM 封裝，
// 隨機 96 位元 IV（:7169 允許隨機 nonce），AAD 綁定物件倉庫名與記錄鍵，防止記錄互換。DSK 只存在 Worker 記憶體
// （non-extractable CryptoKey，:8331），不落盤。多個物件倉庫的寫入一律在單一 readwrite 交易內完成（durability strict）。
// 未簽發；無 secure 宣稱。

export const STORE_NAMES = ["profile", "prekeys", "dps", "attempts", "acceptances", "gates", "sends"] as const;
// PREVIEW MSG-1（ALPHA-1-MSG-HISTORY-ACK-20261103）：本機訊息歷史倉庫。明文只在 DSK 封裝內；pub 只放對話標籤雜湊與伺服器序號。
// 解鎖時 readAll 不讀歷史（歷史只經 history-list 按對話讀取），避免開機時解封整個歷史。
export const HISTORY_STORE = "history" as const;
// PREVIEW RECOVERY-1（ALPHA-1-RECOVERY-1-20261107）：本機稽核 outbox（KEY_EXPORT_VIEWED 等，§12.3 L10294）。只存公開欄位、
// 不轉發；與歷史相同，解鎖時 readAll 不讀。
export const OUTBOX_STORE = "outbox" as const;
const ALL_STORE_NAMES = [...STORE_NAMES, HISTORY_STORE, OUTBOX_STORE] as const;
export type StoreName = (typeof ALL_STORE_NAMES)[number];
export type SealedBox = { iv: string; ct: string };
export type DurableRecord = { k: string; pub: Record<string, unknown>; sealed?: SealedBox };
export type DurableWrite =
  | { store: StoreName; key: string; pub: Record<string, unknown>; secret?: unknown }
  | { store: StoreName; key: string; remove: true }
  // PREVIEW RECOVERY-1：備份還原時把已驗證的 DSK 封裝記錄原樣寫回（同一 RK／帳號／設備 → 同一 DSK）。
  | { store: StoreName; key: string; raw: DurableRecord };
/** 條件寫入：在同一交易內先讀出 guard 記錄，check 為 false 即中止整個交易（:14042-14046「零列結果即不確定」）。 */
export type DurableGuard = { store: StoreName; key: string; check: (current: DurableRecord | undefined) => boolean };

const SCHEMA_VERSION = 3;
const encoder = new TextEncoder();
const decoder = new TextDecoder();
const recordLabel = encoder.encode("exine-durable-record-v1");
const source = (value: Uint8Array): BufferSource => value as unknown as BufferSource;

function concat(...parts: Uint8Array[]): Uint8Array {
  const output = new Uint8Array(parts.reduce((total, part) => total + part.length, 0));
  let offset = 0;
  for (const part of parts) { output.set(part, offset); offset += part.length; }
  return output;
}
function u16(value: number): Uint8Array { return new Uint8Array([(value >>> 8) & 0xff, value & 0xff]); }
function lengthPrefixed(value: string): Uint8Array { const bytes = encoder.encode(value); return concat(u16(bytes.length), bytes); }
function b64(bytes: Uint8Array): string { let value = ""; for (const byte of bytes) value += String.fromCharCode(byte); return btoa(value).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/u, ""); }
function unb64(value: string): Uint8Array { const normalized = value.replaceAll("-", "+").replaceAll("_", "/") + "===".slice((value.length + 3) % 4); return Uint8Array.from(atob(normalized), (char) => char.charCodeAt(0)); }
function hex(bytes: Uint8Array): string { return Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join(""); }

/**
 * Local KEK = RK_DERIVE("epo:local-kek:v1", account_id‖device_id)（:4970、:6938-6949）；
 * DSK = HKDF(Local KEK, salt=SHA-256(device_id_utf8), info="epo:device-seal:v1")（:8324）。
 * unlockSecret 為 RK.private 的替身（介面尚無解鎖流程，N-01b）。context 讀法 B：兩欄各以 U16_BE 長度前綴串接（讀法已登記）。
 */
export async function deriveDeviceSealKey(unlockSecret: Uint8Array, accountId: string, deviceId: string): Promise<CryptoKey> {
  const context = concat(lengthPrefixed(accountId), lengthPrefixed(deviceId));
  const salt = sha256(concat(encoder.encode("ECCP-RK-DERIVE-v1"), u16(context.length), context));
  const localKek = hkdf(sha256, unlockSecret, salt, encoder.encode("epo:local-kek:v1"), 32);
  const dsk = hkdf(sha256, localKek, sha256(encoder.encode(deviceId)), encoder.encode("epo:device-seal:v1"), 32);
  try {
    return await crypto.subtle.importKey("raw", source(dsk), "AES-GCM", false, ["encrypt", "decrypt"]);
  } finally {
    localKek.fill(0);
    dsk.fill(0);
  }
}

/** 每台設備一個資料庫；名稱只含 account/device 的雜湊前綴，不寫入明文帳號。 */
export function durableDatabaseName(accountId: string, deviceId: string): string {
  return `exine-durable-v1-${hex(sha256(concat(lengthPrefixed(accountId), lengthPrefixed(deviceId)))).slice(0, 32)}`;
}

function recordAad(store: StoreName, key: string): Uint8Array { return concat(recordLabel, lengthPrefixed(store), lengthPrefixed(key)); }

/** 以 DSK 解封一筆記錄（AAD 綁定倉庫名與鍵）。PREVIEW RECOVERY-1：備份匯入於寫入前以此驗證每一筆封裝記錄。 */
export async function unsealRecord<T>(dsk: CryptoKey, store: StoreName, record: DurableRecord): Promise<T> {
  if (!record.sealed || typeof record.sealed.iv !== "string" || typeof record.sealed.ct !== "string") throw new Error("durable record not sealed");
  const plaintext = new Uint8Array(await crypto.subtle.decrypt({ name: "AES-GCM", iv: source(unb64(record.sealed.iv)), additionalData: source(recordAad(store, record.k)), tagLength: 128 }, dsk, source(unb64(record.sealed.ct))));
  try {
    return JSON.parse(decoder.decode(plaintext)) as T;
  } finally {
    plaintext.fill(0);
  }
}

export class DurableStore {
  private constructor(private readonly db: IDBDatabase, private readonly dsk: CryptoKey, readonly name: string) {}

  static open(name: string, dsk: CryptoKey): Promise<DurableStore> {
    return new Promise((resolve, reject) => {
      const request = indexedDB.open(name, SCHEMA_VERSION);
      request.onupgradeneeded = () => {
        const db = request.result;
        for (const store of ALL_STORE_NAMES) if (!db.objectStoreNames.contains(store)) db.createObjectStore(store, { keyPath: "k" });
      };
      request.onblocked = () => reject(new Error("durable store blocked"));
      request.onerror = () => reject(request.error ?? new Error("durable store open failed"));
      request.onsuccess = () => {
        const db = request.result;
        db.onversionchange = () => db.close();
        resolve(new DurableStore(db, dsk, name));
      };
    });
  }

  async seal(store: StoreName, key: string, value: unknown): Promise<SealedBox> {
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const plaintext = encoder.encode(JSON.stringify(value));
    try {
      const ciphertext = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv: source(iv), additionalData: source(recordAad(store, key)), tagLength: 128 }, this.dsk, source(plaintext)));
      return { iv: b64(iv), ct: b64(ciphertext) };
    } finally {
      plaintext.fill(0);
    }
  }

  /** 解封失敗（金鑰錯誤、AAD 不符、竄改）一律丟出；呼叫端不得區分原因（:8262 讀法）。 */
  unseal<T>(store: StoreName, record: DurableRecord): Promise<T> {
    return unsealRecord<T>(this.dsk, store, record);
  }

  /** 單一 readonly 交易讀出全部物件倉庫，取得一致快照。 */
  readAll(): Promise<Record<StoreName, DurableRecord[]>> {
    return new Promise((resolve, reject) => {
      let tx: IDBTransaction;
      try { tx = this.db.transaction([...STORE_NAMES], "readonly"); } catch (error) { reject(error); return; }
      const output = Object.fromEntries(ALL_STORE_NAMES.map((store) => [store, [] as DurableRecord[]])) as Record<StoreName, DurableRecord[]>;
      for (const store of STORE_NAMES) {
        const request = tx.objectStore(store).getAll();
        request.onsuccess = () => { output[store] = request.result as DurableRecord[]; };
      }
      tx.oncomplete = () => resolve(output);
      tx.onabort = () => reject(tx.error ?? new Error("durable read aborted"));
    });
  }

  /** PREVIEW RECOVERY-1：備份匯出用；指定倉庫（可含歷史）在單一 readonly 交易內讀出原樣封裝記錄，取得一致快照。 */
  readStores(names: readonly StoreName[]): Promise<Record<string, DurableRecord[]>> {
    return new Promise((resolve, reject) => {
      let tx: IDBTransaction;
      try { tx = this.db.transaction([...names], "readonly"); } catch (error) { reject(error); return; }
      const output: Record<string, DurableRecord[]> = {};
      for (const store of names) {
        const request = tx.objectStore(store).getAll();
        request.onsuccess = () => { output[store] = request.result as DurableRecord[]; };
      }
      tx.oncomplete = () => resolve(output);
      tx.onabort = () => reject(tx.error ?? new Error("durable read aborted"));
    });
  }

  /** PREVIEW MSG-1：單一倉庫的單筆或全部記錄（readonly 交易）；只回傳封裝後的原始記錄，解封由呼叫端進行。 */
  getRecord(store: StoreName, key: string): Promise<DurableRecord | undefined> {
    return new Promise((resolve, reject) => {
      let tx: IDBTransaction;
      try { tx = this.db.transaction(store, "readonly"); } catch (error) { reject(error); return; }
      const request = tx.objectStore(store).get(key);
      tx.oncomplete = () => resolve(request.result as DurableRecord | undefined);
      tx.onabort = () => reject(tx.error ?? new Error("durable read aborted"));
    });
  }

  listRecords(store: StoreName): Promise<DurableRecord[]> {
    return new Promise((resolve, reject) => {
      let tx: IDBTransaction;
      try { tx = this.db.transaction(store, "readonly"); } catch (error) { reject(error); return; }
      const request = tx.objectStore(store).getAll();
      tx.oncomplete = () => resolve(request.result as DurableRecord[]);
      tx.onabort = () => reject(tx.error ?? new Error("durable read aborted"));
    });
  }

  /**
   * 先在交易外完成所有封裝（WebCrypto 為非同步，不能在 IDB 交易內 await），再於單一 readwrite 交易寫入；
   * 只有交易 complete 才算成功。abortAfterPuts 僅供測試掛鉤：寫入請求送出後真實呼叫 tx.abort()。
   */
  async commit(writes: DurableWrite[] | (() => DurableWrite[]), options: { guard?: DurableGuard; abortAfterPuts?: boolean } = {}): Promise<void> {
    // 全部提交依呼叫順序串行；writes 為函式時在輪到本次提交才取快照，避免較舊的快照晚於較新者落盤。
    const run = this.chain.then(() => this.commitNow(typeof writes === "function" ? writes() : writes, options));
    this.chain = run.catch(() => undefined);
    return run;
  }

  private chain: Promise<void> = Promise.resolve();

  private async commitNow(writes: DurableWrite[], options: { guard?: DurableGuard; abortAfterPuts?: boolean }): Promise<void> {
    assertDeviceWriteLock();
    const prepared: Array<{ store: StoreName; key: string; record: DurableRecord | null }> = [];
    for (const write of writes) {
      if ("remove" in write) { prepared.push({ store: write.store, key: write.key, record: null }); continue; }
      if ("raw" in write) { prepared.push({ store: write.store, key: write.key, record: write.raw.sealed ? { k: write.key, pub: write.raw.pub, sealed: write.raw.sealed } : { k: write.key, pub: write.raw.pub } }); continue; }
      const record: DurableRecord = { k: write.key, pub: write.pub };
      if (write.secret !== undefined) record.sealed = await this.seal(write.store, write.key, write.secret);
      prepared.push({ store: write.store, key: write.key, record });
    }
    const stores = Array.from(new Set<StoreName>([...prepared.map((entry) => entry.store), ...(options.guard ? [options.guard.store] : [])]));
    if (stores.length === 0) return;
    await new Promise<void>((resolve, reject) => {
      let tx: IDBTransaction;
      assertDeviceWriteLock();
      try { tx = this.db.transaction(stores, "readwrite", { durability: "strict" }); } catch (error) { reject(error); return; }
      reportDeviceWrite("start");
      protectDeviceTransaction(tx);
      tx.oncomplete = () => { reportDeviceWrite("end"); resolve(); };
      tx.onabort = () => { reportDeviceWrite("end"); reject(tx.error ?? new Error("durable commit aborted")); };
      const apply = () => {
        for (const entry of prepared) {
          const objectStore = tx.objectStore(entry.store);
          if (entry.record) objectStore.put(entry.record); else objectStore.delete(entry.key);
        }
        if (options.abortAfterPuts) tx.abort();
      };
      const guard = options.guard;
      if (!guard) { apply(); return; }
      const request = tx.objectStore(guard.store).get(guard.key);
      request.onsuccess = () => {
        if (!guard.check(request.result as DurableRecord | undefined)) { tx.abort(); return; }
        apply();
      };
    });
  }

  close(): void { this.db.close(); }
}

/** PREVIEW RECOVERY-1：該設備的 DSK 資料庫是否存在（只查名稱，不開啟、不建立）。 */
export async function deviceStoreExists(name: string): Promise<boolean> {
  return (await indexedDB.databases()).some((info) => info.name === name);
}

/** PREVIEW RECOVERY-1：備份還原在信封寫入前失敗時，刪除本次才建立的 DSK 資料庫（還原前已確認不存在）。 */
export function deleteDeviceStore(name: string): Promise<void> {
  return new Promise((resolve, reject) => {
    const request = indexedDB.deleteDatabase(name);
    request.onsuccess = () => resolve();
    request.onerror = () => reject(request.error ?? new Error("device store delete failed"));
    request.onblocked = () => reject(new Error("device store delete blocked"));
  });
}

// ── PREVIEW N-01b（ALPHA-1-N01B-UI-ACCEPT-LOOP-20261102）：Recovery Key 信封存放 ─────────────────────────
// §7.3（V7.4:8017-8021）：PIN 包裝的 RK 信封存放於 DSK 加密資料庫之外，但不得為明文。本庫只存 86 位元組 .epork v1
// 密文（§15.5 :12455-12475），鍵為 durableDatabaseName（帳號／設備雜湊前綴，不含明文帳號）。不存任何金鑰或口令。
const ENVELOPE_DATABASE = "exine-rk-envelope-v1";
const ENVELOPE_STORE = "envelopes";

// Enumerate existing public profiles. Abort an upgrade if a listed DB disappears
// between enumeration and open. An orphan envelope has no reversible account ID.
async function readExisting<T>(name: string, read: (db: IDBDatabase) => IDBRequest<T>): Promise<T> {
  return new Promise((resolve, reject) => {
    const open = indexedDB.open(name);
    open.onupgradeneeded = () => open.transaction!.abort();
    open.onerror = () => reject(open.error);
    open.onblocked = () => reject(new Error("EC_RATCHET_STATE_PERSISTENCE_FAILED"));
    open.onsuccess = () => {
      const db = open.result;
      try {
        const request = read(db);
        request.onsuccess = () => resolve(request.result);
        request.onerror = () => reject(request.error);
      } catch (error) { reject(error); }
      finally { db.close(); }
    };
  });
}

export type RegistrationDeviceResult =
  | { status: "found"; deviceId: string }
  | { status: "absent" }
  | { status: "ambiguous_or_corrupt"; reason: "profile" | "device" | "envelope" }
  | { status: "unavailable"; reason: "storage" };

export async function registrationDevice(account: string): Promise<RegistrationDeviceResult> {
  try { return await discoverRegistrationDevice(account); }
  catch (error) {
    if (error instanceof DOMException && error.name === "NotFoundError")
      return { status: "ambiguous_or_corrupt", reason: "profile" };
    return { status: "unavailable", reason: "storage" };
  }
}

async function discoverRegistrationDevice(account: string): Promise<RegistrationDeviceResult> {
  const names = (await indexedDB.databases()).map(entry => entry.name);
  const envelopes = new Set(names.includes(ENVELOPE_DATABASE)
    ? await readExisting(ENVELOPE_DATABASE, db => db.transaction(ENVELOPE_STORE).objectStore(ENVELOPE_STORE).getAllKeys()) : []);
  let found: string | null = null;
  for (const name of names) {
    if (!name?.startsWith("exine-durable-v1-")) continue;
    const row = await readExisting(name, db => db.transaction("profile").objectStore("profile").get("device"));
    const publicId = row?.pub;
    if (typeof publicId?.accountId !== "string" || !publicId.accountId.trim() || typeof publicId.deviceId !== "string" || !publicId.deviceId.trim() ||
        durableDatabaseName(publicId.accountId, publicId.deviceId) !== name) return { status: "ambiguous_or_corrupt", reason: "profile" };
    if (publicId.accountId === account) {
      if (found) return { status: "ambiguous_or_corrupt", reason: "device" };
      if (!envelopes.has(name)) return { status: "ambiguous_or_corrupt", reason: "envelope" };
      const row = await readExisting(ENVELOPE_DATABASE, db => db.transaction(ENVELOPE_STORE).objectStore(ENVELOPE_STORE).get(name));
      const bytes = row?.epork;
      if (!(bytes instanceof Uint8Array) || bytes.length !== 86 || new TextDecoder().decode(bytes.subarray(0, 6)) !== "EPORK\x01" ||
          bytes.subarray(34, 38).some(byte => byte !== 0)) return { status: "ambiguous_or_corrupt", reason: "envelope" };
      found = publicId.deviceId;
    }
    envelopes.delete(name);
  }
  if (envelopes.size) return { status: "ambiguous_or_corrupt", reason: "envelope" };
  return found ? { status: "found", deviceId: found } : { status: "absent" };
}
// PREVIEW RECOVERY-1：助記詞重設的失敗退避紀錄（連續失敗次數與下次可嘗試時間）；獨立資料庫（不改信封庫版本），同樣在
// DSK 資料庫之外，重新整理或換新 Worker 不會歸零。只存計數與時間戳，不存任何嘗試內容。
const THROTTLE_DATABASE = "exine-recovery-throttle-v1";
const THROTTLE_STORE = "throttle";

function openEnvelopeDatabase(): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    const request = indexedDB.open(ENVELOPE_DATABASE, 1);
    request.onupgradeneeded = () => {
      if (!request.result.objectStoreNames.contains(ENVELOPE_STORE)) request.result.createObjectStore(ENVELOPE_STORE, { keyPath: "k" });
    };
    request.onblocked = () => reject(new Error("envelope store blocked"));
    request.onerror = () => reject(request.error ?? new Error("envelope store open failed"));
    request.onsuccess = () => resolve(request.result);
  });
}

function openThrottleDatabase(): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    const request = indexedDB.open(THROTTLE_DATABASE, 1);
    request.onupgradeneeded = () => {
      if (!request.result.objectStoreNames.contains(THROTTLE_STORE)) request.result.createObjectStore(THROTTLE_STORE, { keyPath: "k" });
    };
    request.onblocked = () => reject(new Error("throttle store blocked"));
    request.onerror = () => reject(request.error ?? new Error("throttle store open failed"));
    request.onsuccess = () => resolve(request.result);
  });
}

export async function readRkEnvelope(key: string): Promise<Uint8Array | null> {
  if (!await deviceStoreExists(ENVELOPE_DATABASE)) return null;
  const row = await readExisting(ENVELOPE_DATABASE, db => db.transaction(ENVELOPE_STORE).objectStore(ENVELOPE_STORE).get(key));
  if (row === undefined) return null;
  if (!(row.epork instanceof Uint8Array)) throw new Error("EC_RATCHET_STATE_PERSISTENCE_FAILED");
  return row.epork;
}

/** 只新增不覆寫：同鍵已存在即失敗（`add` 而非 `put`），避免另一次 genesis 使既有口令與資料脫鉤。 */
export async function writeRkEnvelope(key: string, epork: Uint8Array): Promise<void> {
  assertDeviceWriteLock();
  const db = await openEnvelopeDatabase();
  try {
    await new Promise<void>((resolve, reject) => {
      const transaction = db.transaction(ENVELOPE_STORE, "readwrite", { durability: "strict" });
      protectDeviceTransaction(transaction);
      transaction.objectStore(ENVELOPE_STORE).add({ k: key, epork: new Uint8Array(epork) });
      transaction.oncomplete = () => resolve();
      transaction.onabort = () => reject(transaction.error ?? new Error("envelope write aborted"));
      transaction.onerror = () => reject(transaction.error ?? new Error("envelope write failed"));
    });
  } finally {
    db.close();
  }
}

/**
 * PREVIEW RECOVERY-1：忘記口令時以助記詞驗證後換上新口令的信封。比較後交換（CAS）：同一交易內讀出現有信封，
 * 與驗證開始時讀到的位元組完全相同才覆寫；不存在或已被改動即中止（不建立新信封，不覆寫並行變更）。
 */
export async function replaceRkEnvelope(key: string, expected: Uint8Array, next: Uint8Array): Promise<boolean> {
  assertDeviceWriteLock();
  const db = await openEnvelopeDatabase();
  try {
    return await new Promise<boolean>((resolve, reject) => {
      const transaction = db.transaction(ENVELOPE_STORE, "readwrite", { durability: "strict" });
      protectDeviceTransaction(transaction);
      let replaced = false;
      const store = transaction.objectStore(ENVELOPE_STORE);
      const current = store.get(key);
      current.onsuccess = () => {
        const row = current.result as { epork?: unknown } | undefined;
        const bytes = row && row.epork instanceof Uint8Array ? row.epork : null;
        if (!bytes || bytes.length !== expected.length || bytes.some((byte, index) => byte !== expected[index])) { transaction.abort(); return; }
        store.put({ k: key, epork: new Uint8Array(next) });
        replaced = true;
      };
      transaction.oncomplete = () => resolve(replaced);
      transaction.onabort = () => (replaced ? reject(transaction.error ?? new Error("envelope replace aborted")) : resolve(false));
      transaction.onerror = () => undefined;
    });
  } finally {
    db.close();
  }
}

export type RecoveryThrottle = { failures: number; notBeforeMs: number };

export async function readRecoveryThrottle(key: string): Promise<RecoveryThrottle> {
  const db = await openThrottleDatabase();
  try {
    return await new Promise<RecoveryThrottle>((resolve, reject) => {
      const request = db.transaction(THROTTLE_STORE, "readonly").objectStore(THROTTLE_STORE).get(key);
      request.onsuccess = () => {
        const row = request.result as { failures?: unknown; notBeforeMs?: unknown } | undefined;
        const valid = row && Number.isSafeInteger(row.failures) && Number.isSafeInteger(row.notBeforeMs);
        resolve(valid ? { failures: row.failures as number, notBeforeMs: row.notBeforeMs as number } : { failures: 0, notBeforeMs: 0 });
      };
      request.onerror = () => reject(request.error ?? new Error("throttle read failed"));
    });
  } finally {
    db.close();
  }
}

/** value 為 null 表示成功後清除紀錄。 */
export async function writeRecoveryThrottle(key: string, value: RecoveryThrottle | null): Promise<void> {
  assertDeviceWriteLock();
  const db = await openThrottleDatabase();
  try {
    await new Promise<void>((resolve, reject) => {
      const transaction = db.transaction(THROTTLE_STORE, "readwrite", { durability: "strict" });
      protectDeviceTransaction(transaction);
      const store = transaction.objectStore(THROTTLE_STORE);
      if (value) store.put({ k: key, ...value }); else store.delete(key);
      transaction.oncomplete = () => resolve();
      transaction.onabort = () => reject(transaction.error ?? new Error("throttle write aborted"));
    });
  } finally {
    db.close();
  }
}

/**
 * PREVIEW DEVICE-ADD-1：伺服器明確拒絕啟用時，移除該次新增設備剛寫入的信封與 DSK 資料庫。
 * 只由 link-new-discard 對「本 Worker 剛建立、從未啟用」的 device_id 呼叫；既有設備資料沒有任何路徑到達此處。
 */
export async function discardUnactivatedDevice(key: string): Promise<void> {
  assertDeviceWriteLock();
  const db = await openEnvelopeDatabase();
  try {
    await new Promise<void>((resolve, reject) => {
      const transaction = db.transaction(ENVELOPE_STORE, "readwrite", { durability: "strict" });
      protectDeviceTransaction(transaction);
      transaction.objectStore(ENVELOPE_STORE).delete(key);
      transaction.oncomplete = () => resolve();
      transaction.onabort = () => reject(transaction.error ?? new Error("envelope delete aborted"));
      transaction.onerror = () => reject(transaction.error ?? new Error("envelope delete failed"));
    });
  } finally {
    db.close();
  }
  await new Promise<void>((resolve, reject) => {
    const request = indexedDB.deleteDatabase(key);
    request.onsuccess = () => resolve();
    request.onerror = () => reject(request.error ?? new Error("device store delete failed"));
    request.onblocked = () => reject(new Error("device store delete blocked"));
  });
}
