/**
 * PREVIEW N-01b（ALPHA-1-N01B-UI-ACCEPT-LOOP-20261102）：單頁唯一的加密 Worker 擁有者與 §7.3 解鎖狀態投影。
 *
 * - 一個頁面生命週期只有一個 exine-vault Worker；站內導覽（pushState）不重建 Worker，因此 P-03 準備的握手與
 *   P-04 的 MultiDeviceMessenger 是同一個實例。重新整理＝新 Worker＝必須重新輸入口令（§7.3 :8025-8031）。
 * - 主執行緒只持有：狀態字串、公開身分指紋、不透明 keyRef 與密文。口令字串只經 postMessage 交給 Worker，
 *   不寫入 state 以外的任何地方，送出後由呼叫端清空輸入欄位；RK.private／Local KEK／DSK 永不出 Worker。
 * - 健康檢查：每 10 秒 ping、5 秒內未回應即視為 Worker 遺失（§7.3 :8053-8054）→ 換新 Worker → UNLOCK_REQUIRED；
 *   舊 messenger、暫存握手全部作廢。未簽發；無 secure 宣稱。
 */
import type { AuthSession } from "./auth";
import type { RegistrationDeviceResult } from "./durable-store";
import { pendingKey, readRegistration, readSession } from "./auth";
import { recordBackupExport } from "./backup-status";
import { PreKeyLifecycleClient } from "./prekey-lifecycle";
import { newMessageId } from "./eccp-ids";
import { t } from "./i18n";
import { MessengerError, MultiDeviceMessenger, type HandshakeEscrow } from "./multi-device-fanout";
import { classifyAuthorityRefusal } from "./session-authority";
import { BrowserWorkerClient } from "./worker-client";

export type VaultState = "checking" | "unlock_required" | "recovery_required" | "bootstrapping" | "ready" | "tab_blocked";

export const HEALTH_INTERVAL_MS = 10_000;
export const HEALTH_TIMEOUT_MS = 5_000;
/** 建房者 X3DH initial 內加密的第一則明文（受邀者解密後顯示於時間軸）。 */
export const ROOM_HANDSHAKE_TEXT = "已建立加密對話。"; // i18n-exempt：加密送出的訊息內容（對方解密後顯示），不是介面字串，不隨介面語言改變。

export type RoomHandle = { roomReference: string; opaqueRoomRef: string; counterpartAccountId: string };

function errorCode(error: unknown): string {
  return error instanceof Error && /^EC_[A-Z0-9_]+$/u.test(error.message) ? error.message : "EC_WORKER_KEYREF_INVALIDATED";
}

function idsOf(session: AuthSession) { return { accountId: session.accountId, deviceId: session.deviceId }; }

function toBase64Url(bytes: Uint8Array): string {
  let text = "";
  for (const byte of bytes) text += String.fromCharCode(byte);
  return btoa(text).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/u, "");
}
function fromBase64Url(value: string): Uint8Array {
  const normalized = value.replaceAll("-", "+").replaceAll("_", "/") + "===".slice((value.length + 3) % 4);
  return Uint8Array.from(atob(normalized), (char) => char.charCodeAt(0));
}

async function fingerprintOf(identityPublicBase64: string | null): Promise<string | null> {
  if (!identityPublicBase64) return null;
  const normalized = identityPublicBase64.replaceAll("-", "+").replaceAll("_", "/") + "===".slice((identityPublicBase64.length + 3) % 4);
  const bytes = Uint8Array.from(atob(normalized), (char) => char.charCodeAt(0));
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));
  const hex = Array.from(digest.subarray(0, 8), (byte) => byte.toString(16).padStart(2, "0")).join("");
  return hex.match(/.{4}/gu)!.join(" ");
}

async function postJson(path: string, session: AuthSession, body: Record<string, unknown>): Promise<{ status: number; body: Record<string, unknown> }> {
  const response = await fetch(path, {
    method: "POST",
    headers: { "content-type": "application/json", authorization: `Bearer ${session.accessToken}` },
    body: JSON.stringify(body),
  });
  return { status: response.status, body: (await response.json().catch(() => ({}))) as Record<string, unknown> };
}

class Vault {
  private client: BrowserWorkerClient | null = null;
  private generation = 0;
  private healthTimer: number | null = null;
  private session: AuthSession | null = null;
  private readonly listeners = new Set<() => void>();
  state: VaultState = "checking";
  error: string | null = null;
  fingerprint: string | null = null;
  identityPublicKey: string | null = null;

  private async setPublicIdentity(key: string | null): Promise<void> {
    this.identityPublicKey = key?.replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/u, "") ?? null;
    this.fingerprint = await fingerprintOf(key);
  }
  readonly messengers = new Map<string, MultiDeviceMessenger>();
  /** roomReference → 已在 Worker 內 prepared、尚未 fan-out 的握手 message_id。 */
  readonly handshakes = new Map<string, string>();

  get worker(): BrowserWorkerClient {
    if (!this.client) this.spawn();
    return this.client!;
  }

  subscribe(listener: () => void): () => void {
    this.listeners.add(listener);
    return () => { this.listeners.delete(listener); };
  }

  private set(state: VaultState, error: string | null = null): void {
    this.state = state;
    this.error = error;
    for (const listener of this.listeners) listener();
  }

  private spawn(): void {
    const generation = ++this.generation;
    this.client = new BrowserWorkerClient({ name: "exine-vault", onLost: () => this.lost(generation) });
    if (this.healthTimer !== null) window.clearInterval(this.healthTimer);
    this.healthTimer = window.setInterval(() => {
      const client = this.client;
      if (generation !== this.generation || !client) return;
      let timer = 0;
      const timeout = new Promise<"timeout">((resolve) => { timer = window.setTimeout(() => resolve("timeout"), HEALTH_TIMEOUT_MS); });
      void Promise.race([client.call("ping", "vault").then(() => "ok" as const, () => "error" as const), timeout]).then((outcome) => {
        window.clearTimeout(timer);
        if (outcome !== "ok") this.lost(generation);
      });
    }, HEALTH_INTERVAL_MS);
  }

  /** READY → LOCKED_AFTER_WORKER_LOSS → 換新 Worker → UNLOCK_REQUIRED（:8022-8026）。 */
  private lost(generation: number): void {
    if (generation !== this.generation) return;
    this.client?.close();
    this.client = null;
    for (const messenger of this.messengers.values()) messenger.retire();
    this.messengers.clear();
    this.handshakes.clear();
    this.fingerprint = null;
    this.identityPublicKey = null;
    this.spawn();
    this.set("checking", t("vault.workerReplaced"));
    if (this.session) void this.check(this.session, true);
  }

  /**
   * PREVIEW AUTHZ-1：伺服器判定工作階段失效（logout_all、閒置等，§4.3.3 L4946-L4952）。關閉 Worker——記憶體中的金鑰與
   * 解鎖狀態一併丟棄——並作廢 messenger 與暫存握手；不刪除 IndexedDB，本機加密資料保留。重新登入後 check() 以新 Worker
   * 回到 UNLOCK_REQUIRED（維持鎖定）。
   */
  signOut(): void {
    this.generation += 1;
    if (this.healthTimer !== null) window.clearInterval(this.healthTimer);
    this.healthTimer = null;
    this.client?.close();
    this.client = null;
    for (const messenger of this.messengers.values()) messenger.retire();
    this.messengers.clear();
    this.handshakes.clear();
    this.fingerprint = null;
    this.identityPublicKey = null;
    this.session = null;
    this.set("checking");
  }

  async check(session: AuthSession, keepError = false): Promise<void> {
    this.session = session;
    if (this.state === "ready") return;
    const carried = keepError ? this.error : null;
    try {
      const lock = await this.worker.call<{ acquired: boolean }>("device-write-lock", "vault", idsOf(session));
      if (!lock.acquired) { this.set("tab_blocked", t("vault.tabBlockedError")); return; }
      const status = await this.worker.call<{ state: string }>("vault-status", "vault", idsOf(session));
      this.set(status.state === "ready" ? "ready" : status.state === "recovery_required" ? "recovery_required" : "unlock_required", carried);
    } catch (error) {
      this.set("unlock_required", t("vault.readFailed", { code: errorCode(error) }));
    }
  }

  /** UNLOCK_REQUIRED → BOOTSTRAPPING → READY｜UNLOCK_REQUIRED（錯誤口令）。 */
  async unlock(session: AuthSession, credential: string): Promise<void> {
    this.session = session;
    this.set("bootstrapping");
    try {
      const result = await this.worker.call<{ identityPublicBase64: string | null }>("credential-unlock", "vault", { ...idsOf(session), credential });
      await this.setPublicIdentity(result.identityPublicBase64);
      this.set("ready");
    } catch (error) {
      const code = errorCode(error);
      this.set("unlock_required", code === "EC_EPORK_V1_AUTH_FAILED" ? t("vault.wrongCredential", { code }) : t("vault.unlockFailed", { code }));
    }
  }

  /**
   * 註冊第一步：口令文法檢查（Argon2id 之前）並在 Worker 內產生 RK 與設備加密金鑰；只回傳公鑰。
   * PREVIEW RECOVERY-1：口令同時交給 Worker 推導信封金鑰，之後的助記詞顯示與抽查期間介面不再持有口令。
   */
  async prepareGenesis(credential: string): Promise<{ deviceKey: string; phraseVerified: boolean }> {
    await this.worker.call("credential-check", "vault", { credential });
    const prepared = await this.worker.call<{ deviceEncryptionKeyPublicBase64: string; phraseVerified: boolean }>("genesis-prepare", "vault", { credential });
    return { deviceKey: prepared.deviceEncryptionKeyPublicBase64, phraseVerified: prepared.phraseVerified === true };
  }

  async unlockRegistration(accountId: string, deviceId: string, credential: string): Promise<string> {
    const result = await this.worker.call<{ identityPublicBase64: string; resumeKey: string }>("registration-resume", "vault", { accountId, deviceId, credential });
    await this.setPublicIdentity(result.identityPublicBase64);
    this.set("ready");
    return result.resumeKey;
  }

  /** PREVIEW RECOVERY-1（§4.4.1 Phase 1）：只放出 24 詞字串；呼叫端只放在元件狀態，離開畫面即清空。 */
  showPhrase(): Promise<{ words: string[]; softCapMs: number }> {
    return this.worker.call("genesis-phrase-show", "vault", {});
  }
  startPhraseQuiz(): Promise<{ prompts: Array<{ position: number; choices: string[] }> }> {
    return this.worker.call("genesis-quiz-start", "vault", {});
  }
  /** 全對回傳；答錯時 Worker 已換新助記詞（Foolproof Reset），以 EC_MNEMONIC_VERIFICATION_FAILED 拋出。 */
  async answerPhraseQuiz(answers: string[]): Promise<void> {
    await this.worker.call("genesis-quiz-answer", "vault", { answers });
  }

  /** 註冊第二步：伺服器指派 device_id 後寫入 PIN 信封並落盤身分；回傳公開 bundle。 */
  async commitGenesis(accountId: string, deviceId: string, resumeKey?: string): Promise<Record<string, unknown>> {
    const committed = await this.worker.call<{ bundle: Record<string, unknown> }>("genesis-commit", "vault", { accountId, deviceId, resumeKey });
    await this.setPublicIdentity(typeof committed.bundle.identityPublicBase64 === "string" ? committed.bundle.identityPublicBase64 : null);
    this.set("ready");
    return committed.bundle;
  }

  /**
   * PREVIEW RECOVERY-1（R2）：忘記口令。Worker 以 24 詞重建 RK 並驗證本機資料後換上新口令的信封；成功即 READY。
   * 失敗維持 UNLOCK_REQUIRED，回傳錯誤碼供介面顯示（退避中為 EC_RATE_LIMITED）。
   */
  async resetWithPhrase(session: AuthSession, phrase: string, credential: string): Promise<string | null> {
    this.session = session;
    this.set("bootstrapping");
    try {
      const result = await this.worker.call<{ identityPublicBase64: string | null }>("credential-reset-phrase", "vault", { ...idsOf(session), phrase, credential });
      await this.setPublicIdentity(result.identityPublicBase64);
      this.set("ready");
      return null;
    } catch (error) {
      const code = errorCode(error);
      this.set("unlock_required", code === "EC_MNEMONIC_VERIFICATION_FAILED" ? t("vault.resetWrongPhrase", { code })
        : code === "EC_RATE_LIMITED" ? t("vault.resetRateLimited", { code })
          : code === "EC_EPORK_V1_CREDENTIAL_INVALID" ? t("vault.resetCredentialInvalid", { code }) : t("vault.resetFailed", { code }));
      return code;
    }
  }

  /** PREVIEW RECOVERY-1：助記詞重設的剩餘退避時間（毫秒）；讀取失敗視為仍在退避。 */
  async recoveryRetryAfterMs(session: AuthSession): Promise<number> {
    const result = await this.worker.call<{ retryAfterMs: number }>("recovery-throttle", "vault", idsOf(session)).catch(() => ({ retryAfterMs: 5_000 }));
    return result.retryAfterMs;
  }

  /**
   * PREVIEW UX-1（U2）：已解鎖時修改本機解鎖口令。口令只經 postMessage 交給 Worker（以目前口令開信封、以新口令重新封裝同一把 RK）；
   * 成功回傳 null，失敗回傳錯誤碼。不改設備身分與本機資料；不影響已匯出的備份檔。
   */
  async changeCredential(session: AuthSession, current: string, next: string): Promise<string | null> {
    try {
      await this.worker.call("credential-change", "vault", { ...idsOf(session), current, next });
      return null;
    } catch (error) {
      return errorCode(error);
    }
  }

  /** PREVIEW RECOVERY-1（R3）：已解鎖時以目前口令匯出 .epbak（BEK 加密）與新封裝的 .epork；主執行緒只拿到密文。 */
  async exportBackup(credential: string): Promise<{ epbak: Uint8Array; epork: Uint8Array; timestampMs: number }> {
    const exported = await this.worker.call<{ epbakBase64: string; eporkBase64: string; backupTimestampMs: number }>("backup-export", "vault", { credential });
    // PREVIEW UX-1（U2）：記錄匯出時間供設定頁顯示備份狀態（只記時間）。
    if (this.session) recordBackupExport(this.session, exported.backupTimestampMs);
    return { epbak: fromBase64Url(exported.epbakBase64), epork: fromBase64Url(exported.eporkBase64), timestampMs: exported.backupTimestampMs };
  }

  /**
   * PREVIEW RECOVERY-1（R3）：在 Worker 內解密並完整驗證備份（不寫入任何儲存）；口令同時用於此瀏覽器的新信封。
   * 帶 accountId／deviceId 時備份必須屬於該帳號／設備。
   */
  openBackup(input: { epbak: Uint8Array; epork?: Uint8Array; phrase?: string; credential: string; accountId?: string; deviceId?: string }): Promise<{ accountId: string; deviceId: string; backupTimestampMs: number | null; historyCount: number }> {
    return this.worker.call("backup-open", "vault", {
      epbakBase64: toBase64Url(input.epbak),
      ...(input.epork ? { eporkBase64: toBase64Url(input.epork) } : { phrase: input.phrase }),
      credential: input.credential,
      ...(input.accountId ? { accountId: input.accountId } : {}),
      ...(input.deviceId ? { deviceId: input.deviceId } : {}),
    });
  }

  /** 已驗證的備份寫入此瀏覽器的空儲存並解鎖；成功即 READY。 */
  async commitRestore(session: AuthSession): Promise<void> {
    this.session = session;
    const result = await this.worker.call<{ identityPublicBase64: string | null }>("backup-restore-commit", "vault", idsOf(session));
    await this.setPublicIdentity(result.identityPublicBase64);
    this.set("ready");
  }

  cancelRestore(): void { void this.worker.call("backup-cancel", "vault", {}).catch(() => undefined); }

  /** PREVIEW DEVICE-ADD-1：此瀏覽器是否有該設備的開機來源（信封）。登入流程在 TOTP 之前判定，避免無金鑰的瀏覽器取得他台設備的權杖。 */
  async hasLocalDevice(accountId: string, deviceId: string): Promise<boolean> {
    const status = await this.worker.call<{ state: string }>("vault-status", "vault", { accountId, deviceId });
    return status.state !== "recovery_required";
  }

  async registrationDevice(accountId: string): Promise<RegistrationDeviceResult> {
    try { return await this.worker.call("registration-device", "vault", { accountId }); }
    catch { return { status: "unavailable", reason: "storage" }; }
  }

  /** PREVIEW DEVICE-ADD-1：新設備已於 Worker 落盤並經伺服器啟用，頁面狀態直接進入 READY。 */
  async adoptLinkedDevice(session: AuthSession, identityPublicBase64: string): Promise<void> {
    this.session = session;
    await this.setPublicIdentity(identityPublicBase64);
    this.set("ready");
  }

  /** 已解鎖 Worker 內的同一份設備 bundle（冪等快照）上傳一次；之後只由 PreKeyLifecycleClient 維護。 */
  async publishBundle(session: AuthSession, checkCurrent = () => {}): Promise<void> {
    this.session = session;
    const bundle = await this.worker.call<Record<string, unknown>>("create-device", session.accountId, idsOf(session));
    checkCurrent();
    const registered = await postJson("/api/worker/register", session, { user: session.accountId, bundle });
    if (registered.status === 400 && registered.body.errcode === "EC_PREKEY_REQUEST_INVALID" && registered.body.violation === "duplicate_opk_id") {
      checkCurrent();
      await this.maintainPreKeys(session, checkCurrent);
      return;
    }
    if (registered.status !== 200 || registered.body.registered !== true) throw new Error(typeof registered.body.errcode === "string" ? registered.body.errcode : "EC_INVALID_REQUEST");
  }

  private async maintainPreKeys(session: AuthSession, checkCurrent = () => {}): Promise<void> {
    const worker = this.worker;
    const lifecycle = new PreKeyLifecycleClient({
      worker: { call: (op, user, payload) => { checkCurrent(); return worker.call(op, user, payload); } },
      user: session.accountId, ...idsOf(session),
      getAccessToken: () => { checkCurrent(); return session.accessToken; },
    });
    await lifecycle.checkAndMaintain();
  }

  async finishRegistration(session: AuthSession, active: () => boolean, signal: AbortSignal): Promise<void> {
    const worker = this.worker;
    const ids = idsOf(session);
    const checkCurrent = () => {
      const saved = readSession();
      if (!active() || this.client !== worker || this.state !== "ready" || saved?.accessToken !== session.accessToken ||
          saved.accountId !== session.accountId || saved.deviceId !== session.deviceId) throw new Error("EC_WORKER_KEYREF_INVALIDATED");
    };
    const key = pendingKey(session.accountId);
    await navigator.locks.request(key, { signal }, async () => {
      checkCurrent();
      const sealed = await worker.call<boolean>("registration-pending", "vault", ids);
      const raw = localStorage.getItem(key);
      let matches = false;
      try { matches = readRegistration(session.accountId)?.deviceId === session.deviceId; }
      catch { /* Damaged public metadata is retained for explicit repair. */ }
      if (!sealed && !matches) return;
      checkCurrent();
      const response = await fetch("/ecas/v1/account/protected?identity=1", { cache: "no-store", signal, headers: { authorization: `Bearer ${session.accessToken}` } });
      const identity = await response.json();
      checkCurrent();
      if (!response.ok) {
        if (typeof identity.errcode === "string" && classifyAuthorityRefusal(identity.errcode) === "signed_out") {
          const { endSessionForAuthority } = await import("./session-control");
          checkCurrent();
          endSessionForAuthority(identity.errcode);
        }
        throw new Error("EC_AUTHENTICATION_FAILED");
      }
      if (identity.ok !== true || identity.account_id !== session.accountId || identity.device_id !== session.deviceId) throw new Error("EC_AUTHENTICATION_FAILED");
      if (sealed) {
        // A committed upload whose reply was lost rejects a duplicate OPK.
        // The lifecycle client checks server inventory and uses the current SPK.
        if (matches) await this.publishBundle(session, checkCurrent);
        else await this.maintainPreKeys(session, checkCurrent);
        checkCurrent();
        await worker.call("registration-finalize", "vault", ids);
      }
      checkCurrent();
      if (matches && localStorage.getItem(key) === raw) localStorage.removeItem(key);
    });
  }

  async routeToken(session: AuthSession, roomReference: string): Promise<string> {
    const issued = await postJson("/api/room/route", session, { room_reference: roomReference, account_id: session.accountId, device_id: session.deviceId });
    if (issued.status !== 200 || typeof issued.body.route_token !== "string") {
      const code = typeof issued.body.errcode === "string" ? issued.body.errcode : "EC_INVALID_REQUEST";
      // PREVIEW AUTHZ-1：即時授權拒絕（含 403 EC_TOKEN_OBSOLETE）帶狀態碼上拋，由房間統一處理為登出或唯讀。
      if (issued.status === 401 || classifyAuthorityRefusal(code)) throw new MessengerError(code, issued.status);
      throw new Error(code);
    }
    return issued.body.route_token;
  }

  adoptMessenger(roomReference: string, messenger: MultiDeviceMessenger): MultiDeviceMessenger {
    this.messengers.set(roomReference, messenger);
    return messenger;
  }

  messengerFor(session: AuthSession, room: RoomHandle, routeToken: string): MultiDeviceMessenger {
    const cached = this.messengers.get(room.roomReference);
    if (cached) return cached;
    const messenger = new MultiDeviceMessenger({
      worker: this.worker,
      user: session.accountId,
      accountId: session.accountId,
      deviceId: session.deviceId,
      counterpartAccountId: room.counterpartAccountId,
      conversationId: room.opaqueRoomRef,
      roomReference: room.roomReference,
      routeToken,
      ecasBaseUrl: "",
      roomTrust: __EXINE_FULL__ ? "paired" : "direct",
      siloBaseUrl: "/api",
      getAccessToken: () => session.accessToken,
    });
    this.messengers.set(room.roomReference, messenger);
    return messenger;
  }

  /**
   * 建房者：受邀設備已兌換邀請後，於 Worker 內領取該設備 bundle、產生 X3DH initial（attempt＝prepared，不 fan-out），
   * 把公開的容器位元組與 bundle_id 交給 BFF 轉給受邀者簽 accept。房間 active 後由 P-04 以同一容器 fan-out。
   */
  async prepareRoomHandshake(session: AuthSession, room: RoomHandle, counterpartDeviceId: string, trustedIdentityKey: string): Promise<void> {
    if (this.handshakes.has(room.roomReference)) return;
    const saved = await this.readHandshake(session, room.roomReference);
    if (saved.state !== "missing") {
      await this.resumeRoomHandshake(session, saved as HandshakeEscrow);
      return;
    }
    if (!counterpartDeviceId || !trustedIdentityKey) throw new Error("EC_DEVICE_BINDING_INVALID");
    const messenger = this.messengerFor(session, room, await this.routeToken(session, room.roomReference));
    const messageId = newMessageId();
    this.handshakes.set(room.roomReference, messageId);
    try {
      const prepared = await messenger.prepareRoomHandshake({ accountId: room.counterpartAccountId, deviceId: counterpartDeviceId }, ROOM_HANDSHAKE_TEXT, { messageId, trustedIdentityKey });
      const deposited = await postJson("/api/room/handshake", session, {
        room_reference: room.roomReference,
        account_id: session.accountId,
        counterpart_device_id: counterpartDeviceId,
        prekey_bundle_id: prepared.prekeyBundleId,
        initial_message_base64: prepared.initialMessageBase64,
        message_id: prepared.messageId,
        dps_id_32: prepared.dpsId,
        handshake_generation: prepared.generation,
        handshake_id: prepared.handshakeId,
      });
      if (deposited.status !== 200) throw new Error(typeof deposited.body.errcode === "string" ? deposited.body.errcode : "EC_SOVEREIGN_ACCEPTANCE_INVALID");
    } catch (error) {
      this.handshakes.delete(room.roomReference);
      throw error;
    }
  }

  async readHandshake(session: AuthSession, roomReference: string): Promise<Record<string, unknown>> {
    const response = await fetch(`/api/linear-silo/v1/rooms/${encodeURIComponent(roomReference)}/handshake`, { headers: { authorization: `Bearer ${session.accessToken}` } });
    const body = await response.json() as Record<string, unknown>;
    // PREVIEW ROUTE-1：寄存只對建房設備與受邀首台開放；同帳號第二台以後設備得到 403 EC_SOVEREIGN_ACCEPTANCE_INVALID，
    // 表示此設備不是握手當事方，視同無寄存（不等待、不恢復），其餘錯誤照舊拋出。
    if (response.status === 403 && body.errcode === "EC_SOVEREIGN_ACCEPTANCE_INVALID") return { state: "missing" };
    if (!response.ok) throw new Error(typeof body.errcode === "string" ? body.errcode : "EC_SOVEREIGN_ACCEPTANCE_INVALID");
    return body;
  }

  private readonly resuming = new Map<string, Promise<void>>();
  private readonly publishedPins = new Set<string>();
  async resumeRoomHandshake(session: AuthSession, saved: HandshakeEscrow): Promise<void> {
    if (saved.creator_account_id !== session.accountId || saved.creator_device_id !== session.deviceId) return;
    const existing = this.resuming.get(saved.room_reference);
    if (existing) return existing;
    const work = (async () => {
      const room = { roomReference: saved.room_reference, opaqueRoomRef: saved.opaque_room_ref, counterpartAccountId: saved.counterpart_account_id };
      const messenger = this.messengerFor(session, room, await this.routeToken(session, room.roomReference));
      if (__EXINE_FULL__ && saved.state !== "prepared" && !this.publishedPins.has(saved.room_reference)) {
        await this.publishRoomPin(session, saved.room_reference, { conversationId: saved.opaque_room_ref,
          peerAccountId: saved.counterpart_account_id, peerDeviceId: saved.counterpart_device_id });
        this.publishedPins.add(saved.room_reference);
      }
      const attemptState = await messenger.restoreRoomHandshake(saved, ROOM_HANDSHAKE_TEXT);
      if (["accepted", "superseded", "terminal_failed"].includes(attemptState)) { this.handshakes.delete(room.roomReference); return; }
      if (saved.state === "prepared") { this.handshakes.set(room.roomReference, saved.message_id); return; }
      if (saved.state === "accepted_pending" && !await messenger.hasSessionWith(saved.counterpart_device_id)) await messenger.retrySend(saved.message_id);
      this.handshakes.delete(room.roomReference);
    })();
    this.resuming.set(saved.room_reference, work);
    try { await work; } finally { this.resuming.delete(saved.room_reference); }
  }

  /** 房間 active 後：以 prepared 的同一容器 fan-out；201／200 後 messenger 才把 attempt 推進為 enqueued（B-03d-1）。 */
  async flushRoomHandshake(messenger: MultiDeviceMessenger, roomReference: string): Promise<boolean> {
    const messageId = this.handshakes.get(roomReference);
    if (!messageId) return false;
    await messenger.retrySend(messageId);
    this.handshakes.delete(roomReference);
    return true;
  }

  /**
   * 受邀者：兌換（或續接已兌換的）邀請 → 等建房者準備握手 → Worker 內以本設備 Device Identity 私鑰簽 accept 八欄
   * （x3dh_initial_message_hash＝SHA-256(收到的 initial 容器位元組)）→ BFF 原樣轉送。回傳房間參考。
   */
  async acceptInvite(session: AuthSession, start: { inviteToken?: string; roomReference?: string }, signal: AbortSignal, onWaiting: () => void): Promise<string> {
    const [invite, contactText, excess] = start.inviteToken?.split("#contact=") ?? [];
    let contact: unknown;
    if (contactText !== undefined) {
      try { contact = JSON.parse(decodeURIComponent(contactText)); } catch { throw new Error("EC_DEVICE_BINDING_INVALID"); }
      if (excess !== undefined || !Array.isArray(contact) || contact.length !== 4 || !contact.every(v => typeof v === "string")) throw new Error("EC_DEVICE_BINDING_INVALID");
    }
    let prepared = await postJson("/api/room/accept/prepare", session, {
      invite_token: invite, room_reference: start.roomReference, account_id: session.accountId, device_id: session.deviceId,
    });
    if (prepared.status === 409 && prepared.body.errcode === "EC_INVITE_REPLAY" && Array.isArray(contact)) {
      prepared = await postJson("/api/room/accept/prepare", session, {
        room_reference: contact[0], account_id: session.accountId, device_id: session.deviceId,
      });
    }
    while (prepared.status === 202 && !signal.aborted) {
      onWaiting();
      await new Promise((resolve) => window.setTimeout(resolve, 700));
      prepared = await postJson("/api/room/accept/prepare", session, {
        room_reference: prepared.body.room_reference, account_id: session.accountId, device_id: session.deviceId,
      });
    }
    if (signal.aborted) throw new Error("EC_INVALID_REQUEST");
    if (prepared.status !== 200) throw new Error(typeof prepared.body.errcode === "string" ? prepared.body.errcode : "EC_SOVEREIGN_ACCEPTANCE_INVALID");
    const roomReference = String(prepared.body.room_reference);
    const peer = { conversationId: prepared.body.opaque_room_ref, peerAccountId: prepared.body.creator_account_id,
      peerDeviceId: prepared.body.creator_device_id, initialMessageBase64: prepared.body.initial_message_base64 };
    if (Array.isArray(contact)) {
      if (contact[0] !== roomReference || contact[1] !== peer.peerAccountId || contact[2] !== peer.peerDeviceId) throw new Error("EC_DEVICE_BINDING_INVALID");
      await this.worker.call("room-pin-confirm", session.accountId, { ...peer, peerIdentityKey: contact[3] });
    }
    await this.worker.call("room-pin-check-initial", session.accountId, peer);
    const signed = await this.worker.call<{ body: Record<string, unknown> }>("sign-sovereign-accept", session.accountId, {
      opaqueRoomRef: roomReference,
      counterpartAccountId: session.accountId,
      prekeyBundleId: prepared.body.prekey_bundle_id,
      initialMessageBase64: prepared.body.initial_message_base64,
      inviteRedemptionJti: prepared.body.invite_redemption_jti ?? null,
    });
    const accepted = await postJson("/api/room/accept", session, {
      room_reference: roomReference, account_id: session.accountId, device_id: session.deviceId, signed_accept: signed.body,
    });
    if (accepted.status !== 200) throw new Error(typeof accepted.body.errcode === "string" ? accepted.body.errcode : "EC_SOVEREIGN_ACCEPTANCE_INVALID");
    if (__EXINE_FULL__) await this.publishRoomPin(session, roomReference, peer);
    return roomReference;
  }

  async publishRoomPin(session: AuthSession, roomReference: string, peer: Record<string, unknown>): Promise<void> {
    const pin = await this.worker.call<Record<string, unknown> | null>("room-pin-read", session.accountId, peer);
    if (!pin) return;
    const response = await postJson(`/api/linear-silo/v1/rooms/${encodeURIComponent(roomReference)}/device-pins`, session, pin);
    if (response.status !== 201 && response.status !== 200) throw new Error(String(response.body.errcode ?? "EC_DEVICE_BINDING_INVALID"));
  }

  async confirmRoomContact(session: AuthSession, roomReference: string, account: string, id: string, verifiedKey: string): Promise<void> {
    const url = `/api/linear-silo/v1/rooms/${encodeURIComponent(roomReference)}/device-pins`;
    const response = await fetch(url, { headers: { authorization: `Bearer ${session.accessToken}` }, cache: "no-store" });
    const directory = await response.json();
    if (!response.ok || !Array.isArray(directory.devices) || !directory.devices.some((d: Record<string, unknown>) =>
      d.account_id === account && d.device_id === id && d.identity_key === verifiedKey)) throw new Error("EC_DEVICE_BINDING_INVALID");
    const peer = { conversationId: roomReference.split("@")[0], peerAccountId: account, peerDeviceId: id, peerIdentityKey: verifiedKey };
    await this.worker.call("room-pin-confirm", session.accountId, peer);
    if (account !== session.accountId) await this.publishRoomPin(session, roomReference, peer);
  }
}

let current: Vault | null = null;
export function getVault(): Vault {
  current ??= new Vault();
  return current;
}

/** 站內導覽：保留同一個 Worker（重新整理才會重建）。 */
export function navigate(url: string, options: { replace?: boolean } = {}): void {
  if (options.replace) window.history.replaceState(null, "", url);
  else window.history.pushState(null, "", url);
  window.dispatchEvent(new Event("exine:navigate"));
}
