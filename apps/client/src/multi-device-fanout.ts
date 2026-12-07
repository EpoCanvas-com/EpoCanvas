// PREVIEW — ALPHA-1-B03B-CLIENT-DPS-20261031
// B-03b-1 客戶端多設備 DPS 送訊／收訊（主執行緒端）。私鑰、KDF 輸出、ratchet 狀態只在 crypto Worker；
// 本檔只處理名冊、收件集合、公開 X3DH 欄位、不透明密文與 HTTP／SSE。
// 規格錨點：ECCP_V7_4_COMPLETE_ARCHITECTURE.md :6872-6887（dps_id）、:13742-13747（RecipientDeviceSet）、
// :13749-13768（ROSTER-REFRESH-001）、:13770-13805（逐設備信封、冪等）、:13807（只解自己的信封）、:13811（撤銷）。
// 伺服器契約：REPORTS.md [ALPHA-1-B03A-FANOUT-SERVER-20261027]。
// PREVIEW — ALPHA-1-B03C-HANDSHAKE-TRANSPORT-20261102：X3DH initial 改以 initial_message_v2 容器隨 fan-out 信封經伺服器
// 傳遞（:13534-13587、:13606-13636、:17636-17708）；不再使用記憶體中繼。
// 本檔不構成任何 Phase／批次／profile 完成證據；未簽發；無 secure 宣稱。
import { sha256 } from "@noble/hashes/sha2.js";

import { classifyDecryptionFailure } from "./chat-state";
import { newIdempotencyKeyV7, newMessageId } from "./eccp-ids";
import { STREAM_TERMINATED_EVENT, parseStreamTermination } from "./session-authority";

export interface CryptoWorkerPort {
  call<T>(op: string, user: string, payload?: Record<string, unknown>): Promise<T>;
}

export interface DeviceAddress {
  accountId: string;
  deviceId: string;
}

/** X3DH 發起端公開資料（B-03b 記憶體中繼時期的 JSON 欄位；B-03c 起不再傳送，僅保留型別相容）。 */
export interface X3dhInitialRecord {
  dpsIdBase64: string;
  conversationId: string;
  handshakeGeneration: 1;
  initiatorAccountId: string;
  initiatorDeviceId: string;
  responderAccountId: string;
  responderDeviceId: string;
  initiatorIdentityPublicBase64: string;
  initiatorEphemeralPublicBase64: string;
  initiatorRatchetPublicBase64: string;
  adX3dhBase64: string;
  spkId: number;
  opkId: number | null;
}

/**
 * B-03b 時期的記憶體中繼介面。B-03c 起 X3DH initial 以 initial_message_v2 容器隨 fan-out 信封經伺服器傳遞，
 * MultiDeviceMessenger 不再呼叫本介面；僅保留型別以免既有呼叫端編譯失敗。
 * @deprecated
 */
export interface HandshakeRelayPort {
  publishInitial(record: X3dhInitialRecord): Promise<void>;
  fetchInitial(dpsIdBase64: string, responderDeviceId: string): Promise<X3dhInitialRecord | null>;
}

/** Worker dps-initiate 回傳的 initial 信封欄位（線上要送的容器與公開 metadata）。 */
interface InitialEnvelopeFields {
  dpsIdBase64: string;
  handshakeGeneration: string;
  handshakeIdBase64: string;
  containerBase64: string;
}

/** PREVIEW HS-1：伺服器只保存密文與公開欄位，候選會話仍由 Worker 的封裝儲存恢復。 */
export type HandshakeEscrow = {
  room_reference: string; opaque_room_ref: string; creator_account_id: string; creator_device_id: string;
  counterpart_account_id: string; counterpart_device_id: string; message_id: string; prekey_bundle_id: string;
  initial_message_base64: string; dps_id_32: string; handshake_generation: string; handshake_id: string;
  state: "prepared" | "accepted_pending" | "enqueued";
  handshake_retry_allowed?: boolean;
};

export interface MessengerClock {
  nowMs(): number;
}

export interface MultiDeviceMessengerOptions {
  worker: CryptoWorkerPort;
  user: string;
  accountId: string;
  deviceId: string;
  counterpartAccountId: string;
  conversationId: string;
  roomReference: string;
  routeToken: string;
  ecasBaseUrl: string;
  siloBaseUrl: string;
  getAccessToken: () => string;
  /** @deprecated B-03c 起不使用（握手資料經伺服器）；傳入也不會被呼叫。 */
  relay?: HandshakeRelayPort;
  fetchImpl?: typeof fetch;
  clock?: MessengerClock;
  rosterTtlMs?: number;
  roomTrust?: "direct" | "paired";
}

export type FanoutParticipation = "included" | "excluded-by-cap";

export interface SendResult {
  outcome?: "sent";
  messageId: string;
  state: "sent";
  attempts: number;
  targets: DeviceAddress[];
  newDpsCount: number;
  replayed: boolean;
  /** PREVIEW UX-1：伺服器入列回執的序號與時間（冪等重送時沿用首次回執）；舊路徑不帶時為 undefined。 */
  sequence?: string;
  createdAtMs?: number;
}

export type BlockedSendResult = Omit<SendResult, "outcome" | "state"> & { outcome: "blocked_awaiting_acceptance" | "blocked_terminal_acceptance"; state: "blocked" };
export type ReplyBufferReason = "max_messages" | "max_bytes" | "ttl_expired";
type ReceiptState = { attempts: Array<{ dpsIdBase64: string; state: string; errcode: string | null }> };
type AppliedReceipt = { result: "applied" | "ignored"; activated?: boolean; state?: string; requiresReset?: boolean; reason?: string };
type ReceiptDelivery = { receipt: Record<string, unknown>; idempotencyKey: string };
const RECEIPT_FIELDS = ["decided_at_ms", "dps_id_32", "errcode", "handshake_generation", "handshake_id", "initial_message_hash", "initiator_device_id", "jti", "opaque_room_ref", "outcome", "responder_device_id", "device_signature"];
const NEGATIVE_RECEIPTS = new Set(["EC_X3DH_METADATA_MISSING", "EC_X3DH_METADATA_MISMATCH", "EC_X3DH_AEAD_AUTH_FAILED", "EC_X3DH_DPS_ALREADY_ESTABLISHED", "EC_X3DH_INITIAL_MESSAGE_INVALID", "EC_X3DH_ALL_ZERO_DH"]);
export const PREMATURE_DR_MAX_MESSAGES = 32;
export const PREMATURE_DR_MAX_BYTES = 512 * 1024;
export const PREMATURE_DR_TTL_MS = 60_000;

export interface ReceivedMessage {
  envelopeId: string;
  messageId: string;
  senderAccountId: string;
  senderDeviceId: string;
  plaintext: string;
  /** PREVIEW UX-1：伺服器序號與寄件時間（顯示與已讀標記用）。 */
  sequence: string;
  createdAtMs: number;
}

export interface HistoryMessage {
  messageId: string; senderAccountId: string; direction: "in" | "out";
  plaintext: string; sequence: string;
}

/** PREVIEW UX-1：Worker history-page／history-summary 的輸出（不含 ACK、信封識別或密文雜湊）。 */
export interface HistoryView {
  messageId: string; senderAccountId: string; direction: "in" | "out";
  plaintext: string; sequence: string; createdAtMs: number;
}

export interface ReceiveFailure {
  envelopeId: string;
  messageId: string;
  senderDeviceId: string;
  code: string;
  retry: "allowed" | "forbidden";
}

export interface InboxResult {
  messages: ReceivedMessage[];
  failures: ReceiveFailure[];
  awaitingHandshake: number;
  /** 已接受過的同一 initial（同 handshake_id）再次送達：冪等，不重解、不改狀態（:13631-13633）。 */
  handshakeReplays: number;
  timedOut: boolean;
  replyBufferOutcome?: "reply_buffer_overflow";
  replyBufferOverflowReason?: ReplyBufferReason;
  acceptance?: "awaiting_acceptance" | "accepted" | "terminal_failed";
  acceptanceErrcode?: string;
  receiptFailure?: string;
}

export interface MessengerStats {
  rosterFetches: number;
  bundleClaims: number;
  x3dhInitiated: number;
  x3dhResponded: number;
  fanoutPosts: number;
  acksFailed: number;
  redeliveriesSkipped: number;
}

/** ROSTER-REFRESH-001（:13749）：快取可用，但週期 ≤ 60s MUST 刷新。 */
export const ROSTER_TTL_MAX_MS = 60_000;
/** 名冊競態：伺服器以集合不符拒絕後，刷新名冊最多重試一次（本任務指令；規格原文無次數字句）。 */
export const MAX_ROSTER_REFRESH_RETRIES = 1;
/**
 * 傳輸中斷（請求已送出但未收到回應）時沿用規格已登錄的最接近碼 `EC_IDENTITY_UNAVAILABLE`
 * （ECCP :18080「Timeout, transport failure … MUST fail closed as 503」；原文語境為身分控制面，此處為保守借用）。
 * 建議新增 fan-out 專用傳輸碼，已登記 STRICT-COMPLETION-BACKLOG 待所有者確認（STABLE-1 T3）。
 */
export const TRANSPORT_FAILURE_CODE = "EC_IDENTITY_UNAVAILABLE";

export class MessengerError extends Error {
  readonly code: string;
  readonly status: number;
  constructor(code: string, status: number, readonly subject: "self" | "peer" | "room" | "cap" = "self") {
    super(code);
    this.name = "MessengerError";
    this.code = code;
    this.status = status;
  }
}
class ReceiptReturnError extends MessengerError {}

/**
 * 送出失敗發生的階段（PREVIEW B-03b-2，供介面誠實顯示原因）：
 * `roster` 取名冊／判定 cap 窗口；`seal` 領 bundle 或 Worker 加密；`post` fan-out 請求本身（含伺服器拒絕與傳輸中斷）。
 */
export type SendStage = "roster" | "seal" | "post";

export class FanoutSendError extends MessengerError {
  readonly attempts: number;
  readonly messageId: string;
  readonly stage: SendStage;
  /** PREVIEW UX-1：呼叫端給的送出期限已到（Baseline §5.3 的 30 秒邊界），請求被中止；伺服器是否已寫入未知。 */
  readonly timedOut: boolean;
  constructor(code: string, status: number, attempts: number, messageId: string, stage: SendStage = "post", timedOut = false, subject: MessengerError["subject"] = "self") {
    super(code, status, subject);
    this.name = "FanoutSendError";
    this.attempts = attempts;
    this.messageId = messageId;
    this.stage = stage;
    this.timedOut = timedOut;
  }
}

const encoder = new TextEncoder();

function base64Url(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/u, "");
}

function compareBytes(left: Uint8Array, right: Uint8Array): number {
  const length = Math.min(left.length, right.length);
  for (let index = 0; index < length; index += 1) if (left[index] !== right[index]) return left[index] - right[index];
  return left.length - right.length;
}

/** :6875-6876 `dps_id = SHA-256(conversation_id || 0x00 || min(dev_A,dev_B) || 0x00 || max(dev_A,dev_B))`，位元組比較、與發起方無關。 */
export function computeDpsId(conversationId: string, deviceA: string, deviceB: string): Uint8Array {
  const a = encoder.encode(deviceA);
  const b = encoder.encode(deviceB);
  const [low, high] = compareBytes(a, b) <= 0 ? [a, b] : [b, a];
  const conversation = encoder.encode(conversationId);
  const input = new Uint8Array(conversation.length + 1 + low.length + 1 + high.length);
  input.set(conversation, 0);
  input.set(low, conversation.length + 1);
  input.set(high, conversation.length + 1 + low.length + 1);
  return sha256(input);
}

function addressKey(address: DeviceAddress): string {
  return `${address.accountId}\u0000${address.deviceId}`;
}

function compareText(left: string, right: string): number {
  return left < right ? -1 : left > right ? 1 : 0;
}

/** :13742-13747 `RecipientDeviceSet = Roster(R) ∪ (Roster(A) \ {S})`；以帳號、設備碼點序排序以利比對。 */
export function computeRecipientDeviceSet(input: {
  senderAccountId: string;
  senderDeviceId: string;
  counterpartAccountId: string;
  senderRoster: readonly string[];
  counterpartRoster: readonly string[];
}): DeviceAddress[] {
  const set = new Map<string, DeviceAddress>();
  for (const deviceId of input.counterpartRoster) {
    const address = { accountId: input.counterpartAccountId, deviceId };
    set.set(addressKey(address), address);
  }
  for (const deviceId of input.senderRoster) {
    if (deviceId === input.senderDeviceId) continue;
    const address = { accountId: input.senderAccountId, deviceId };
    set.set(addressKey(address), address);
  }
  return [...set.values()].sort((x, y) => compareText(x.accountId, y.accountId) || compareText(x.deviceId, y.deviceId));
}

/** 一般信封帶 header/ciphertext/tag；initial 信封（B-03c）帶完整容器於 ciphertext 與三欄 X3DH metadata，無 header/tag。 */
interface WireEnvelope {
  target_account_id: string;
  target_device_id: string;
  header?: string;
  ciphertext: string;
  tag?: string;
  dps_id_32?: string;
  handshake_generation?: string;
  handshake_id?: string;
}

interface PendingSend {
  messageId: string;
  plaintext: string;
  idempotencyKey: string;
  createdAtMs: number;
  /** 每目標密文快取：重試沿用同一 message_id 與既有目標密文（:13785-13805），避免 ratchet 計數跳號。 */
  envelopes: Map<string, WireEnvelope>;
  targets: DeviceAddress[];
  body: Record<string, unknown> | null;
  newDpsCount: number;
  /** 最近一次 fan-out 請求的結果：`transport` = 已送出但未收到回應（伺服器是否寫入未知）。 */
  lastPost: "none" | "transport" | "rejected" | "accepted";
  /** Server-confirmed, uncommitted rejection permits a new generation. */
  generationRetryAllowed?: boolean;
  allocations?: Map<string, { trustedIdentityKey: string; retryGeneration: boolean }>;
  retryDeposit?: Record<string, unknown>;
  /** PREVIEW N-01b：本則 initial 領取到的 bundle_id（每目標），供 accept 的 prekey_bundle_id 使用。 */
  claimedBundleIds?: Map<string, string>;
  /** PREVIEW UX-1：伺服器入列回執（201／冪等 200）的序號與時間。 */
  receipt?: { sequence: string; createdAtMs: number };
}

type OutgoingIntent = {
  messageId: string; plaintext: string; createdAtMs: number; queued: boolean;
  paused?: "terminal" | "review" | "order" | "trust";
  revision?: number;
  uncertainDeposit?: boolean;
  packet?: { idempotencyKey: string; body: Record<string, unknown> & { envelopes: WireEnvelope[] }; rejected: boolean; generationRetryAllowed?: boolean; deposit?: Record<string, unknown> };
};

interface StoredEnvelope {
  envelope_id: string;
  sender_account_id: string;
  sender_device_id: string;
  message_id: string;
  target_device_id?: string | null;
  header: string | null;
  ciphertext: string;
  tag: string | null;
  dps_id_32?: string | null;
  handshake_generation?: string | null;
  handshake_id?: string | null;
  cursor: string;
  sequence: string;
  created_at_ms: number;
}

type EnvelopeOutcome =
  | { kind: "skipped"; ackPending?: boolean }
  | { kind: "message"; message: ReceivedMessage; ackPending?: boolean; receiptFailure?: string }
  | { kind: "failure"; failure: ReceiveFailure; settled: boolean }
  | { kind: "awaiting-handshake" }
  | { kind: "handshake-replay"; ackPending?: boolean };

const systemClock: MessengerClock = { nowMs: () => Date.now() };

const sendChecks = new WeakMap<AbortSignal, () => void>();
function checkSend(signal?: AbortSignal) {
  if (signal) sendChecks.get(signal)?.();
}

export class MultiDeviceMessenger {
  private retired = false;
  retire() { this.retired = true; }
  private sendOperations = 0;
  get sendBusy() { return this.sendOperations > 0; }
  private readonly options: MultiDeviceMessengerOptions;
  private readonly fetchImpl: typeof fetch;
  private readonly clock: MessengerClock;
  private readonly rosterTtlMs: number;
  private readonly rosters = new Map<string, { devices: string[]; fetchedAtMs: number }>();
  private readonly pending = new Map<string, PendingSend>();
  private readonly outgoing = new Map<string, OutgoingIntent>();

  get queueHead(): OutgoingIntent | undefined {
    return [...this.outgoing.values()].find(entry => entry.queued);
  }

  stageOutgoing(messageId: string, plaintext: string, offline: boolean): Promise<OutgoingIntent> {
    return this.serializeSend(async () => {
      let createdAtMs = Date.now();
      for (const entry of this.outgoing.values()) createdAtMs = Math.max(createdAtMs, entry.createdAtMs + 1);
      const intent = { messageId, plaintext, queued: offline || !!this.queueHead, createdAtMs };
      await this.writeIntent(intent, false);
      return intent;
    });
  }

  private get outgoingOwner() {
    const { accountId, deviceId, conversationId } = this.options;
    return { accountId, deviceId, conversationId };
  }

  private async writeIntent(intent: OutgoingIntent, update = true): Promise<void> {
    const { revision } = await this.workerCall<{ revision: number }>("outgoing-save", { ...intent, ...this.outgoingOwner, update });
    this.outgoing.set(intent.messageId, { ...intent, revision });
  }

  canCancel(messageId: string): boolean {
    const entry = this.outgoing.get(messageId);
    return !!entry && !entry.uncertainDeposit && (!entry.packet || entry.packet.rejected && !entry.packet.deposit);
  }

  recoveryState(messageId: string) {
    return this.outgoing.get(messageId)?.paused;
  }

  cancelOutgoing(messageId: string): Promise<void> {
    return this.serializeSend(async () => {
      await this.workerCall("outgoing-cancel", { messageId, ...this.outgoingOwner });
      this.outgoing.delete(messageId);
      this.pending.delete(messageId);
    });
  }

  // The vault shares one messenger between the room and its watcher. Check ownership inside its send lock.
  deliverOutgoing(requestedId: string | undefined, automatic = false, active = () => true) {
    if (automatic && this.sendBusy) return Promise.resolve({ state: "waiting" as const });
    return this.sendAttempt(requestedId ?? "", 30_000, async signal => {
      if (automatic && requestedId === undefined) await this.restoreOutgoingUnlocked();
      checkSend(signal);
      const messageId = requestedId ?? this.queueHead?.messageId;
      if (!messageId || !active()) return { state: "waiting" as const };
      const intent = this.outgoing.get(messageId);
      if (!intent) {
        const prior = this.pending.get(messageId);
        if (prior?.lastPost === "accepted") return this.sentResult(prior, 0, true);
        throw new MessengerError("EC_INVALID_REQUEST", 0);
      }
      const head = this.queueHead;
      const choosingLegacyOrder = !automatic && intent.paused === "order" && head?.paused === "order" && head.createdAtMs === intent.createdAtMs;
      if (choosingLegacyOrder && [...this.outgoing.values()].some(other => other.queued && other.createdAtMs === intent.createdAtMs &&
          other.messageId !== messageId && other.packet && !other.packet.rejected)) return { state: "waiting" as const };
      if ((head && head.messageId !== messageId && !choosingLegacyOrder) || (automatic && (!intent.queued || intent.paused)) || intent.paused === "terminal")
        return { state: "waiting" as const };
      try {
        const options = { messageId, signal };
        const gate = this.pending.has(messageId) && !intent.packet ? await this.receiptGate(messageId, signal) : null;
        checkSend(signal);
        const result = gate ?? (this.pending.has(messageId)
          ? await this.retrySendUnlocked(messageId, options) : await this.sendUnlocked(intent.plaintext, options));
        if (result.state === "blocked" && result.outcome === "blocked_terminal_acceptance")
          await this.writeIntent({ ...intent, paused: "terminal" });
        return result;
      } catch (error) {
        checkSend(signal);
        const current = this.outgoing.get(messageId);
        const transient = error instanceof MessengerError && (error.status === 0 && error.code === TRANSPORT_FAILURE_CODE || error.status >= 500 ||
          [408, 429].includes(error.status) || error instanceof FanoutSendError && error.timedOut);
        if (current && !transient) {
          const needsTrust = error instanceof FanoutSendError && error.stage === "seal" && error.subject === "peer"
            && error.code === "EC_DEVICE_BINDING_INVALID" && !current.packet;
          await this.writeIntent({ ...current, paused: needsTrust ? "trust" : this.canCancel(messageId) ? "terminal" : "review" });
        }
        throw error;
      }
    });
  }

  restoreOutgoing(): Promise<OutgoingIntent[]> {
    return this.serializeSend(() => this.restoreOutgoingUnlocked());
  }

  private async restoreOutgoingUnlocked(): Promise<OutgoingIntent[]> {
    const rows = await this.workerCall<OutgoingIntent[]>("outgoing-list", this.outgoingOwner);
    rows.sort((a, b) => a.createdAtMs - b.createdAtMs || a.messageId.localeCompare(b.messageId));
    this.outgoing.clear();
    // Older rows carry only wall time and a random ID. Ask the user to resolve an unrecoverable tie.
    const queueTimes = new Set<number>(), ambiguousTimes = new Set<number>();
    for (const row of rows) {
      if (!row.queued) continue;
      if (queueTimes.has(row.createdAtMs)) ambiguousTimes.add(row.createdAtMs);
      queueTimes.add(row.createdAtMs);
    }
    for (const intent of rows) {
      if (intent.queued && !intent.paused && ambiguousTimes.has(intent.createdAtMs)) intent.paused = "order";
      this.outgoing.set(intent.messageId, intent);
      const packet = intent.packet;
      if (!packet || this.pending.has(intent.messageId)) continue;
      const targets = packet.body.envelopes.map(env => ({ accountId: env.target_account_id, deviceId: env.target_device_id }));
      this.pending.set(intent.messageId, { messageId: intent.messageId, plaintext: intent.plaintext, idempotencyKey: packet.idempotencyKey,
        createdAtMs: Number(packet.body.created_at_ms), targets, body: packet.body,
        envelopes: new Map(targets.map((target, i) => [addressKey(target), packet.body.envelopes[i]])),
        newDpsCount: 0, lastPost: packet.rejected ? "rejected" : "transport", retryDeposit: packet.deposit, generationRetryAllowed: packet.generationRetryAllowed === true });
    }
    return rows;
  }

  private readonly resumedMessageIds = new Map<string, string>();
  private readonly seen = new Set<string>();
  private cursor: string | null = null;
  // PREVIEW LIFECYCLE-1：SSE 已獲獨占 lease，保留其信封供下一次序列化收件處理。
  private pushedEnvelopes: StoredEnvelope[] = [];
  private inboxWork: Promise<unknown> = Promise.resolve();
  private sendWork: Promise<unknown> = Promise.resolve();
  private maxInitialPayloadBytes = 64_000;
  private inbound: Promise<void> = Promise.resolve();
  private receiptWork: Promise<ReceiptState> | null = null;
  private untrustedRestoredDps: string | null = null;
  private readonly replyBuffers = new Map<string, { entries: Map<string, StoredEnvelope>; bytes: number; startedAtMs: number; reason?: ReplyBufferReason }>();
  private readonly counters: MessengerStats = { rosterFetches: 0, bundleClaims: 0, x3dhInitiated: 0, x3dhResponded: 0, fanoutPosts: 0, acksFailed: 0, redeliveriesSkipped: 0 };

  constructor(options: MultiDeviceMessengerOptions) {
    this.options = options;
    this.fetchImpl = options.fetchImpl ?? ((input, init) => fetch(input, init));
    this.clock = options.clock ?? systemClock;
    this.rosterTtlMs = Math.min(options.rosterTtlMs ?? ROSTER_TTL_MAX_MS, ROSTER_TTL_MAX_MS);
  }

  get stats(): MessengerStats {
    return { ...this.counters };
  }

  /** PREVIEW UX-1：本設備在此房間的收件路由權杖（背景收訊開 SSE 用；本來就在主執行緒記憶體）。 */
  get routeToken(): string {
    return this.options.routeToken;
  }

  // ── 名冊（C1）────────────────────────────────────────────────────────────

  async refreshRosters(): Promise<void> {
    for (const accountId of [this.options.accountId, this.options.counterpartAccountId]) {
      this.rosters.set(accountId, { devices: await this.fetchRoster(accountId), fetchedAtMs: this.clock.nowMs() });
    }
  }

  /** 撤銷推播等事件 MUST 使快取失效（:13749）。 */
  invalidateRosters(accountId?: string): void {
    if (accountId === undefined) this.rosters.clear();
    else this.rosters.delete(accountId);
  }

  async recipientSet(signal?: AbortSignal): Promise<DeviceAddress[]> {
    const [senderRoster, counterpartRoster] = await this.currentRosters(signal);
    return computeRecipientDeviceSet({
      senderAccountId: this.options.accountId,
      senderDeviceId: this.options.deviceId,
      counterpartAccountId: this.options.counterpartAccountId,
      senderRoster,
      counterpartRoster,
    });
  }

  /** 伺服器名冊即 cap 窗口（registered_at DESC 前 cap 台）；不在窗口內 = 本設備不參與扇出。 */
  async fanoutParticipation(signal?: AbortSignal): Promise<FanoutParticipation> {
    const [senderRoster] = await this.currentRosters(signal);
    return senderRoster.includes(this.options.deviceId) ? "included" : "excluded-by-cap";
  }

  private async currentRosters(signal?: AbortSignal): Promise<[string[], string[]]> {
    const now = this.clock.nowMs();
    const result: string[][] = [];
    for (const accountId of [this.options.accountId, this.options.counterpartAccountId]) {
      const cached = this.rosters.get(accountId);
      if (cached && now - cached.fetchedAtMs < this.rosterTtlMs) {
        result.push(cached.devices);
        continue;
      }
      const devices = await this.fetchRoster(accountId, signal);
      this.rosters.set(accountId, { devices, fetchedAtMs: this.clock.nowMs() });
      result.push(devices);
    }
    return [result[0], result[1]];
  }

  private async fetchRoster(accountId: string, signal?: AbortSignal): Promise<string[]> {
    this.counters.rosterFetches += 1;
    let body: unknown;
    try { body = await this.requestJson(`${this.options.ecasBaseUrl}/ecas/v1/devices/${encodeURIComponent(accountId)}/roster`, signal); }
    catch (error) {
      if (error instanceof MessengerError && error.code === "EC_ROSTER_ACCESS_DENIED")
        throw new MessengerError(error.code, error.status, "room");
      throw error;
    }
    if (!Array.isArray(body)) throw new MessengerError("EC_ROSTER_ACCESS_DENIED", 0);
    return body.map((entry: { device_id?: unknown }) => {
      if (typeof entry?.device_id !== "string") throw new MessengerError("EC_ROSTER_ACCESS_DENIED", 0);
      return entry.device_id;
    });
  }

  // ── 送訊（C2、C3）────────────────────────────────────────────────────────

  async send(plaintext: string, options: { messageId?: string; deadlineMs?: number } = {}): Promise<SendResult | BlockedSendResult> {
    const messageId = options.messageId ?? newMessageId();
    return this.sendAttempt(messageId, options.deadlineMs, signal => this.sendUnlocked(plaintext, { messageId, signal }));
  }

  private serializeSend<T>(operation: () => Promise<T>): Promise<T> {
    this.sendOperations++;
    const work = this.sendWork.then(operation).finally(() => { this.sendOperations--; });
    this.sendWork = work.catch(() => undefined);
    return work;
  }

  private async receiptGate(messageId: string, signal?: AbortSignal): Promise<BlockedSendResult | null> {
    checkSend(signal);
    let receiptState = await this.workerCall<ReceiptState>("dps-receipt-state", { opaqueRoomRef: this.options.conversationId });
    const blocked = { messageId, state: "blocked" as const, attempts: 0, targets: [], newDpsCount: 0, replayed: false };
    if (this.options.roomTrust && receiptState.attempts.some(attempt => attempt.state === "enqueued")) {
      // A receipt can arrive while this device is offline or between stream polls.
      checkSend(signal);
      receiptState = await this.reconcileAcceptanceReceipts(signal);
    }
    checkSend(signal);
    const pending = receiptState.attempts.filter(attempt => attempt.state === "enqueued");
    if (pending.length) {
      if (!this.options.roomTrust) return { ...blocked, outcome: "blocked_awaiting_acceptance" };
      const targets = await this.recipientSet(signal ?? AbortSignal.timeout(10_000));
      checkSend(signal);
      const required = new Set(targets.map(target => base64Url(computeDpsId(this.options.conversationId, this.options.deviceId, target.deviceId))));
      if (pending.some(attempt => required.has(attempt.dpsIdBase64))) return { ...blocked, outcome: "blocked_awaiting_acceptance" };
    }
    if (receiptState.attempts.some((attempt) => attempt.state === "terminal_failed") && !receiptState.attempts.some((attempt) => attempt.state === "accepted"))
      return { ...blocked, outcome: "blocked_terminal_acceptance" };
    return null;
  }

  private async sendUnlocked(plaintext: string, options: { messageId: string; signal?: AbortSignal }): Promise<SendResult | BlockedSendResult> {
    const { messageId, signal } = options;
    const blocked = await this.receiptGate(messageId, signal);
    checkSend(signal);
    if (blocked) return blocked;
    if (this.pending.has(messageId)) throw new FanoutSendError("EC_ENVELOPE_REPLAY", 0, 0, messageId);
    const record: PendingSend = {
      messageId,
      plaintext,
      idempotencyKey: newIdempotencyKeyV7(),
      createdAtMs: Date.now(),
      envelopes: new Map(),
      targets: [],
      body: null,
      newDpsCount: 0,
      lastPost: "none",
    };
    this.pending.set(messageId, record);
    return this.runSend(record, options.signal);
  }

  /**
   * PREVIEW N-01b：accept 前（名冊只對 active 房開放，mvp-2 device-roster.mjs:59）為指名的受邀設備預先準備 X3DH initial：
   * 配置 attempt → 領 bundle → Worker 內 dps-initiate（attempt＝prepared，不 fan-out、DPS 不可用）。
   * 回傳 accept 需要的 bundle_id 與 initial 容器（公開位元組）。房間 active 後呼叫 retrySend(messageId)：
   * 名冊重算後仍在集合內的目標沿用同一容器（cachedInitialUsable），伺服器 201／200 才推進為 enqueued。
   */
  async prepareRoomHandshake(target: DeviceAddress, plaintext: string, options: { messageId?: string; trustedIdentityKey: string }): Promise<{ messageId: string; prekeyBundleId: string; initialMessageBase64: string; dpsId: string; generation: string; handshakeId: string }> {
    return this.serializeSend(() => this.prepareRoomHandshakeUnlocked(target, plaintext, options));
  }

  private async prepareRoomHandshakeUnlocked(target: DeviceAddress, plaintext: string, options: { messageId?: string; trustedIdentityKey: string }) {
    const messageId = options.messageId ?? newMessageId();
    if (this.pending.has(messageId)) throw new FanoutSendError("EC_ENVELOPE_REPLAY", 0, 0, messageId);
    const record: PendingSend = {
      messageId,
      plaintext,
      idempotencyKey: newIdempotencyKeyV7(),
      createdAtMs: Date.now(),
      envelopes: new Map(),
      targets: [],
      body: null,
      newDpsCount: 0,
      lastPost: "none",
    };
    if (!options.trustedIdentityKey) throw new MessengerError("EC_DEVICE_BINDING_INVALID", 0);
    if (this.options.roomTrust) await this.workerCall("room-pin-confirm", { conversationId: this.options.conversationId,
      peerAccountId: target.accountId, peerDeviceId: target.deviceId, peerIdentityKey: options.trustedIdentityKey });
    this.pending.set(messageId, record);
    try {
      await this.prepare(record, [target], undefined, options.trustedIdentityKey);
    } catch (error) {
      this.pending.delete(messageId);
      if (error instanceof MessengerError) throw new FanoutSendError(error.code, error.status, 0, messageId, "seal", false, error.subject);
      throw error;
    }
    const envelope = record.envelopes.get(addressKey(target));
    const prekeyBundleId = record.claimedBundleIds?.get(addressKey(target));
    // 已有 DPS（非新握手）或未領到 bundle：不是可簽入 accept 的 initial。
    if (!envelope || typeof envelope.handshake_id !== "string" || typeof envelope.ciphertext !== "string" || !prekeyBundleId) {
      this.pending.delete(messageId);
      throw new FanoutSendError("EC_X3DH_METADATA_MISMATCH", 0, 0, messageId, "seal");
    }
    return { messageId, prekeyBundleId, initialMessageBase64: envelope.ciphertext, dpsId: envelope.dps_id_32!, generation: envelope.handshake_generation!, handshakeId: envelope.handshake_id };
  }

  async hasSessionWith(deviceId: string): Promise<boolean> {
    const dpsIdBase64 = base64Url(computeDpsId(this.options.conversationId, this.options.deviceId, deviceId));
    return (await this.workerCall<{ exists: boolean }>("dps-has", { dpsIdBase64 })).exists;
  }

  async restoreRoomHandshake(saved: HandshakeEscrow, plaintext: string): Promise<string> {
    return this.serializeSend(() => this.restoreRoomHandshakeUnlocked(saved, plaintext));
  }

  private async restoreRoomHandshakeUnlocked(saved: HandshakeEscrow, plaintext: string): Promise<string> {
    const inFlight = this.pending.get(this.resumedMessageIds.get(saved.message_id) ?? saved.message_id);
    if (inFlight?.retryDeposit) return "prepared";
    const attempt = await this.workerCall<{ state: string | null; containerBase64?: string; trustedResponderIdentityKeyBase64?: string | null }>("dps-attempt-state", { dpsIdBase64: saved.dps_id_32, handshakeIdBase64: saved.handshake_id });
    const canonical = (s: string) => s.replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/u, "");
    if (!["prepared", "enqueued", "accepted", "terminal_failed", "superseded"].includes(attempt.state ?? "") || !attempt.containerBase64
      || canonical(attempt.containerBase64) !== canonical(saved.initial_message_base64)) throw new MessengerError("EC_X3DH_METADATA_MISMATCH", 0);
    if (attempt.state === "accepted" || attempt.state === "terminal_failed") return attempt.state;
    if (attempt.state === "superseded") {
      if (!saved.handshake_retry_allowed || !attempt.trustedResponderIdentityKeyBase64) return "superseded";
      const latest = await this.workerCall<{ state: string; reservedGeneration: string | null; messageId?: string; recoveryPlaintext?: string; containerBase64?: string; handshakeIdBase64?: string; handshakeGeneration?: string }>("dps-attempt-state", { dpsIdBase64: saved.dps_id_32, restorePendingSend: true });
      const target = { accountId: saved.counterpart_account_id, deviceId: saved.counterpart_device_id };
      const record: PendingSend = { messageId: saved.message_id, plaintext, idempotencyKey: newIdempotencyKeyV7(), createdAtMs: Date.now(),
        targets: [target], envelopes: new Map(), body: null, newDpsCount: 1, lastPost: "none",
        allocations: new Map([[addressKey(target), { trustedIdentityKey: attempt.trustedResponderIdentityKeyBase64, retryGeneration: true }]]) };
      const nextGeneration = (BigInt(saved.handshake_generation) + 1n).toString();
      if (latest.state === "prepared" && latest.messageId && typeof latest.recoveryPlaintext === "string" && latest.containerBase64 && latest.handshakeIdBase64 && latest.handshakeGeneration === nextGeneration) {
        record.messageId = latest.messageId;
        record.plaintext = latest.recoveryPlaintext;
        const container = Uint8Array.from(atob(latest.containerBase64.replaceAll("-", "+").replaceAll("_", "/")), (c) => c.charCodeAt(0));
        const hex = Array.from(container.slice(1, 17), (b) => b.toString(16).padStart(2, "0")).join("");
        const bundleId = `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
        record.envelopes.set(addressKey(target), { target_account_id: target.accountId, target_device_id: target.deviceId,
          ciphertext: latest.containerBase64, dps_id_32: saved.dps_id_32, handshake_generation: latest.handshakeGeneration, handshake_id: latest.handshakeIdBase64 });
        record.retryDeposit = { counterpart_device_id: target.deviceId, counterpart_identity_key: attempt.trustedResponderIdentityKeyBase64,
          prekey_bundle_id: bundleId, message_id: record.messageId, initial_message_base64: latest.containerBase64,
          dps_id_32: saved.dps_id_32, handshake_generation: latest.handshakeGeneration, handshake_id: latest.handshakeIdBase64 };
      } else if (latest.reservedGeneration !== nextGeneration) return "superseded";
      this.pending.set(record.messageId, record);
      this.resumedMessageIds.set(saved.message_id, record.messageId);
      return "prepared";
    }
    // Old draft ledgers omitted the pinned key. A server cannot restore trust;
    // expose an explicit rebuild state instead of waiting indefinitely.
    if (!attempt.trustedResponderIdentityKeyBase64) { this.untrustedRestoredDps = saved.dps_id_32; return "terminal_failed"; }
    if (saved.state === "enqueued") {
      await this.workerCall("dps-attempt-enqueued", { dpsIdBase64: saved.dps_id_32, handshakeIdBase64: saved.handshake_id });
      return "enqueued";
    }
    const pending = this.pending.get(saved.message_id);
    if (pending) {
      // PREVIEW HS-1：容器不變；等待 accept 可能超過 HTTP 的 60 秒窗口。結果未知時仍沿用已送的完整本文。
      if (pending.lastPost !== "transport" && pending.lastPost !== "accepted") pending.createdAtMs = Date.now();
      return attempt.state!;
    }
    const target = { accountId: saved.counterpart_account_id, deviceId: saved.counterpart_device_id };
    const envelope: WireEnvelope = { target_account_id: target.accountId, target_device_id: target.deviceId,
      ciphertext: saved.initial_message_base64, dps_id_32: saved.dps_id_32, handshake_generation: saved.handshake_generation, handshake_id: saved.handshake_id };
    this.pending.set(saved.message_id, { messageId: saved.message_id, plaintext, idempotencyKey: newIdempotencyKeyV7(), createdAtMs: Date.now(),
      envelopes: new Map([[addressKey(target), envelope]]), targets: [target], body: null, newDpsCount: 1, lastPost: "none" });
    return attempt.state!;
  }

  /**
   * PREVIEW B-03b-2：介面「重試」入口（同一 message_id）。
   * - 上次 fan-out 已送出但未收到回應（結果未知）→ 沿用同一 Idempotency-Key 與本文重送；伺服器若已寫入即回原結果（200），不重複。
   * - 上次被伺服器明確拒絕、或尚未送出（名冊／加密階段失敗）→ 換新 Idempotency-Key、使名冊快取失效並重算收件集合；
   *   仍在集合內的目標沿用既有密文（:13785-13805），不重新加密。
   * - 已送達者直接回報已送出。
   */
  async retrySend(messageId: string, options: { deadlineMs?: number } = {}): Promise<SendResult> {
    return this.sendAttempt(messageId, options.deadlineMs, signal => this.retrySendUnlocked(messageId, { signal }));
  }

  private async retrySendUnlocked(messageId: string, options: { signal?: AbortSignal }): Promise<SendResult> {
    messageId = this.resumedMessageIds.get(messageId) ?? messageId;
    const record = this.pending.get(messageId);
    if (!record) throw new FanoutSendError("EC_INVALID_REQUEST", 0, 0, messageId, "post");
    if (record.lastPost === "accepted") return this.sentResult(record, 0, true);
    if ((record.lastPost === "transport" || this.outgoing.get(messageId)?.uncertainDeposit) && record.body)
      return this.resendRecord(record, options.signal);
    if (record.lastPost !== "none" || !this.outgoing.has(messageId)) {
      record.idempotencyKey = newIdempotencyKeyV7();
      record.createdAtMs = Date.now();
    }
    this.invalidateRosters();
    return this.runSend(record, options.signal);
  }

  /**
   * PREVIEW UX-1：Baseline §5.3「進入 sending 後 30 秒內必須轉為 sent、partially-sent 或 failed/timeout」。期限到即中止本次送出路徑的
   * 網路請求（名冊、領 bundle、fan-out），以 timedOut 標記拋出；fan-out 已送出未回應者 lastPost 為 transport，重試沿用同一
   * Idempotency-Key 與本文。Worker 內的加密不會被中斷，只是之後不再送出。未給期限時行為與先前相同。
   */
  private async sendAttempt<T>(messageId: string, budget: number | undefined, run: (signal?: AbortSignal) => Promise<T>): Promise<T> {
    if (budget === undefined) return this.serializeSend(() => run());
    const end = performance.now() + budget;
    // Some platforms suspend the monotonic clock during system sleep.
    const latestWallTime = Date.now() + budget;
    const controller = new AbortController();
    const timeout = new FanoutSendError(TRANSPORT_FAILURE_CODE, 0, 0, messageId, "post", true);
    const check = () => {
      if (this.retired) throw new MessengerError("EC_WORKER_KEYREF_INVALIDATED", 0);
      if (performance.now() >= end || Date.now() >= latestWallTime) controller.abort();
      if (controller.signal.aborted) throw timeout;
    };
    sendChecks.set(controller.signal, check);
    const expired = new Promise<never>((_, reject) => {
      controller.signal.addEventListener("abort", () => reject(timeout), { once: true });
    });
    const timer = setTimeout(() => controller.abort(), budget);
    const owned = this.serializeSend(async () => {
      check();
      const result = await run(controller.signal);
      check();
      return result;
    });
    try { return await Promise.race([owned, expired]); }
    finally { clearTimeout(timer); }
  }

  private async runSend(record: PendingSend, signal?: AbortSignal): Promise<SendResult> {
    const messageId = record.messageId;
    let attempts = 0;
    let stage: SendStage = "roster";
    try {
      if ((await this.fanoutParticipation(signal)) === "excluded-by-cap") {
        // 不在自身 cap 窗口：伺服器必以 403 EC_ROSTER_ACCESS_DENIED 拒絕（sovereign-fanout.mjs:300-305），客戶端不假裝成功。
        throw new FanoutSendError("EC_ROSTER_ACCESS_DENIED", 403, 0, messageId, "roster", false, "cap");
      }
      let targets = await this.recipientSet(signal);
      for (;;) {
        if (targets.length === 0) throw new MessengerError("EC_SOVEREIGN_ROOM_NOT_ACTIVE", 409, "room");
        stage = "seal";
        await this.prepare(record, targets, signal);
        attempts += 1;
        stage = "post";
        const outcome = await this.post(record, signal);
        if (outcome.ok) {
          await this.markInitialsEnqueued(record);
          return this.sentResult(record, attempts, outcome.replayed);
        }
        const retryable = record.lastPost === "rejected" && outcome.status === 400 && outcome.code === "EC_INVALID_REQUEST" && attempts <= MAX_ROSTER_REFRESH_RETRIES;
        if (!retryable) throw new FanoutSendError(outcome.code, outcome.status, attempts, messageId, "post", false, outcome.code === "EC_ROSTER_ACCESS_DENIED" ? "room" : "self");
        // 讀法 (a)：伺服器只回 errcode，無專用「集合不符」碼；刷新後集合未變即視為格式錯誤，不重試。
        const previous = targets.map(addressKey).join("\n");
        this.invalidateRosters();
        stage = "roster";
        targets = await this.recipientSet(signal);
        if (targets.map(addressKey).join("\n") === previous) throw new FanoutSendError(outcome.code, outcome.status, attempts, messageId, "post");
      }
    } catch (error) {
      if (error instanceof FanoutSendError) throw error;
      if (error instanceof MessengerError) throw new FanoutSendError(error.code, error.status, attempts, messageId, stage, false, error.subject);
      throw error;
    }
  }

  /** 冪等重送：沿用快取的請求本文與 Idempotency-Key；伺服器對同鍵同雜湊回原結果（200）。 */
  async resend(messageId: string): Promise<SendResult> {
    return this.serializeSend(async () => {
      const record = this.pending.get(messageId);
      if (!record?.body) throw new FanoutSendError("EC_INVALID_REQUEST", 0, 0, messageId);
      return this.resendRecord(record);
    });
  }

  private async resendRecord(record: PendingSend, signal?: AbortSignal): Promise<SendResult> {
    const messageId = record.messageId;
    const outcome = await this.post(record, signal);
    if (!outcome.ok) throw new FanoutSendError(outcome.code, outcome.status, 1, messageId);
    try {
      await this.markInitialsEnqueued(record);
    } catch (error) {
      if (error instanceof MessengerError) throw new FanoutSendError(error.code, error.status, 1, messageId);
      throw error;
    }
    return this.sentResult(record, 1, outcome.replayed);
  }

  /**
   * 伺服器已持久確認（201／冪等 200）後才把本次所有 initial attempt 推進為 enqueued（:13451、:15912）；
   * 被拒（含 413、400、401）時 attempt 停在 prepared。
   */
  private async markInitialsEnqueued(record: PendingSend): Promise<void> {
    for (const envelope of record.envelopes.values()) {
      if (typeof envelope.dps_id_32 !== "string" || typeof envelope.handshake_id !== "string") continue;
      await this.workerCall("dps-attempt-enqueued", { dpsIdBase64: envelope.dps_id_32, handshakeIdBase64: envelope.handshake_id });
    }
    // Receipt push may have preceded the enqueue response. HTTP enqueue success
    // remains success even if this read fails; inbox/reconnect retries it.
    await this.reconcileAcceptanceReceipts().catch(() => undefined);
  }

  private sentResult(record: PendingSend, attempts: number, replayed: boolean): SendResult {
    return {
      messageId: record.messageId, state: "sent", attempts, targets: [...record.targets], newDpsCount: record.newDpsCount, replayed,
      ...(record.receipt ? { sequence: record.receipt.sequence, createdAtMs: record.receipt.createdAtMs } : {}),
    };
  }

  /**
   * PREVIEW B-03d-1：快取信封若為 initial，只有其 attempt 仍為 prepared／enqueued 時才可原位元組重送（:13573-13576）；
   * 已被新 generation 取代（superseded）或終局失敗者不得再送出（:13463-13466），改由 sealFor 重新加密。一般信封照舊沿用。
   */
  private async cachedInitialUsable(envelope: WireEnvelope): Promise<boolean> {
    if (typeof envelope.dps_id_32 !== "string" || typeof envelope.handshake_id !== "string") return true;
    const attempt = await this.workerCall<{ state: string | null }>("dps-attempt-state", { dpsIdBase64: envelope.dps_id_32, handshakeIdBase64: envelope.handshake_id });
    return attempt.state === "prepared" || attempt.state === "enqueued";
  }

  private get pinUrl(): string {
    return `${this.options.siloBaseUrl}/linear-silo/v1/rooms/${encodeURIComponent(this.options.roomReference)}/device-pins`;
  }

  private async trustFor(target: DeviceAddress, signal?: AbortSignal, directory?: unknown): Promise<Record<string, unknown>> {
    checkSend(signal);
    const context = directory ?? await this.requestJson(this.pinUrl, signal);
    if (!context || typeof context !== "object") throw new MessengerError("EC_DEVICE_BINDING_INVALID", 403, "peer");
    const trust = { ...context } as Record<string, unknown>;
    const bindings = { conversationId: this.options.conversationId, peerAccountId: target.accountId, peerDeviceId: target.deviceId };
    if (this.options.roomTrust === "direct") { trust.pins = []; trust.directOnly = true; }
    try {
      await this.workerCall("room-trust-verify", { ...bindings, trust });
      return trust;
    } catch (error) {
      if (!(error instanceof MessengerError) || error.code !== "EC_DEVICE_BINDING_INVALID" || this.options.roomTrust !== "paired") throw error;
    }
    checkSend(signal);
    let response: Response;
    try {
      response = await this.fetchImpl(this.options.ecasBaseUrl + "/ecas/v1/devices/link/endorsement", { method: "POST", signal,
        headers: { authorization: `Bearer ${this.options.getAccessToken()}`, "content-type": "application/json" },
        body: JSON.stringify({ account_id: target.accountId, device_id: target.deviceId, opaque_room_ref: this.options.conversationId }) });
    } catch { throw new MessengerError(TRANSPORT_FAILURE_CODE, 0); }
    if (response.status === 404) throw new MessengerError("EC_DEVICE_BINDING_INVALID", 403, "peer");
    checkSend(signal);
    const proof = await readJsonBody(response);
    if (!response.ok) throw new MessengerError(errcodeOf(proof), response.status);
    checkSend(signal);
    trust.pair = proof;
    await this.workerCall("room-trust-verify", { ...bindings, trust });
    return trust;
  }

  private async prepare(record: PendingSend, targets: DeviceAddress[], signal?: AbortSignal, trustedIdentityKey?: string): Promise<void> {
    const next = new Map<string, WireEnvelope>();
    const proofs = new Map<string, Record<string, unknown>>();
    let directory: unknown;
    if (this.options.roomTrust && !trustedIdentityKey) {
      for (const target of targets) {
        checkSend(signal);
        const cached = record.envelopes.get(addressKey(target));
        if (cached && !cached.handshake_id || await this.hasSessionWith(target.deviceId)) continue;
        directory ??= await this.requestJson(this.pinUrl, signal);
        proofs.set(addressKey(target), await this.trustFor(target, signal, directory));
      }
    }
    for (const target of targets) {
      checkSend(signal);
      const key = addressKey(target);
      const cached = record.envelopes.get(key);
      if (cached && !(record.generationRetryAllowed && cached.handshake_id) && (await this.cachedInitialUsable(cached))) {
        next.set(key, cached);
        continue;
      }
      const envelope = await this.sealFor(target, record, signal, trustedIdentityKey, proofs.get(key));
      next.set(key, envelope);
      record.envelopes.set(key, envelope);
    }
    record.envelopes = next;
    record.generationRetryAllowed = false;
    record.targets = [...targets];
    record.body = {
      sender_account_id: this.options.accountId,
      sender_device_id: this.options.deviceId,
      message_id: record.messageId,
      created_at_ms: record.createdAtMs,
      envelopes: targets.map((target) => next.get(addressKey(target))),
    };
    if (record.retryDeposit && !this.outgoing.has(record.messageId)) await this.postDeposit(record, signal);
  }

  private async postDeposit(record: PendingSend, signal?: AbortSignal): Promise<void> {
    checkSend(signal);
    if (record.retryDeposit) {
      let response: Response;
      try {
        response = await this.fetchImpl(`${this.options.siloBaseUrl}/linear-silo/v1/rooms/${encodeURIComponent(this.options.roomReference)}/handshake`, {
          method: "POST", headers: { authorization: `Bearer ${this.options.getAccessToken()}`, "content-type": "application/json" },
          body: JSON.stringify(record.retryDeposit), signal,
        });
      } catch { throw new MessengerError(TRANSPORT_FAILURE_CODE, 0); }
      const result = await readJsonBody(response);
      if (response.status !== 200 || !result) throw new MessengerError(errcodeOf(result), response.status);
    }
  }

  /**
   * 已有 DPS → Worker 以既有傳送鏈加密為一般信封（:13770-13784）。無 DPS → 領取 PreKey Bundle → Worker 內驗 SPK 簽章、
   * X3DH、以初始傳送鏈加密首則明文並組 initial_message_v2（:13534-13587）→ 回傳 initial 信封：容器為 ciphertext，
   * 附 dps_id_32／handshake_generation／handshake_id（:17636-17661）。重試沿用快取的同一容器位元組（:13573-13576）。
   */
  private async sealFor(target: DeviceAddress, record: PendingSend, signal?: AbortSignal, trustedIdentityKey?: string, trust?: Record<string, unknown>): Promise<WireEnvelope> {
    const dpsIdBase64 = base64Url(computeDpsId(this.options.conversationId, this.options.deviceId, target.deviceId));
    checkSend(signal);
    const existing = await this.workerCall<{ exists: boolean }>("dps-has", { dpsIdBase64 });
    const continuation = record.allocations?.get(addressKey(target));
    trustedIdentityKey ??= continuation?.trustedIdentityKey;
    let retryGeneration = continuation?.retryGeneration ?? false;
    if (!existing.exists) {
      // The v2 container has 170 fixed octets plus a 16-octet tag and no padding.
      // Reject a known size violation before reserving or superseding a generation.
      if (new TextEncoder().encode(record.plaintext).byteLength + 186 > this.maxInitialPayloadBytes)
        throw new MessengerError("EC_PAYLOAD_TOO_LARGE", 413);
      const latest = await this.workerCall<{ state: string | null }>("dps-attempt-state", { dpsIdBase64 });
      if (latest.state === "prepared") {
        const prior = [...this.pending.values()].find((p) => p.lastPost === "rejected" && p.generationRetryAllowed
          && p.envelopes.get(addressKey(target))?.dps_id_32 === dpsIdBase64);
        if (!prior && !trustedIdentityKey) throw new MessengerError("EC_DEVICE_BINDING_INVALID", 403, "peer");
        const old = prior?.envelopes.get(addressKey(target));
        const sealed = old && await this.workerCall<{ state: string | null; trustedResponderIdentityKeyBase64: string | null }>("dps-attempt-state", {
          dpsIdBase64, handshakeIdBase64: old.handshake_id,
        });
        if (!sealed || sealed.state !== "prepared" || !sealed.trustedResponderIdentityKeyBase64)
          throw new MessengerError("EC_SOVEREIGN_ACCEPTANCE_INVALID", 409);
        if (trustedIdentityKey && trustedIdentityKey !== sealed.trustedResponderIdentityKeyBase64)
          throw new MessengerError("EC_DEVICE_BINDING_INVALID", 403, "peer");
        trustedIdentityKey = sealed.trustedResponderIdentityKeyBase64;
        retryGeneration = true;
      } else if (latest.state === "enqueued") {
        throw new MessengerError("EC_SOVEREIGN_ACCEPTANCE_INVALID", 409);
      }
    }
    if (!existing.exists && !trustedIdentityKey && !trust) throw new MessengerError("EC_DEVICE_BINDING_INVALID", 403, "peer");
    if (!existing.exists && trustedIdentityKey) (record.allocations ??= new Map()).set(addressKey(target), { trustedIdentityKey, retryGeneration });
    // PREVIEW B-03d-1：先由 Worker 配置遞增的 handshake_generation，再以之領 bundle（:13474-13476、:13458）；
    // 入列確認前 DPS 不可用，故前次被拒或結果未知的 attempt 不會讓本則改走一般信封。
    checkSend(signal);
    const allocated = existing.exists ? null : await this.workerCall<{ dpsIdBase64: string; exists: boolean; handshakeGeneration: string | null }>("dps-allocate-attempt", {
      conversationId: this.options.conversationId,
      responderDeviceId: target.deviceId,
    });
    if (allocated && allocated.dpsIdBase64 !== dpsIdBase64) throw new MessengerError("EC_X3DH_METADATA_MISMATCH", 0);
    if (allocated && !allocated.exists && allocated.handshakeGeneration) {
      this.counters.bundleClaims += 1;
      const query = new URLSearchParams({ dps_id: dpsIdBase64, handshake_generation: allocated.handshakeGeneration });
      let claimed: unknown;
      try { claimed = await this.requestJson(`${this.options.ecasBaseUrl}/ecas/v1/prekeys/bundle/${encodeURIComponent(target.deviceId)}?${query.toString()}`, signal); }
      catch (error) {
        if (error instanceof MessengerError && error.subject === "peer") this.invalidateRosters(target.accountId);
        throw error;
      }
      const bundle = (claimed as { bundle?: { bundle_id?: unknown; identity_key?: unknown } })?.bundle;
      if (trustedIdentityKey !== undefined && bundle?.identity_key !== trustedIdentityKey) {
        this.invalidateRosters(target.accountId);
        throw new MessengerError("EC_DEVICE_BINDING_INVALID", 403, "peer");
      }
      const claimedBundleId = bundle?.bundle_id;
      if (typeof claimedBundleId === "string") (record.claimedBundleIds ??= new Map()).set(addressKey(target), claimedBundleId);
      checkSend(signal);
      const initiated = await this.workerCall<{ dpsIdBase64: string; created: boolean; initial: InitialEnvelopeFields | null }>("dps-initiate", {
        conversationId: this.options.conversationId,
        responderAccountId: target.accountId,
        responderDeviceId: target.deviceId,
        bundle: bundle ?? null,
        messageId: record.messageId,
        plaintext: record.plaintext,
        handshakeGeneration: allocated.handshakeGeneration,
        nowMs: this.clock.nowMs(),
        trustedIdentityKey,
        trust,
      });
      if (initiated.dpsIdBase64 !== dpsIdBase64) throw new MessengerError("EC_X3DH_METADATA_MISMATCH", 0);
      if (initiated.created && initiated.initial) {
        if (initiated.initial.dpsIdBase64 !== dpsIdBase64) throw new MessengerError("EC_X3DH_METADATA_MISMATCH", 0);
        this.counters.x3dhInitiated += 1;
        record.newDpsCount += 1;
        if (retryGeneration) record.retryDeposit = {
          counterpart_device_id: target.deviceId, counterpart_identity_key: trustedIdentityKey,
          prekey_bundle_id: claimedBundleId, message_id: record.messageId,
          initial_message_base64: initiated.initial.containerBase64, dps_id_32: initiated.initial.dpsIdBase64,
          handshake_generation: initiated.initial.handshakeGeneration, handshake_id: initiated.initial.handshakeIdBase64,
        };
        return {
          target_account_id: target.accountId,
          target_device_id: target.deviceId,
          ciphertext: initiated.initial.containerBase64,
          dps_id_32: initiated.initial.dpsIdBase64,
          handshake_generation: initiated.initial.handshakeGeneration,
          handshake_id: initiated.initial.handshakeIdBase64,
        };
      }
    }
    checkSend(signal);
    const sealed = await this.workerCall<{ header: string; ciphertext: string; tag: string }>("dps-encrypt", {
      dpsIdBase64,
      messageId: record.messageId,
      plaintext: record.plaintext,
    });
    return { target_account_id: target.accountId, target_device_id: target.deviceId, header: sealed.header, ciphertext: sealed.ciphertext, tag: sealed.tag };
  }

  private async post(record: PendingSend, signal?: AbortSignal): Promise<{ ok: true; replayed: boolean } | { ok: false; status: number; code: string }> {
    checkSend(signal);
    this.counters.fanoutPosts += 1;
    const intent = this.outgoing.get(record.messageId);
    if (intent) {
      // Commit exact bytes and idempotency key before network exposure.
      await this.writeIntent({ ...intent, packet: { idempotencyKey: record.idempotencyKey, deposit: record.retryDeposit,
        body: record.body as NonNullable<OutgoingIntent["packet"]>["body"], rejected: false } });
    }
    if (intent && record.retryDeposit) {
      record.lastPost = "transport";
      await this.postDeposit(record, signal);
    }
    checkSend(signal);
    record.generationRetryAllowed = false;
    let response: Response;
    try {
      response = await this.fetchImpl(
        `${this.options.siloBaseUrl}/linear-silo/v1/rooms/${encodeURIComponent(this.options.roomReference)}/fanout`,
        {
          method: "POST",
          headers: {
            authorization: `Bearer ${this.options.getAccessToken()}`,
            "content-type": "application/json",
            "idempotency-key": record.idempotencyKey,
          },
          body: JSON.stringify(record.body),
          signal,
        },
      );
    } catch {
      record.lastPost = "transport";
      return { ok: false, status: 0, code: TRANSPORT_FAILURE_CODE };
    }
    const body = await readJsonBody(response);
    if (response.status === 201 || response.status === 200) {
      // PREVIEW MSG-1：伺服器確認後，自己的明文也由 Worker 封裝落盤；失敗時仍以原請求重試。
      record.lastPost = "transport";
      const receipt = body as { sequence: string; created_at_ms: number } | null;
      // PREVIEW UX-1：回應本文讀到一半被送出期限中止＝結果未知，與傳輸中斷同樣處理（重試沿用同一請求）。
      if (signal?.aborted && (!receipt || typeof receipt.sequence !== "string")) return { ok: false, status: 0, code: TRANSPORT_FAILURE_CODE };
      if (typeof receipt?.sequence !== "string" || !Number.isSafeInteger(receipt.created_at_ms))
        return { ok: false, status: 0, code: TRANSPORT_FAILURE_CODE };
      const history = await this.workerCall<{ recorded: boolean }>("history-record-sent", { conversationId: this.options.conversationId,
        messageId: record.messageId, plaintext: record.plaintext, sequence: receipt.sequence, createdAtMs: receipt.created_at_ms });
      if (intent && !history?.recorded) throw new MessengerError("EC_RATCHET_STATE_PERSISTENCE_FAILED", 0);
      this.outgoing.delete(record.messageId);
      record.receipt = { sequence: receipt.sequence, createdAtMs: receipt.created_at_ms };
      record.lastPost = "accepted";
      return { ok: true, replayed: response.status === 200 };
    }
    // 未收到完整錯誤本文或伺服器錯誤仍屬結果不明，必須原字節重送。
    if (!body || response.status >= 500 || response.status === 408 || response.status === 429) {
      record.lastPost = "transport";
      return { ok: false, status: response.status, code: errcodeOf(body) };
    }
    // A refusal of a later retransmission cannot prove the original request
    // was rejected. Only the server's locked zero-commit check grants retry.
    const allowed = [400, 413].includes(response.status) && (body as { handshake_retry_allowed?: unknown }).handshake_retry_allowed === true;
    const maxBytes = (body as { max_bytes?: unknown }).max_bytes;
    if (response.status === 413 && typeof maxBytes === "number" && Number.isSafeInteger(maxBytes) && maxBytes > 0 && maxBytes <= 64_000)
      this.maxInitialPayloadBytes = maxBytes;
    if (!intent?.uncertainDeposit && !(intent && record.retryDeposit) && (record.lastPost !== "transport" || allowed)) record.lastPost = "rejected";
    const saved = this.outgoing.get(record.messageId);
    if (record.lastPost === "rejected" && saved?.packet)
      await this.writeIntent({ ...saved, packet: { ...saved.packet, rejected: true, generationRetryAllowed: allowed } });
    record.generationRetryAllowed = allowed;
    return { ok: false, status: response.status, code: errcodeOf(body) };
  }

  // ── 收訊（C4）────────────────────────────────────────────────────────────

  async loadHistory(): Promise<HistoryMessage[]> {
    const result = await this.workerCall<{ messages: HistoryMessage[] }>("history-list", { conversationId: this.options.conversationId });
    return result.messages;
  }

  /** PREVIEW UX-1：由新到舊分頁讀本機歷史（每頁依序號遞增）；beforeSequence 不含。 */
  async historyPage(options: { limit: number; beforeSequence?: string }): Promise<{ messages: HistoryView[]; hasMore: boolean }> {
    return this.workerCall("history-page", { conversationId: this.options.conversationId, limit: options.limit, ...(options.beforeSequence ? { beforeSequence: options.beforeSequence } : {}) });
  }

  /** PREVIEW UX-1：最新一則與未讀數（對方送入且序號大於已讀標記者）。 */
  async historySummary(afterSequence?: string): Promise<{ last: HistoryView | null; unread: number }> {
    return this.workerCall("history-summary", { conversationId: this.options.conversationId, ...(afterSequence ? { afterSequence } : {}) });
  }

  private async acknowledge(envelope: StoredEnvelope): Promise<boolean> {
    try {
      const { body } = await this.workerCall<{ body: Record<string, unknown> }>("envelope-ack-sign", {
        conversationId: this.options.conversationId, senderAccountId: envelope.sender_account_id,
        messageId: envelope.message_id, envelopeId: envelope.envelope_id,
      });
      const response = await this.fetchImpl(`${this.options.siloBaseUrl}/linear-silo/v1/envelopes/${encodeURIComponent(envelope.envelope_id)}/ack`, {
        method: "POST", headers: { authorization: `Bearer ${this.options.getAccessToken()}`, "content-type": "application/json" }, body: JSON.stringify(body),
      });
      if (response.status !== 200) throw new MessengerError(errcodeOf(await readJsonBody(response)), response.status);
      return true;
    } catch {
      // 歷史已落盤：ACK 故障只留待下次拉取重試，不轉成解密失敗。重啟則由未 ACK 信封恢復重試。
      this.counters.acksFailed += 1;
      return false;
    }
  }

  enqueueStreamEvent(data: string): void {
    try {
      const envelope = JSON.parse(data) as StoredEnvelope & { type?: string };
      if (envelope?.type !== "ec.msg.encrypted" || typeof envelope.envelope_id !== "string"
        || typeof envelope.ciphertext !== "string" || typeof envelope.sequence !== "string") return;
      if (!this.pushedEnvelopes.some((pending) => pending.envelope_id === envelope.envelope_id)) this.pushedEnvelopes.push(envelope);
    } catch { /* 非信封幀不進入解密流程。 */ }
  }

  /** Server transport metadata is never signed input or an envelope cursor. */
  async applyAcceptanceReceipt(receipt: Record<string, unknown>, winningReceipt?: Record<string, unknown>): Promise<AppliedReceipt> {
    const signed = (value: Record<string, unknown>) => Object.fromEntries(RECEIPT_FIELDS.map((field) => [field, value[field]]));
    return this.workerCall<AppliedReceipt>("dps-apply-acceptance-receipt", {
      opaqueRoomRef: this.options.conversationId.split("@")[0], receipt: signed(receipt),
      ...(winningReceipt ? { winningReceipt: signed(winningReceipt) } : {}),
    });
  }

  reconcileAcceptanceReceipts(signal?: AbortSignal): Promise<ReceiptState> {
    if (this.receiptWork) return this.receiptWork;
    const work = this.readAcceptanceReceipts(signal);
    this.receiptWork = work;
    void work.finally(() => { if (this.receiptWork === work) this.receiptWork = null; }).catch(() => undefined);
    return work;
  }

  private async readAcceptanceReceipts(signal?: AbortSignal): Promise<ReceiptState> {
    if (this.untrustedRestoredDps) return { attempts: [{ dpsIdBase64: this.untrustedRestoredDps, state: "terminal_failed", errcode: "EC_DEVICE_BINDING_INVALID" }] };
    const state = await this.workerCall<ReceiptState>("dps-receipt-state", { opaqueRoomRef: this.options.conversationId });
    // Only the initiator owns attempts and may GET receipts. Re-read from zero
    // while pending: a prepared attempt must not consume a racing receipt.
    if (!state.attempts.some((attempt) => attempt.state === "enqueued")) return state;
    const receipts: Record<string, unknown>[] = [];
    let after = "0";
    for (;;) {
      const page = await this.requestJson(`${this.options.siloBaseUrl}/linear-silo/v1/rooms/${encodeURIComponent(this.options.roomReference)}/x3dh/receipts?after_seq=${after}&limit=100`, signal ?? AbortSignal.timeout(10_000)) as { receipts?: Record<string, unknown>[]; next_after_seq?: string };
      if (!Array.isArray(page.receipts) || typeof page.next_after_seq !== "string" || !/^(0|[1-9][0-9]*)$/u.test(page.next_after_seq)) throw new MessengerError("EC_INVALID_REQUEST", 0);
      receipts.push(...page.receipts);
      if (page.receipts.length < 100) break;
      if (BigInt(page.next_after_seq) <= BigInt(after)) throw new MessengerError("EC_INVALID_REQUEST", 0);
      after = page.next_after_seq;
    }
    for (const receipt of receipts) {
      checkSend(signal);
      const winner = receipt.errcode === "EC_X3DH_DPS_ALREADY_ESTABLISHED"
        ? receipts.find((other) => other.outcome === "accepted" && other.dps_id_32 === receipt.dps_id_32) : undefined;
      await this.applyAcceptanceReceipt(receipt, winner);
    }
    return this.workerCall<ReceiptState>("dps-receipt-state", { opaqueRoomRef: this.options.conversationId });
  }

  private async returnAcceptanceReceipt(envelope: StoredEnvelope, errcode: string | null = null): Promise<void> {
    try { await this.postAcceptanceReceipt(envelope, errcode); }
    catch (error) { throw new ReceiptReturnError(error instanceof MessengerError ? error.code : TRANSPORT_FAILURE_CODE, error instanceof MessengerError ? error.status : 0); }
  }

  private async postAcceptanceReceipt(envelope: StoredEnvelope, errcode: string | null): Promise<void> {
    if (errcode === "EC_X3DH_DPS_ALREADY_ESTABLISHED" && envelope.dps_id_32) {
      const winner = await this.workerCall<{ delivery: ReceiptDelivery | null }>("dps-winning-acceptance-delivery", {
        dpsIdBase64: envelope.dps_id_32, opaqueRoomRef: this.options.conversationId.split("@")[0],
      });
      if (winner.delivery) await this.postReceiptDelivery(winner.delivery);
    }
    const delivery = await this.workerCall<ReceiptDelivery>("dps-prepare-acceptance-receipt", {
      opaqueRoomRef: this.options.conversationId.split("@")[0], initiatorDeviceId: envelope.sender_device_id,
      dpsIdBase64: envelope.dps_id_32 ?? null, handshakeGeneration: envelope.handshake_generation ?? null,
      handshakeIdBase64: envelope.handshake_id ?? null, containerBase64: envelope.ciphertext,
      outcome: errcode ? "rejected" : "accepted", errcode,
    });
    await this.postReceiptDelivery(delivery);
  }

  private async postReceiptDelivery(delivery: ReceiptDelivery): Promise<void> {
    const body = JSON.stringify(delivery.receipt);
    for (let attempt = 0; attempt < 2; attempt += 1) {
      let response: Response;
      try {
        response = await this.fetchImpl(`${this.options.siloBaseUrl}/linear-silo/v1/rooms/${encodeURIComponent(this.options.roomReference)}/x3dh/receipts`, {
          method: "POST", headers: { authorization: `Bearer ${this.options.getAccessToken()}`, "content-type": "application/json", "idempotency-key": delivery.idempotencyKey },
          body, signal: AbortSignal.timeout(10_000),
        });
      } catch {
        if (attempt === 0) continue;
        throw new MessengerError(TRANSPORT_FAILURE_CODE, 0);
      }
      if (response.status !== 200 && response.status !== 201) throw new MessengerError(errcodeOf(await readJsonBody(response)), response.status);
      return;
    }
  }

  prematureDrBufferStats(dpsId: string): { count: number; bytes: number; overflowed: boolean } {
    const buffer = this.replyBuffers.get(dpsId);
    return { count: buffer?.entries.size ?? 0, bytes: buffer?.bytes ?? 0, overflowed: Boolean(buffer?.reason) };
  }

  private expireReplyBuffers(): void {
    for (const buffer of this.replyBuffers.values()) {
      if (buffer.entries.size && this.clock.nowMs() - buffer.startedAtMs >= PREMATURE_DR_TTL_MS) {
        buffer.entries.clear(); buffer.bytes = 0; buffer.reason = "ttl_expired";
      }
    }
  }

  private bufferReply(dpsId: string, envelope: StoredEnvelope): void {
    let buffer = this.replyBuffers.get(dpsId);
    if (!buffer) { buffer = { entries: new Map(), bytes: 0, startedAtMs: this.clock.nowMs() }; this.replyBuffers.set(dpsId, buffer); }
    if (buffer.reason || buffer.entries.has(envelope.envelope_id)) return;
    const bytes = [envelope.header, envelope.ciphertext, envelope.tag].reduce((sum, field) => sum + (field ? Math.floor(field.replace(/=+$/u, "").length * 3 / 4) : 0), 0);
    if (buffer.entries.size >= PREMATURE_DR_MAX_MESSAGES) { buffer.reason = "max_messages"; return; }
    if (buffer.bytes + bytes > PREMATURE_DR_MAX_BYTES) { buffer.reason = "max_bytes"; return; }
    buffer.entries.set(envelope.envelope_id, envelope); buffer.bytes += bytes;
  }

  fetchInbox(options: { fromStart?: boolean } = {}): Promise<InboxResult> {
    const work = this.inboxWork.then(() => this.drainInbox(options));
    this.inboxWork = work.catch(() => undefined);
    return work;
  }

  private async drainInbox(options: { fromStart?: boolean }): Promise<InboxResult> {
    this.expireReplyBuffers();
    const result: InboxResult = { messages: [], failures: [], awaitingHandshake: 0, handshakeReplays: 0, timedOut: false };
    try {
      const state = await this.reconcileAcceptanceReceipts();
      result.acceptance = state.attempts.some((attempt) => attempt.state === "accepted") ? "accepted"
        : state.attempts.some((attempt) => attempt.state === "terminal_failed") ? "terminal_failed"
        : state.attempts.length ? "awaiting_acceptance" : undefined;
      result.acceptanceErrcode = state.attempts.find((attempt) => attempt.state === "terminal_failed")?.errcode ?? undefined;
    } catch (error) { result.receiptFailure = error instanceof MessengerError ? error.code : TRANSPORT_FAILURE_CODE; }
    const since = options.fromStart ? null : this.cursor;
    const query = since ? `?since=${encodeURIComponent(since)}` : "";
    const body = (await this.requestJson(`${this.options.siloBaseUrl}/linear-silo/v1/envelopes/${encodeURIComponent(this.options.routeToken)}${query}`)) as { envelopes?: StoredEnvelope[] };
    const queued = this.pushedEnvelopes.splice(0);
    const buffered = [...this.replyBuffers.values()].flatMap((buffer) => [...buffer.entries.values()]);
    const combined = [...new Map([...buffered, ...queued, ...(Array.isArray(body.envelopes) ? body.envelopes : [])].map((envelope) => [envelope.envelope_id, envelope])).values()];
    combined.sort((left, right) => BigInt(left.sequence) < BigInt(right.sequence) ? -1 : 1);
    await this.processBatch(combined, result);
    for (const [dpsId, buffer] of this.replyBuffers) {
      if ((await this.workerCall<{ exists: boolean }>("dps-has", { dpsIdBase64: dpsId })).exists) this.replyBuffers.delete(dpsId);
      else if (buffer.reason) { result.replyBufferOutcome = "reply_buffer_overflow"; result.replyBufferOverflowReason = buffer.reason; }
    }
    return result;
  }

  async receiveFromStream(options: { expectedMessages: number; timeoutMs: number }): Promise<InboxResult> {
    const result: InboxResult = { messages: [], failures: [], awaitingHandshake: 0, handshakeReplays: 0, timedOut: false };
    const controller = new AbortController();
    let timedOut = false;
    const timer = setTimeout(() => { timedOut = true; controller.abort(); }, options.timeoutMs);
    try {
      const query = this.cursor ? `?since=${encodeURIComponent(this.cursor)}` : "";
      let response: Response;
      try {
        response = await this.fetchImpl(`${this.options.siloBaseUrl}/linear-silo/v1/envelopes/${encodeURIComponent(this.options.routeToken)}/stream${query}`, {
          headers: { authorization: `Bearer ${this.options.getAccessToken()}`, accept: "text/event-stream" },
          signal: controller.signal,
        });
      } catch {
        if (timedOut) return { ...result, timedOut: true };
        throw new MessengerError(TRANSPORT_FAILURE_CODE, 0);
      }
      if (response.status !== 200 || !response.body) {
        throw new MessengerError(errcodeOf(await readJsonBody(response)), response.status);
      }
      const reader = response.body.getReader();
      const decoder = new TextDecoder();
      let buffer = "";
      while (result.messages.length < options.expectedMessages) {
        let chunk: ReadableStreamReadResult<Uint8Array>;
        try {
          chunk = await reader.read();
        } catch {
          if (timedOut) break;
          throw new MessengerError(TRANSPORT_FAILURE_CODE, 0);
        }
        if (chunk.done) break;
        buffer += decoder.decode(chunk.value, { stream: true });
        for (let boundary = buffer.indexOf("\n\n"); boundary >= 0; boundary = buffer.indexOf("\n\n")) {
          const frame = buffer.slice(0, boundary);
          buffer = buffer.slice(boundary + 2);
          const lines = frame.split("\n");
          const data = lines.filter((line) => line.startsWith("data: ")).map((line) => line.slice(6)).join("\n");
          if (!data) continue;
          if (lines.includes("event: ec.x3dh.acceptance")) {
            await this.reconcileAcceptanceReceipts();
            const buffered = [...this.replyBuffers.values()].flatMap((entry) => [...entry.entries.values()]);
            await this.processBatch(buffered, result);
            continue;
          }
          if (lines.includes(`event: ${STREAM_TERMINATED_EVENT}`)) {
            // PREVIEW AUTHZ-1：伺服器重新授權失敗的終止幀（非信封）；以伺服器錯誤碼拋出，過期版本為 403、其餘 401。
            const termination = parseStreamTermination(data);
            const code = termination?.errcode ?? "EC_INVALID_REQUEST";
            throw new MessengerError(code, code === "EC_TOKEN_OBSOLETE" ? 403 : 401);
          }
          let envelope: StoredEnvelope;
          try {
            envelope = JSON.parse(data) as StoredEnvelope;
          } catch {
            continue;
          }
          await this.processBatch([envelope], result);
        }
      }
      controller.abort();
      return { ...result, timedOut: timedOut && result.messages.length < options.expectedMessages };
    } finally {
      clearTimeout(timer);
    }
  }

  /** 依序處理（同一 messenger 串行化）；只有「已定案前綴」才推進游標，可重試失敗之後的信封下次重拉。 */
  private async processBatch(envelopes: StoredEnvelope[], result: InboxResult): Promise<void> {
    const run = this.inbound.then(async () => {
      const blockedDps = new Map<string, ReceiveFailure>();
      let settledPrefix = true;
      for (const envelope of envelopes) {
        const outcome = await this.processEnvelope(envelope, blockedDps);
        // ACK 失敗時保持游標在該封之前；下次拉取自然重送。若只是回應遺失，伺服器過濾已 ACK 信封即可收斂。
        let settled = !("ackPending" in outcome && outcome.ackPending);
        if (outcome.kind === "message") {
          result.messages.push(outcome.message);
          if (outcome.receiptFailure) result.receiptFailure = outcome.receiptFailure;
        }
        else if (outcome.kind === "failure") {
          result.failures.push(outcome.failure);
          settled = outcome.settled;
        } else if (outcome.kind === "awaiting-handshake") {
          result.awaitingHandshake += 1;
          settled = false;
        } else if (outcome.kind === "handshake-replay") {
          result.handshakeReplays += 1;
        }
        if (!settled) settledPrefix = false;
        if (settledPrefix && typeof envelope.cursor === "string") this.cursor = envelope.cursor;
      }
    });
    this.inbound = run.catch(() => undefined);
    await run;
  }

  private async processEnvelope(envelope: StoredEnvelope, blockedDps: Map<string, ReceiveFailure>): Promise<EnvelopeOutcome> {
    // :13807 接收設備只解自己的信封；伺服器已逐設備投遞，此處再做防禦性過濾。
    if (!envelope.target_device_id || envelope.target_device_id !== this.options.deviceId) return { kind: "skipped" };
    if (envelope.sender_device_id === this.options.deviceId) return { kind: "skipped" };
    const seenKey = `${envelope.sender_account_id}\u0000${envelope.sender_device_id}\u0000${envelope.message_id}`;
    const dpsIdBase64 = base64Url(computeDpsId(this.options.conversationId, envelope.sender_device_id, this.options.deviceId));
    const isInitial = [envelope.dps_id_32, envelope.handshake_generation, envelope.handshake_id].some((value) => value !== undefined && value !== null);
    const blocked = blockedDps.get(dpsIdBase64);
    if (blocked) {
      // 同一 DPS 前一封為可重試失敗（Worker 遺失、尚無會話等）：後續信封一併延後，游標停在該封之前。
      // PREVIEW SKIP-1：亂序本身已由 Worker 的跳過金鑰處理，不再需要依序；終局失敗（含 RATCHET_OUT_OF_SYNC）不阻擋後續。
      return { kind: "failure", failure: { ...blocked, envelopeId: envelope.envelope_id, messageId: envelope.message_id }, settled: false };
    }
    try {
      const lookup = await this.workerCall<{ status: "match" | "conflict" | "absent"; durable: boolean }>("history-lookup", {
        conversationId: this.options.conversationId, senderAccountId: envelope.sender_account_id, messageId: envelope.message_id, envelope,
      });
      if (lookup.status === "match") {
        if (isInitial) await this.returnAcceptanceReceipt(envelope);
        this.counters.redeliveriesSkipped += 1;
        return { kind: "skipped", ackPending: !(await this.acknowledge(envelope)) };
      }
      // durable 歷史優先於記憶體集合；雜湊不同仍解密，避免吞掉竄改。
      if (!lookup.durable && this.seen.has(seenKey) && !isInitial) return { kind: "skipped" };
      const history = { conversationId: this.options.conversationId, senderAccountId: envelope.sender_account_id, envelopeId: envelope.envelope_id, sequence: envelope.sequence, createdAtMs: envelope.created_at_ms };
      if (isInitial) {
        // B-03c：initial 信封的 metadata 由伺服器原樣轉送（§23.4.6）；容器解析、metadata 比對、AEAD 與接受紀錄全在 Worker。
        const accepted = await this.workerCall<{ outcome: "accepted" | "idempotent"; plaintext?: string; historyRecorded?: boolean }>("dps-accept-initial", {
          history,
          ...(this.options.roomTrust ? { trust: await this.trustFor({ accountId: envelope.sender_account_id, deviceId: envelope.sender_device_id }) } : {}),
          conversationId: this.options.conversationId,
          initiatorAccountId: envelope.sender_account_id,
          initiatorDeviceId: envelope.sender_device_id,
          messageId: envelope.message_id,
          containerBase64: envelope.ciphertext,
          metadata: {
            dpsIdBase64: envelope.dps_id_32 ?? null,
            handshakeGeneration: envelope.handshake_generation ?? null,
            handshakeIdBase64: envelope.handshake_id ?? null,
            targetDeviceId: envelope.target_device_id ?? null,
          },
        });
        let receiptFailure: string | undefined;
        try { await this.returnAcceptanceReceipt(envelope); }
        catch (error) {
          if (accepted.outcome === "idempotent") throw error;
          receiptFailure = error instanceof MessengerError ? error.code : TRANSPORT_FAILURE_CODE;
        }
        this.seen.add(seenKey);
        if (accepted.outcome === "idempotent") return { kind: "handshake-replay", ackPending: !(await this.acknowledge(envelope)) };
        const ackPending = receiptFailure ? true : accepted.historyRecorded ? !(await this.acknowledge(envelope)) : false;
        this.counters.x3dhResponded += 1;
        return {
          kind: "message",
          ackPending,
          receiptFailure,
          message: { envelopeId: envelope.envelope_id, messageId: envelope.message_id, senderAccountId: envelope.sender_account_id, senderDeviceId: envelope.sender_device_id, plaintext: String(accepted.plaintext ?? ""), sequence: envelope.sequence, createdAtMs: envelope.created_at_ms },
        };
      }
      const existing = await this.workerCall<{ exists: boolean }>("dps-has", { dpsIdBase64 });
      if (!existing.exists) {
        // 一般信封先於（或缺少）其 initial：本 Worker 無會話可用，延後重試，不跳號。
        this.bufferReply(dpsIdBase64, envelope);
        return { kind: "awaiting-handshake" };
      }
      const opened = await this.workerCall<{ plaintext: string; historyRecorded?: boolean }>("dps-decrypt", {
        history,
        dpsIdBase64,
        senderDeviceId: envelope.sender_device_id,
        messageId: envelope.message_id,
        header: envelope.header,
        ciphertext: envelope.ciphertext,
        tag: envelope.tag,
      });
      this.seen.add(seenKey);
      const ackPending = opened.historyRecorded ? !(await this.acknowledge(envelope)) : false;
      return {
        kind: "message",
        ackPending,
        message: { envelopeId: envelope.envelope_id, messageId: envelope.message_id, senderAccountId: envelope.sender_account_id, senderDeviceId: envelope.sender_device_id, plaintext: opened.plaintext, sequence: envelope.sequence, createdAtMs: envelope.created_at_ms },
      };
    } catch (error) {
      const classified = classifyDecryptionFailure(error instanceof MessengerError ? new Error(error.code) : error);
      const failure: ReceiveFailure = { envelopeId: envelope.envelope_id, messageId: envelope.message_id, senderDeviceId: envelope.sender_device_id, code: classified.code, retry: classified.retry };
      if (isInitial && error instanceof MessengerError && error.code === "EC_DEVICE_BINDING_INVALID" && error.subject === "peer") {
        failure.retry = "allowed";
        blockedDps.set(dpsIdBase64, failure);
        return { kind: "failure", failure, settled: false };
      }
      if (error instanceof ReceiptReturnError) return { kind: "failure", failure: { ...failure, retry: "allowed" }, settled: false };
      if (isInitial && NEGATIVE_RECEIPTS.has(failure.code)) {
        try { await this.returnAcceptanceReceipt(envelope, failure.code); }
        catch (refusal) {
          // A reused bundle can make both the initial and its negative receipt ineligible.
          // Retain the terminal decryption verdict when the server definitively refuses that binding.
          if (!(classified.retry === "forbidden" && refusal instanceof ReceiptReturnError
            && refusal.status === 403 && refusal.code === "EC_DEVICE_BINDING_INVALID"))
            return { kind: "failure", failure: { ...failure, retry: "allowed" }, settled: false };
        }
      }
      if (classified.retry === "forbidden") {
        // 終局失敗：不重試、不顯示為已解密；標記已處理以免重拉時反覆嘗試。
        this.seen.add(seenKey);
        return { kind: "failure", failure, settled: true };
      }
      blockedDps.set(dpsIdBase64, failure);
      return { kind: "failure", failure, settled: false };
    }
  }

  // ── 共用 ──────────────────────────────────────────────────────────────────

  /** Worker 拒絕一律以 EC 碼呈現；非 EC 訊息（執行緒遺失等）沿用 chat-state.ts:75-78 視為可重試 EC_WORKER_KEYREF_INVALIDATED。 */
  private async workerCall<T>(op: string, payload: Record<string, unknown>): Promise<T> {
    try {
      return await this.options.worker.call<T>(op, this.options.user, payload);
    } catch (error) {
      const code = classifyDecryptionFailure(error).code;
      throw new MessengerError(code, 0, code === "EC_DEVICE_BINDING_INVALID" ? "peer" : "self");
    }
  }

  private async requestJson(url: string, signal?: AbortSignal): Promise<unknown> {
    checkSend(signal);
    let response: Response;
    try {
      response = await this.fetchImpl(url, { headers: { authorization: `Bearer ${this.options.getAccessToken()}` }, ...(signal ? { signal } : {}) });
    } catch {
      throw new MessengerError(TRANSPORT_FAILURE_CODE, 0);
    }
    const body = await readJsonBody(response);
    if (response.status !== 200) {
      const violation = (body as { violation?: unknown } | null)?.violation;
      const peer = ["responder_account_invalid", "responder_device_revoked", "responder_device_invalid"].includes(String(violation));
      throw new MessengerError(errcodeOf(body), response.status, peer ? "peer" : "self");
    }
    return body;
  }
}

async function readJsonBody(response: Response): Promise<unknown> {
  const text = await response.text().catch(() => "");
  if (!text) return null;
  try {
    return JSON.parse(text) as unknown;
  } catch {
    return null;
  }
}

function errcodeOf(body: unknown): string {
  const code = (body as { errcode?: unknown } | null)?.errcode;
  return typeof code === "string" && /^EC_[A-Z0-9_]+$/u.test(code) ? code : "EC_INVALID_REQUEST";
}
