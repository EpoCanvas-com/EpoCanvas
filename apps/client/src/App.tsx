import { useCallback, useEffect, useLayoutEffect, useMemo, useReducer, useRef, useState } from "react";
import {
  chatReducer,
  classifyDecryptionFailure,
  describeSendFailure,
  describeHandshakeAcceptanceState,
  initialChatState,
  type ChatAction,
  type ChatMessage,
  type DeliveryState,
  type Participant,
  type SendFailure,
} from "./chat-state";
import { messagePlaintext } from "./message-contract";
import { type User } from "./worker-client";
import { ConversationList } from "./conversation-list";
import { AuthLanding, AuthScreen, clearSession, readSession, type AuthSession } from "./auth";
import { DeviceSettings, LinkDeviceScreen } from "./device-link";
import { PhraseResetForm, RecoveryOptions, RestoreForm, type RestoreKind } from "./recovery";
import { StoragePersistenceNotice, requestPersistentStorage } from "./storage-persistence";
import { PreKeyLifecycleClient } from "./prekey-lifecycle";
import { FanoutSendError, MessengerError, MultiDeviceMessenger, type HandshakeEscrow, type HistoryView } from "./multi-device-fanout";
import { classifyAuthorityRefusal } from "./session-authority";
import { getVault, navigate } from "./vault";
import { newMessageId } from "./eccp-ids";
import type { BrowserWorkerClient } from "./worker-client";
import { openEnvelopeStream, type EnvelopeStream } from "./envelope-stream";
import { HISTORY_PAGE_SIZE, MAX_MESSAGE_BYTES, composerKeyAction, dayLabel, formatClock, kilobytes, measureDraft, withDaySeparators } from "./chat-format";
import { t, useLocale, type MessageKey } from "./i18n";
import { getRoomWatcher, useRoomWatcher } from "./room-watch";
import { markRead } from "./read-state";
import { readDraft, saveDraft } from "./drafts";
import { notifyIncoming } from "./notify";
import { endSessionByUser, endSessionForAuthority } from "./session-control";
import { setPageTitle, setUnreadTotal } from "./document-title";
import { SettingsScreen } from "./settings";
import { describeError, formatError } from "./error-catalog";
import { RootOfflineNotice, UpdateBanner } from "./connectivity";

type Bootstrap = { roomLabel: string; accountId: string; deviceId: string; counterpartAccountId: string; roomId: string | null; roomReference: string | null; initiatorAccountId?: string | null };

/**
 * PREVIEW B-03b-2：本設備在此房間的參與狀態。
 * `excluded-by-cap`：不在帳號 cap 窗口（ECCP :13711-13722），不參與新扇出；`revoked`：伺服器以 401 拒絕本設備。
 */
type DeviceStanding = { kind: "active" } | { kind: "excluded-by-cap" } | { kind: "revoked"; code: string };

type AcceptanceNoticeProps = {
  status: "awaiting_acceptance" | "buffer_overflow_count" | "buffer_overflow_bytes" | "buffer_timeout" | "terminal_failed";
  startedAtMs?: number; hasBufferedReply?: boolean; count?: number; limit?: number; bytes?: number; limitBytes?: number;
  timeoutSec?: number; errcode?: string; requiresReset?: boolean; onReconcile?: () => void; onReset?: () => void;
};
export function HandshakeAcceptanceNotice(props: AcceptanceNoticeProps) { return <AcceptanceNoticeBody {...props} />; }
function AcceptanceNoticeBody(props: AcceptanceNoticeProps) {
  useLocale();
  const started = useRef(props.startedAtMs ?? Date.now());
  const [now, setNow] = useState(Date.now());
  useEffect(() => {
    if (props.status !== "awaiting_acceptance") return;
    const timer = window.setInterval(() => setNow(Date.now()), 1000);
    return () => window.clearInterval(timer);
  }, [props.status]);
  const status = props.status === "awaiting_acceptance" && now - started.current >= 60_000 ? "buffer_timeout" : props.status;
  const text = status === "terminal_failed" ? describeHandshakeAcceptanceState({ kind: status, errcode: props.errcode ?? "EC_X3DH_DPS_ALREADY_ESTABLISHED", requiresReset: true })
    : t(status === "buffer_overflow_count" ? "handshake.replyBufferOverflowCount" : status === "buffer_overflow_bytes" ? "handshake.replyBufferOverflowBytes"
      : status === "buffer_timeout" ? "handshake.replyBufferOverflowTimeout" : "handshake.blockedAwaitingAcceptance");
  return <div className="status-line" role={status === "awaiting_acceptance" ? "status" : "alert"} aria-live={status === "awaiting_acceptance" ? "polite" : "assertive"} data-testid="handshake-waiting">
    <p>{text}</p>
    {status === "terminal_failed" ? <button type="button" onClick={props.onReset}>{t("handshake.reset")}</button>
      : <button type="button" onClick={props.onReconcile}>{t("handshake.reconcile")}</button>}
  </div>;
}

/** Safety-net poll interval: delivery is SSE-push-driven; this only covers a silently broken connection. */
const SAFETY_NET_POLL_MS = 45_000;

/** Delivery evidence counters exposed for the acceptance runner (read-only instrumentation). */
type DeliveryStats = { pushEvents: number; pushTriggeredFetches: number; pollTriggeredFetches: number; lastTrigger: "push" | "poll" | null; lastPushAtMs: number | null; inboxSettled: number; acksFailed: number; redeliveriesSkipped: number };

function deliveryStats(): DeliveryStats {
  const w = window as Window & { __exineDeliveryStats?: DeliveryStats };
  w.__exineDeliveryStats ??= { pushEvents: 0, pushTriggeredFetches: 0, pollTriggeredFetches: 0, lastTrigger: null, lastPushAtMs: null, inboxSettled: 0, acksFailed: 0, redeliveriesSkipped: 0 };
  return w.__exineDeliveryStats;
}

const STATUS_LABELS: Record<DeliveryState, MessageKey> = {
  "offline-queued": "delivery.offlineQueued",
  sending: "delivery.sending",
  sent: "delivery.sent",
  "partially-sent": "delivery.partiallySent",
  failed: "delivery.failed",
};

function formatStatus(message: ChatMessage): string {
  return t("delivery.aria", { label: t(STATUS_LABELS[message.delivery]) });
}

/**
 * Render the body according to its state in the message-contract.ts machine.
 * `decrypted` is the only branch that renders message content; the other three
 * render a placeholder, so an in-flight or unreadable message is never blank
 * and never shows a transport string as if it were text.
 */
export function MessageBodyView({ message }: { message: ChatMessage }) {
  const testId = `message-body-${message.id}`;
  const body = message.body;
  if (body.state === "decrypted") {
    return <p data-testid={testId} data-body-state="decrypted">{body.plaintext}</p>;
  }
  if (body.state === "decrypting") {
    return (
      <p className="message-placeholder placeholder-decrypting" data-testid={testId} data-body-state="decrypting" aria-live="polite">
        {t("body.decrypting")}
      </p>
    );
  }
  if (body.state === "undecryptable") {
    return (
      <p className="message-placeholder placeholder-undecryptable" data-testid={testId} data-body-state="undecryptable" role="note">
        {t(body.retry === "allowed" ? "body.undecryptableRetry" : "body.undecryptableReset", { code: body.code })}
      </p>
    );
  }
  return (
    <p className="message-placeholder placeholder-encrypted" data-testid={testId} data-body-state="encrypted">
      {t("body.encrypted")}
    </p>
  );
}

/** PREVIEW UX-1（U3）：對映說明＋動作（未知碼的說明已含碼）。 */
function errorDetail(code: string): string {
  const surface = describeError(code);
  return `${surface.message}${surface.action}`;
}

/** PREVIEW UX-1：對方以帳號 ID 顯示（不再用與帳號無關的 Alice／Bob 代稱）；未提供時（測試頁）沿用舊代稱。 */
function authorLabel(message: ChatMessage, counterpartLabel?: string): string {
  if (message.authorship === "local") return t("author.you");
  if (message.ownAccount) return t("author.ownDevice");
  if (counterpartLabel) return counterpartLabel;
  return message.sender === "alice" ? "Alice" : "Bob";
}

export function MessageBubble({ message, onRetry, onCancel, counterpartLabel }: { message: ChatMessage; onRetry?: (message: ChatMessage) => void; onCancel?: () => void; counterpartLabel?: string }) {
  const mine = message.authorship === "local";
  const announceDelivery = ["sending", "sent", "offline-queued"].includes(message.delivery);
  const locale = useLocale();
  return (
    <article className={`message-card ${mine || message.ownAccount ? "mine" : "theirs"}`} data-testid={`message-${message.id}`}>
      <div className="message-head">
        <span className="message-meta">
          <span className="message-author">{authorLabel(message, counterpartLabel)}</span>
          {typeof message.createdAtMs === "number" && (
            <time className="message-time" dateTime={new Date(message.createdAtMs).toISOString()}>{formatClock(message.createdAtMs, locale)}</time>
          )}
        </span>
        <span
          className={`message-state state-${message.delivery}`}
          data-testid={`message-status-${message.id}`}
          aria-label={formatStatus(message)}
          role={message.delivery === "failed" && !message.failure ? "alert" : announceDelivery ? "status" : undefined}
          aria-live={announceDelivery ? "polite" : undefined}
        >
          {t(STATUS_LABELS[message.delivery])}
        </span>
      </div>
      <MessageBodyView message={message} />
      {/* PREVIEW UX-1（U3）：無法解密時於本文之外補上 §7.5 對映的說明與可採取的動作（本文元素原句不變）。 */}
      {message.body.state === "undecryptable" && (
        <p className="message-error-detail" data-testid={`message-error-detail-${message.id}`}>{errorDetail(message.body.code)}</p>
      )}
      {message.delivery === "failed" && message.failure && (
        <p className="failure-reason" role="alert" data-testid={`message-failure-${message.id}`}>
          {describeSendFailure(message.failure)}
        </p>
      )}
      {message.delivery === "failed" && onRetry && message.failure?.localOutcome !== "blocked_terminal_acceptance" && (
        <button type="button" className="retry-button" onClick={() => onRetry(message)}>{t("chat.retry")}</button>
      )}
      {message.delivery === "failed" && onCancel && (
        <button type="button" onClick={onCancel}>{t("chat.removeUnsent")}</button>
      )}
    </article>
  );
}

/** ECCP :13719-13722：被 cap 排除的設備 MUST 非靜默通知（文字，不只靠顏色）。 */
export function FanoutExclusionNotice() {
  return (
    <p className="device-notice notice-excluded" role="alert" data-testid="fanout-excluded-notice">
      {t("chat.excludedNotice")}
    </p>
  );
}

/** 伺服器以 401 拒絕本設備（ECCP :13811 撤銷後不再投遞）；停止重新連線，不顯示成網路問題。 */
export function DeviceRevokedNotice({ code }: { code: string }) {
  return (
    <p className="device-notice notice-revoked" role="alert" data-testid="device-revoked-notice">
      {t("chat.revokedNotice", { code })}
    </p>
  );
}

export type EnvelopeIngestDeps = {
  dispatch: (action: ChatAction) => void;
  decrypt: (envelope: Record<string, string>) => Promise<{ id: string; plaintext: string }>;
  /** Inbound envelopes come off this device's own inbox route, so the author is the counterpart. */
  sender: Participant;
};

/**
 * Single-envelope ingest helper for the timeline contract: put the row on the
 * timeline in `decrypting` *before* awaiting the decrypt dependency, then move
 * it to `decrypted` or `undecryptable`. The room itself receives through
 * MultiDeviceMessenger.fetchInbox (see ChatRoom.pullInbox).
 *
 * A failed envelope becomes a rendered `undecryptable` row rather than being
 * dropped from the timeline behind a global error banner, and the rejection is
 * not rethrown, so one bad envelope cannot abort the rest of the batch.
 */
export async function ingestEnvelope(envelope: Record<string, string>, deps: EnvelopeIngestDeps): Promise<void> {
  const id = envelope.message_id;
  deps.dispatch({ type: "message-decrypting", id, sender: deps.sender });
  try {
    const decrypted = await deps.decrypt(envelope);
    deps.dispatch({ type: "message-decrypted", id, sender: deps.sender, plaintext: decrypted.plaintext });
  } catch (error) {
    const failure = classifyDecryptionFailure(error);
    deps.dispatch({ type: "message-undecryptable", id, sender: deps.sender, code: failure.code, retry: failure.retry });
  }
}

export function ChatStatus({ offline, resumed, ready, halted = false }: { offline: boolean; resumed: boolean; ready: boolean; halted?: boolean }) {
  // PREVIEW B-03b-2：本設備被撤銷後已停止重新連線，狀態列不得再宣稱「正在重新連線」。
  if (halted) return <p className="status-line status-offline" role="status" aria-live="polite">{t("chat.statusHalted")}</p>;
  if (!ready) return <p className="status-line" role="status" aria-live="polite">{t("chat.statusPreparing")}</p>;
  if (offline) return <p className="status-line status-offline" role="status" aria-live="assertive">{t("chat.statusOffline")}</p>;
  if (resumed) return <p className="status-line status-resumed" role="status" aria-live="polite">{t("chat.statusResumed")}</p>;
  return <p className="status-line status-online" role="status" aria-live="polite">{t("chat.statusOnline")}</p>;
}

function errorCodeOf(error: unknown): string {
  if (error instanceof MessengerError) return error.code;
  return classifyDecryptionFailure(error).code;
}

/** PREVIEW UX-1：本機歷史分頁位置（最舊已載入序號、是否還有更早的）。 */
type HistoryCursor = { oldest: string | null; hasMore: boolean; loading: boolean };

/** PREVIEW UX-1：Worker 歷史記錄轉成時間軸訊息（與先前逐筆 dispatch 的結果相同，另帶時間與序號）。 */
function historyMessage(entry: HistoryView, accountId: string, local: Participant, remote: Participant): ChatMessage {
  const position = { createdAtMs: entry.createdAtMs, sequence: entry.sequence };
  if (entry.direction === "out") {
    return { id: entry.messageId, sender: local, authorship: "local", body: { state: "decrypted", plaintext: entry.plaintext }, delivery: "sent", source: "authority", ...position };
  }
  const ownAccount = entry.senderAccountId === accountId;
  return { id: entry.messageId, sender: ownAccount ? local : remote, authorship: "remote", body: { state: "decrypted", plaintext: entry.plaintext }, delivery: "sent", source: "authority", ...(ownAccount ? { ownAccount: true } : {}), ...position };
}

/**
 * P-04 房間（PREVIEW B-03b-2）：送訊與收訊只經 MultiDeviceMessenger。
 * 送：名冊（TTL ≤ 60s）→ RecipientDeviceSet → 逐設備在 Worker 內加密 → 單次 fan-out。
 * 收：本設備自己的 route 的 SSE（since = 最後 SSE id）每個事件觸發 fetchInbox（Worker 內解密、信封識別去重）。
 * 私鑰與 ratchet 狀態只在 Worker；本元件只持有不透明參考、公開資料與密文。
 * PREVIEW UX-1：歷史分頁（捲到頂端或按鈕載入較早訊息）、時間與日期分隔、Enter 送出、字數與大小上限、30 秒送出期限、
 * 已讀標記與其他對話的新訊息提示；進房前暫停該房間的背景收訊（RoomWatcher），離開時恢復。
 */
export function ChatRoom() {
  const params = useMemo(() => new URLSearchParams(window.location.search), []);
  const session = useMemo(() => readSession(), []);
  const user = (session?.accountId ?? params.get("user") ?? "") as User;
  const selectedRoomReference = params.get("room_reference");
  const [contactStatus, setContactStatus] = useState("");
  const locale = useLocale();
  const watcher = useRoomWatcher();
  const [state, dispatch] = useReducer(chatReducer, initialChatState);
  const [bootstrap, setBootstrap] = useState<Bootstrap | null>(null);
  const isInitiator = Boolean(session && bootstrap?.initiatorAccountId && bootstrap.initiatorAccountId === user);
  const selfParticipant: Participant = isInitiator ? "alice" : "bob";
  const counterpartParticipant: Participant = isInitiator ? "bob" : "alice";
  const [ready, setReady] = useState(false);
  const [setupAttempt, setSetupAttempt] = useState(0);
  const [waitingHandshake, setWaitingHandshake] = useState(false);
  const [acceptanceNotice, setAcceptanceNotice] = useState<AcceptanceNoticeProps>({ status: "awaiting_acceptance" });
  const handshakePeer = useRef<string | null>(null);
  const [standing, setStanding] = useState<DeviceStanding>({ kind: "active" });
  const [draft, setDraftState] = useState(() => (selectedRoomReference ? readDraft(selectedRoomReference) : ""));
  const stagingDraft = useRef(false);
  const visibleSends = useRef(new Map<string, symbol>());
  const [queueTick, wakeQueue] = useReducer((n: number) => n + 1, 0);
  const currentDraft = useRef(draft);
  currentDraft.current = draft;
  const [error, setError] = useState<string | null>(null);
  const [receiptError, setReceiptError] = useState<string | null>(null);
  const [receiveError, setReceiveError] = useState<string | null>(null);
  const [history, setHistory] = useState<HistoryCursor>({ oldest: null, hasMore: false, loading: false });
  const [showJump, setShowJump] = useState(false);
  const workerRef = useRef<BrowserWorkerClient | null>(null);
  const prekeyLifecycleRef = useRef<PreKeyLifecycleClient | null>(null);
  const messengerRef = useRef<MultiDeviceMessenger | null>(null);
  const streamRef = useRef<EnvelopeStream | null>(null);
  /** 本次進房的第一次拉取從頭取（見 pullInbox）。 */
  const firstPullRef = useRef(true);
  const offlineRef = useRef(false);
  const inboxPollRef = useRef<number | null>(null);
  const receivedEnvelopeIdsRef = useRef(new Set<string>());
  const failedEnvelopeIdsRef = useRef(new Set<string>());
  const participantsRef = useRef({ self: selfParticipant, counterpart: counterpartParticipant });
  participantsRef.current = { self: selfParticipant, counterpart: counterpartParticipant };
  const historyParticipantsRef = useRef<{ local: Participant; remote: Participant }>({ local: "bob", remote: "alice" });
  const historyRef = useRef(history);
  historyRef.current = history;
  /** 捲動狀態：是否接近底部；載入較早訊息前記下的錨點；上次最後一則的識別碼。 */
  const nearBottomRef = useRef(true);
  const anchorRef = useRef<{ id: string; top: number } | null>(null);
  const lastMessageIdRef = useRef<string | null>(null);

  const authHeaders = useCallback((): Record<string, string> => (session ? { authorization: `Bearer ${session.accessToken}` } : {}), [session]);

  const setDraft = (value: string) => {
    setDraftState(value);
    if (selectedRoomReference) saveDraft(selectedRoomReference, value);
  };

  const returnToConversations = () => {
    const originKey = `exine:p03-origin:${user}`;
    if (window.sessionStorage.getItem(originKey)) {
      window.sessionStorage.removeItem(originKey);
      window.history.back();
      return;
    }
    navigate(session ? "/" : `/?user=${user}`);
  };

  const stopDelivery = useCallback(() => {
    streamRef.current?.close();
    streamRef.current = null;
    if (inboxPollRef.current !== null) window.clearInterval(inboxPollRef.current);
    inboxPollRef.current = null;
  }, []);

  const markRevoked = useCallback((code: string) => {
    stopDelivery();
    setStanding({ kind: "revoked", code });
  }, [stopDelivery]);

  /**
   * PREVIEW AUTHZ-1：伺服器即時授權拒絕的唯一處理點（連線、終止幀、拉取、送出、初始化共用）。工作階段失效
   * （logout_all、閒置等）→ 停止串流、關閉 Worker 維持鎖定、丟棄權杖、回到登入並明示原因（§4.3.3 L4946-L4952）；
   * 不刪除本機加密資料。設備撤銷或其他 401 → 既有唯讀提示（§9.1）。回傳是否已處理。
   * PREVIEW UX-1：工作階段失效改經 session-control.ts（同時停止背景收訊並清空草稿）。
   */
  const handleAuthorityRefusal = useCallback((code: string, status: number, subject: MessengerError["subject"] = "self"): boolean => {
    if (subject !== "self") return false;
    const outcome = classifyAuthorityRefusal(code, subject);
    if (outcome === "signed_out") {
      stopDelivery();
      endSessionForAuthority(code);
      return true;
    }
    if (outcome === "revoked" || status === 401) {
      markRevoked(code);
      return true;
    }
    return false;
  }, [markRevoked, stopDelivery]);

  const pullInbox = useCallback(async (trigger: "push" | "poll") => {
    const messenger = messengerRef.current;
    if (!messenger || !session) return;
    const stats = deliveryStats();
    stats.lastTrigger = trigger;
    if (trigger === "push") stats.pushTriggeredFetches += 1;
    else stats.pollTriggeredFetches += 1;
    try {
      // PREVIEW UX-1：進房後第一次拉取從頭取（未 ACK 的信封全部重拉）：背景收訊（同一 messenger）期間判定為終局失敗、
      // 游標已越過的信封，仍要在房內以「無法解密」呈現。已入歷史者由 Worker 去重，不會重複。
      const inbox = await messenger.fetchInbox(firstPullRef.current ? { fromStart: true } : {});
      setReceiveError(null);
      firstPullRef.current = false;
      // PREVIEW DEVICE-ADD-1：同帳號新增設備可能使本設備在房間開啟中被 cap 排除；被排除後不再有推送，靠安全網輪詢重新判定，
      // 才能非靜默通知（ECCP :13719-13722）。名冊 TTL ≤ 60 秒，通知最遲約 105 秒內出現。
      if (trigger === "poll") {
        const participation = await messenger.fanoutParticipation();
        setStanding((current) => (current.kind === "revoked" ? current : participation === "excluded-by-cap" ? { kind: "excluded-by-cap" } : { kind: "active" }));
      }
      if (handshakePeer.current && await messenger.hasSessionWith(handshakePeer.current)) setWaitingHandshake(false);
      if (inbox.acceptance === "terminal_failed") {
        setWaitingHandshake(true); setAcceptanceNotice({ status: "terminal_failed", errcode: inbox.acceptanceErrcode, requiresReset: true });
      } else if (inbox.replyBufferOverflowReason) {
        setAcceptanceNotice({ status: inbox.replyBufferOverflowReason === "max_messages" ? "buffer_overflow_count" : inbox.replyBufferOverflowReason === "max_bytes" ? "buffer_overflow_bytes" : "buffer_timeout" });
      }
      setReceiptError(inbox.receiptFailure ? t("error.receive", { detail: formatError(inbox.receiptFailure) }) : null);
      const { self, counterpart } = participantsRef.current;
      let incoming = 0;
      for (const received of inbox.messages) {
        if (receivedEnvelopeIdsRef.current.has(received.envelopeId)) continue;
        receivedEnvelopeIdsRef.current.add(received.envelopeId);
        const ownAccount = received.senderAccountId === session.accountId;
        if (!ownAccount) incoming += 1;
        dispatch({ type: "message-decrypted", id: received.messageId, sender: ownAccount ? self : counterpart, ownAccount, plaintext: received.plaintext, sequence: received.sequence, createdAtMs: received.createdAtMs });
      }
      for (const failure of inbox.failures) {
        // 已顯示的明文不代表後來同識別的信封仍有效；Worker 判定真失敗時必須呈現。
        if (failedEnvelopeIdsRef.current.has(failure.envelopeId)) continue;
        // 終局失敗只顯示一次；可重試者（同 DPS 等待前一封）留待下次拉取改寫為已解密。
        if (failure.retry === "forbidden") failedEnvelopeIdsRef.current.add(failure.envelopeId);
        dispatch({ type: "message-undecryptable", id: failure.messageId, sender: counterpart, code: failure.code, retry: failure.retry });
      }
      if (selectedRoomReference && (inbox.messages.length > 0 || inbox.failures.length > 0)) watcher.refresh(selectedRoomReference, messenger);
      if (incoming > 0) notifyIncoming();
      stats.acksFailed = messenger.stats.acksFailed;
      stats.redeliveriesSkipped = messenger.stats.redeliveriesSkipped;
      stats.inboxSettled += 1;
    } catch (receiveError) {
      if (receiveError instanceof MessengerError && handleAuthorityRefusal(receiveError.code, receiveError.status, receiveError.subject)) return;
      setReceiveError(t("error.receive", { detail: formatError(errorCodeOf(receiveError)) }));
    }
  }, [handleAuthorityRefusal, selectedRoomReference, session, watcher]);

  /**
   * Real server-push SSE consumption per ECCP §8.2 on this device's own route (envelope-stream.ts):
   * every `data:` event triggers one fetchInbox, so delivery latency is push-driven; the 45s interval
   * below is only a safety net. Opening the stream is itself a sync point, so it pulls once up front.
   */
  const openStream = useCallback((routeToken: string) => {
    stopDelivery();
    const stream = openEnvelopeStream(routeToken, {
      getAccessToken: () => session?.accessToken ?? "",
      onOpen: () => {
        wakeQueue();
        if (offlineRef.current) {
          offlineRef.current = false;
          dispatch({ type: "online" });
          void prekeyLifecycleRef.current?.checkAndMaintain().catch(() => {});
        }
        void pullInbox("push");
      },
      onPush: (event) => {
        messengerRef.current?.enqueueStreamEvent(event.data);
        const stats = deliveryStats();
        stats.pushEvents += 1;
        stats.lastPushAtMs = Date.now();
        void pullInbox("push");
      },
      onOffline: () => {
        offlineRef.current = true;
        dispatch({ type: "offline" });
      },
      onRefused: (code, status) => handleAuthorityRefusal(code, status),
      // PREVIEW AUTHZ-1：伺服器重新授權失敗後送出的終止幀（無游標、非信封）；依錯誤碼登出或轉唯讀，不重新連線。
      onTerminated: (code) => { handleAuthorityRefusal(code, 0); },
    });
    streamRef.current = stream;
    inboxPollRef.current = window.setInterval(() => void pullInbox("poll"), SAFETY_NET_POLL_MS);
    (window as Window & { __exineSimulateDisconnect?: () => void }).__exineSimulateDisconnect = () => stream.simulateDisconnect();
  }, [handleAuthorityRefusal, pullInbox, session, stopDelivery]);

  useEffect(() => {
    if (!session) {
      setError(t("chat.signInRequired"));
      return;
    }
    // PREVIEW N-01b：沿用已解鎖的單頁 Worker（VaultGate 保證此時為 READY）；不再每次開房 create-device 重建身分。
    const vault = getVault();
    setReady(false);
    setError(null);
    const worker = vault.worker;
    workerRef.current = worker;
    let cancelled = false;
    const roomReference = selectedRoomReference;
    (async () => {
      try {
        // PREVIEW UX-1：先暫停此房間的背景收訊並等待進行中的拉取結束，之後由本頁獨占收訊。
        if (roomReference) await getRoomWatcher().suspend(roomReference);
        if (cancelled) return;
        const bootstrapQuery = new URLSearchParams({ user, account_id: session.accountId, device_id: session.deviceId });
        if (selectedRoomReference) bootstrapQuery.set("room_reference", selectedRoomReference);
        const response = await fetch(`/api/bootstrap?${bootstrapQuery.toString()}`, { headers: authHeaders() });
        if (!response.ok) {
          // PREVIEW AUTHZ-1：BFF 原樣回傳上游拒絕；帶 EC 碼者交由統一授權拒絕處理（登出或唯讀）。
          const refused = (await response.json().catch(() => ({}))) as { errcode?: unknown };
          if (typeof refused.errcode === "string" && classifyAuthorityRefusal(refused.errcode)) throw new MessengerError(refused.errcode, response.status);
          throw new Error(t("chat.setupHttpFailed", { status: response.status }));
        }
        const room = (await response.json()) as Bootstrap;
        if (cancelled) return;
        setBootstrap(room);
        if (!room.roomId || !room.roomReference || (selectedRoomReference && room.roomReference !== selectedRoomReference) || !room.counterpartAccountId) {
          throw new Error(t("chat.roomUnavailable"));
        }
        const lifecycle = new PreKeyLifecycleClient({
          worker,
          user,
          accountId: session.accountId,
          deviceId: session.deviceId,
          getAccessToken: () => session.accessToken,
        });
        prekeyLifecycleRef.current = lifecycle;
        void lifecycle.onLogin().catch(() => {});
        let routeToken: string;
        try {
          routeToken = await vault.routeToken(session, room.roomReference);
        } catch (routeError) {
          if (routeError instanceof MessengerError) throw routeError;
          throw new Error(t("chat.routeFailed", { code: routeError instanceof Error ? routeError.message : "EC_INVALID_REQUEST" }));
        }
        // P-03 建房者準備握手時已建立的 messenger 必須沿用（握手的 prepared 容器在其中）；否則在此建立並交給 vault 共用。
        if (cancelled) return;
        const messenger = vault.messengers.get(room.roomReference) ?? vault.adoptMessenger(room.roomReference, new MultiDeviceMessenger({
          worker,
          user,
          accountId: session.accountId,
          deviceId: session.deviceId,
          counterpartAccountId: room.counterpartAccountId,
          conversationId: room.roomId,
          roomReference: room.roomReference,
          routeToken,
          ecasBaseUrl: "",
          roomTrust: __EXINE_FULL__ ? "paired" : "direct",
          siloBaseUrl: "/api",
          getAccessToken: () => session.accessToken,
        }));
        messengerRef.current = messenger;
        // PREVIEW LIFECYCLE-1：恢復握手可能新增本機已送歷史，必須先完成再取得畫面快照。
        const saved = await vault.readHandshake(session, room.roomReference);
        if (saved.state !== "missing" && saved.creator_account_id === session.accountId) {
          try { await vault.resumeRoomHandshake(session, saved as HandshakeEscrow); }
          catch (resumeError) {
            if (!(resumeError instanceof MessengerError) || resumeError.subject === "self" && classifyAuthorityRefusal(resumeError.code)) throw resumeError;
            setError(describeSendFailure({ code: resumeError.code, subject: resumeError.subject, stage: resumeError instanceof FanoutSendError ? resumeError.stage : "seal", attempts: 0 }));
          }
        }
        // PREVIEW MSG-1：先從 Worker 載入 DSK 封裝歷史，完成後才啟動串流與拉取。
        // PREVIEW UX-1：只載入最近一頁（HISTORY_PAGE_SIZE）；較早的捲到頂端或按「載入較早訊息」再取。
        const page = await messenger.historyPage({ limit: HISTORY_PAGE_SIZE });
        if (cancelled) return;
        const localSender: Participant = room.initiatorAccountId === session.accountId ? "alice" : "bob";
        const remoteSender: Participant = localSender === "alice" ? "bob" : "alice";
        historyParticipantsRef.current = { local: localSender, remote: remoteSender };
        dispatch({ type: "history-prepend", messages: page.messages.map((entry) => historyMessage(entry, session.accountId, localSender, remoteSender)) });
        const outgoing = await messenger.restoreOutgoing();
        if (cancelled) return;
        for (const entry of outgoing) {
          dispatch({ type: "message-sending", id: entry.messageId, plaintext: entry.plaintext, sender: localSender, createdAtMs: entry.createdAtMs, queued: entry.queued });
          if (!entry.queued || entry.paused) dispatch({ type: "message-failed", id: entry.messageId,
            failure: entry.paused === "trust" ? { code: "EC_DEVICE_BINDING_INVALID", stage: "seal", attempts: 0, subject: "peer" }
              : entry.paused ? { code: "", stage: "post", attempts: 0, recovery: entry.paused } : undefined });
        }
        setHistory({ oldest: page.messages[0]?.sequence ?? null, hasMore: page.hasMore, loading: false });
        if (roomReference) getRoomWatcher().refresh(roomReference, messenger);
        const participation = await messenger.fanoutParticipation();
        if (cancelled) return;
        setStanding(participation === "excluded-by-cap" ? { kind: "excluded-by-cap" } : { kind: "active" });
        // PREVIEW HS-1：重新解鎖後恢復同一容器；受邀端必須真正建立 DPS 才開放撰寫。
        if (saved.state !== "missing") {
          const escrow = saved as HandshakeEscrow;
          handshakePeer.current = escrow.creator_account_id === session.accountId ? escrow.counterpart_device_id : escrow.creator_device_id;
          setWaitingHandshake(!await messenger.hasSessionWith(handshakePeer.current));
        }
        if (cancelled) return;
        setReady(true);
        openStream(routeToken);
        // PREVIEW UX-1：直接開啟聊天室（未經列表）時也監看其他房間，供未讀與頁內提示。
        void getRoomWatcher().ensureRooms(session);
      } catch (setupError) {
        if (cancelled) return;
        if (setupError instanceof MessengerError && handleAuthorityRefusal(setupError.code, setupError.status, setupError.subject)) return;
        setError(setupError instanceof MessengerError ? t("error.roomSetup", { detail: formatError(setupError.code) }) : setupError instanceof Error ? setupError.message : t("chat.setupFailedGeneric"));
      }
    })();
    const onVisibilityChange = () => {
      if (document.visibilityState === "visible") {
        void prekeyLifecycleRef.current?.checkAndMaintain().catch(() => {});
      }
    };
    document.addEventListener("visibilitychange", onVisibilityChange);
    return () => {
      cancelled = true;
      document.removeEventListener("visibilitychange", onVisibilityChange);
      stopDelivery();
      delete (window as Window & { __exineSimulateDisconnect?: () => void }).__exineSimulateDisconnect;
      prekeyLifecycleRef.current?.dispose();
      prekeyLifecycleRef.current = null;
      messengerRef.current = null;
      // Worker 屬於整個頁面（vault），離開房間不關閉；重新整理或 Worker 遺失時才換新。
      workerRef.current = null;
      // PREVIEW UX-1：離開房間即恢復該房間的背景收訊（已登出或鎖定時無作用）。
      if (roomReference) getRoomWatcher().resume(roomReference);
    };
  }, [authHeaders, handleAuthorityRefusal, openStream, selectedRoomReference, session, setupAttempt, stopDelivery, user]);

  const retryHandshake = async () => {
    if (!session || !selectedRoomReference) return;
    setError(null);
    try {
      const vault = getVault();
      const saved = await vault.readHandshake(session, selectedRoomReference);
      if (saved.state !== "missing") await vault.resumeRoomHandshake(session, saved as HandshakeEscrow);
      await pullInbox("poll");
    } catch (retryError) {
      if (retryError instanceof MessengerError && handleAuthorityRefusal(retryError.code, retryError.status, retryError.subject)) return;
      setError(retryError instanceof MessengerError ? describeSendFailure({ code: retryError.code, subject: retryError.subject, stage: "seal", attempts: 0 }) : t("chat.setupFailedGeneric"));
    }
  };

  const deliver = async (messageId: string, automatic = false) => {
    const messenger = messengerRef.current;
    if (!messenger) {
      dispatch({ type: "message-failed", id: messageId, failure: { code: "EC_WORKER_KEYREF_INVALIDATED", stage: "seal", attempts: 0 } });
      return;
    }
    const attempt = Symbol();
    visibleSends.current.set(messageId, attempt);
    const current = () => messengerRef.current === messenger && visibleSends.current.get(messageId) === attempt;
    try {
      const result = await messenger.deliverOutgoing(messageId, automatic);
      if (!current()) return;
      if (result.state === "waiting") {
        dispatch({ type: "message-failed", id: messageId, failure: { code: "", stage: "post", attempts: 0, waitingForHead: true } });
        return;
      }
      if (result.state === "blocked") {
        setWaitingHandshake(true);
        dispatch({ type: "message-failed", id: messageId, failure: { code: "", stage: "seal", attempts: 0, localOutcome: result.outcome } });
        return;
      }
      dispatch({ type: "message-sent", id: messageId, sequence: result.sequence, createdAtMs: result.createdAtMs });
    } catch (sendError) {
      if (!current()) return;
      const failure: SendFailure = sendError instanceof FanoutSendError
        ? { code: sendError.code, subject: sendError.subject, stage: sendError.stage, attempts: sendError.attempts,
          ...(sendError.stage === "post" && !sendError.timedOut && !messenger.canCancel(messageId) ? { recovery: "review" as const } : {}),
          ...(sendError.timedOut ? { timedOut: true } : {}) }
        : { code: errorCodeOf(sendError), stage: "seal", attempts: 0 };
      dispatch({ type: "message-failed", id: messageId, failure });
      if (failure.subject === "cap") setStanding({ kind: "excluded-by-cap" });
      if (sendError instanceof MessengerError) handleAuthorityRefusal(sendError.code, sendError.status, sendError.subject);
    } finally { if (current()) visibleSends.current.delete(messageId); }
  };

  const composerEnabled = ready && !waitingHandshake && standing.kind === "active";
  const measure = measureDraft(draft);

  useEffect(() => {
    const messenger = messengerRef.current;
    if (!messenger || !composerEnabled || state.offline || !navigator.onLine) return;
    let active = true;
    let timer: number | undefined;
    const drain = async () => {
      const head = messenger.queueHead;
      if (!active || !head || head.paused || !navigator.onLine) return;
      if (messenger.sendBusy) { timer = window.setTimeout(drain, 3000); return; }
      dispatch({ type: "message-sending", id: head.messageId, sender: selfParticipant, plaintext: head.plaintext });
      await deliver(head.messageId, true);
      if (active && messenger.queueHead && !messenger.queueHead.paused)
        timer = window.setTimeout(drain, messenger.queueHead.messageId === head.messageId ? 3000 : 0);
    };
    void drain();
    return () => { active = false; window.clearTimeout(timer); };
  }, [composerEnabled, state.offline, queueTick]);

  const submitDraft = async () => {
    const text = draft.trim();
    const messenger = messengerRef.current;
    if (!composerEnabled || !messenger || stagingDraft.current || measure.state === "empty" || measure.state === "over") return;
    const messageId = newMessageId();
    stagingDraft.current = true;
    let intent;
    try {
      intent = await messenger.stageOutgoing(messageId, text, !navigator.onLine || offlineRef.current);
    } catch {
      if (messengerRef.current === messenger) setError(errorDetail("EC_RATCHET_STATE_PERSISTENCE_FAILED"));
      return;
    } finally { stagingDraft.current = false; }
    if (messengerRef.current !== messenger) {
      if (session && readSession()?.accessToken === session.accessToken && selectedRoomReference &&
          getVault().messengers.get(selectedRoomReference) === messenger && readDraft(selectedRoomReference) === draft)
        saveDraft(selectedRoomReference, "");
      return;
    }
    dispatch({ type: "message-sending", id: messageId, sender: selfParticipant, plaintext: text, createdAtMs: intent.createdAtMs, queued: intent.queued });
    if (currentDraft.current === draft) setDraft("");
    // 自己送出一律捲到最新。
    nearBottomRef.current = true;
    if (intent.queued) wakeQueue();
    else await deliver(messageId);
  };

  const sendMessage = (event: React.FormEvent) => {
    event.preventDefault();
    void submitDraft();
  };

  /** PREVIEW UX-1：Enter 送出、Shift+Enter 換行；輸入法選字中的 Enter 不送出（chat-format.ts composerKeyAction）。 */
  const onComposerKeyDown = (event: React.KeyboardEvent) => {
    const action = composerKeyAction({
      key: event.key, shiftKey: event.shiftKey, altKey: event.altKey, ctrlKey: event.ctrlKey, metaKey: event.metaKey,
      isComposing: event.nativeEvent.isComposing, keyCode: event.keyCode,
    });
    if (action !== "send") return;
    event.preventDefault();
    void submitDraft();
  };

  // Retry is only reachable for a locally authored message, whose body is
  // `decrypted` from the outset; `messagePlaintext` is the contract's sole
  // plaintext accessor, so a placeholder can never be promoted into delivery.
  // The messenger keeps the original message_id and decides between an
  // idempotent resend (outcome unknown) and a fresh recipient-set attempt.
  const retry = async (message: ChatMessage) => {
    const plaintext = messagePlaintext(message);
    if (plaintext === null || standing.kind !== "active") return;
    dispatch({ type: "message-sending", id: message.id, sender: message.sender, plaintext });
    await deliver(message.id);
    wakeQueue();
  };

  const cancel = async (id: string) => {
    const messenger = messengerRef.current;
    if (!messenger) return;
    try {
      await messenger.cancelOutgoing(id);
      if (messengerRef.current !== messenger) return;
      dispatch({ type: "message-cancelled", id });
      wakeQueue();
    } catch { setError(errorDetail("EC_RATCHET_STATE_PERSISTENCE_FAILED")); }
  };

  /** PREVIEW UX-1：向 Worker 取前一頁歷史；先記下目前畫面最上方可見的訊息，插入後維持它的位置。 */
  const loadOlder = useCallback(async () => {
    const messenger = messengerRef.current;
    const cursor = historyRef.current;
    if (!messenger || !session || cursor.loading || !cursor.hasMore || !cursor.oldest) return;
    for (const card of document.querySelectorAll("article.message-card")) {
      const rect = card.getBoundingClientRect();
      if (rect.bottom > 0) {
        anchorRef.current = { id: card.getAttribute("data-testid") ?? "", top: rect.top };
        break;
      }
    }
    setHistory({ ...cursor, loading: true });
    try {
      const page = await messenger.historyPage({ limit: HISTORY_PAGE_SIZE, beforeSequence: cursor.oldest });
      const { local, remote } = historyParticipantsRef.current;
      dispatch({ type: "history-prepend", messages: page.messages.map((entry) => historyMessage(entry, session.accountId, local, remote)) });
      setHistory({ oldest: page.messages[0]?.sequence ?? cursor.oldest, hasMore: page.hasMore, loading: false });
    } catch (loadError) {
      anchorRef.current = null;
      setHistory({ ...cursor, loading: false });
      setError(t("error.loadOlder", { detail: formatError(errorCodeOf(loadError)) }));
    }
  }, [session]);

  // 捲動狀態：接近底部時，新訊息到達就跟著捲到最新；否則顯示「跳到最新訊息」。（body 無邊距，其高度即文件高度。）
  useEffect(() => {
    const onScroll = () => {
      nearBottomRef.current = window.innerHeight + window.scrollY >= document.body.scrollHeight - 160;
      if (nearBottomRef.current) setShowJump(false);
    };
    window.addEventListener("scroll", onScroll, { passive: true });
    return () => window.removeEventListener("scroll", onScroll);
  }, []);

  // PREVIEW UX-1（U3）：瀏覽器回報離線即中止串流並顯示離線（不等 30 秒心跳）；恢復連線即重連（不等退避），重連後照常拉取補齊。
  useEffect(() => {
    const onOffline = () => streamRef.current?.simulateDisconnect();
    const onOnline = () => streamRef.current?.reconnectNow();
    window.addEventListener("offline", onOffline);
    window.addEventListener("online", onOnline);
    return () => {
      window.removeEventListener("offline", onOffline);
      window.removeEventListener("online", onOnline);
    };
  }, []);

  useLayoutEffect(() => {
    const anchor = anchorRef.current;
    if (anchor) {
      anchorRef.current = null;
      const node = anchor.id ? document.querySelector(`[data-testid="${CSS.escape(anchor.id)}"]`) : null;
      if (node) window.scrollBy(0, node.getBoundingClientRect().top - anchor.top);
      return;
    }
    const last = state.messages.at(-1)?.id ?? null;
    if (last === lastMessageIdRef.current) return;
    lastMessageIdRef.current = last;
    if (!last) return;
    if (nearBottomRef.current) window.scrollTo(0, document.body.scrollHeight);
    else setShowJump(true);
  }, [state.messages]);

  // 捲到頂端（哨兵進入畫面）時自動載入較早訊息；鍵盤使用者另有按鈕。
  useEffect(() => {
    if (!ready || !history.hasMore || typeof IntersectionObserver === "undefined") return;
    const sentinel = document.querySelector(".timeline-sentinel");
    if (!sentinel) return;
    const observer = new IntersectionObserver((entries) => { if (entries.some((entry) => entry.isIntersecting)) void loadOlder(); });
    observer.observe(sentinel);
    return () => observer.disconnect();
  }, [ready, history.hasMore, history.oldest, loadOlder]);

  // 已讀標記：分頁可見時，畫面上最大的伺服器序號即已讀。
  useEffect(() => {
    if (!session || !selectedRoomReference) return;
    const scope = { accountId: session.accountId, deviceId: session.deviceId };
    const mark = () => {
      if (document.visibilityState !== "visible") return;
      let max: bigint | null = null;
      for (const message of state.messages) if (message.sequence && (max === null || BigInt(message.sequence) > max)) max = BigInt(message.sequence);
      if (max !== null) markRead(scope, selectedRoomReference, max.toString());
    };
    mark();
    document.addEventListener("visibilitychange", mark);
    return () => document.removeEventListener("visibilitychange", mark);
  }, [selectedRoomReference, session, state.messages]);

  const jumpToLatest = () => {
    window.scrollTo(0, document.body.scrollHeight);
    setShowJump(false);
  };

  const otherUnread = selectedRoomReference ? watcher.totalUnread(selectedRoomReference) : 0;
  // PREVIEW OPS-1A：收訊與本機回執可以交錯到達，畫面依服務端序號排序；待回執項目保持相對順序並放在尾端。
  const timeline = useMemo(() => [...state.messages].sort((left, right) => {
    if (!left.sequence) return right.sequence ? 1 : 0;
    if (!right.sequence) return -1;
    const a = BigInt(left.sequence); const b = BigInt(right.sequence);
    return a < b ? -1 : a > b ? 1 : 0;
  }), [state.messages]);
  const now = Date.now();
  const hint = measure.state === "over" ? t("composer.over", { max: kilobytes(MAX_MESSAGE_BYTES), used: kilobytes(measure.bytes) })
    : measure.state === "near" ? t("composer.near", { used: kilobytes(measure.bytes), max: kilobytes(MAX_MESSAGE_BYTES) })
      : measure.state === "empty" ? t("composer.hint") : `${t("composer.hint")} · ${t("composer.count", { chars: measure.chars })}`;

  return (
    <main className="app-shell">
      <header className="room-header">
        <button
          type="button"
          className="back-button"
          aria-label={t("nav.backToList")}
          title={t("nav.backToList")}
          onClick={returnToConversations}
        >
          ←
        </button>
        <div>
          <p className="eyebrow">EXINE · P-04</p>
          <h1>{bootstrap?.roomLabel ?? t("chat.defaultTitle")}</h1>
          <p className="room-meta">{t("chat.meta", { user, device: session?.deviceId.slice(0, 8) ?? t("chat.notSignedIn") })}</p>
          {getVault().fingerprint && <p className="room-meta">{t("common.fingerprint")} <code data-testid="device-fingerprint">{getVault().fingerprint}</code></p>}
        </div>
        <span className="room-chip" role="note" aria-label={t("chat.roomTypeLabel")}>Sovereign Room</span>
      </header>
      {__EXINE_FULL__ && session && selectedRoomReference && bootstrap?.counterpartAccountId && standing.kind === "active" &&
        <details className="room-contact">
          <summary>{t("contact.confirm")}</summary>
          <form onSubmit={async event => {
            event.preventDefault();
            const form = event.currentTarget;
            const input = new FormData(form);
            setContactStatus("");
            try {
              await getVault().confirmRoomContact(session, selectedRoomReference, String(input.get("account")),
                String(input.get("device")).trim(), String(input.get("identity")).trim());
              form.reset(); setContactStatus(t("contact.confirmed"));
              void pullInbox("poll");
            } catch { setContactStatus(t("sendFailure.peer", { code: "EC_DEVICE_BINDING_INVALID" })); }
          }}>
            <p>{t("contact.instructions")}</p>
            <label>{t("contact.account")}<select name="account"><option>{bootstrap.counterpartAccountId}</option><option>{session.accountId}</option></select></label>
            <label>{t("list.peerDevice")}<input name="device" required autoComplete="off" /></label>
            <label>{t("list.peerIdentity")}<input name="identity" required autoComplete="off" /></label>
            <button type="submit">{t("contact.confirm")}</button>
            {contactStatus && <p role="status">{contactStatus}</p>}
          </form>
        </details>}
      <ChatStatus offline={state.offline} resumed={state.resumed} ready={ready} halted={standing.kind === "revoked"} />
      {standing.kind === "excluded-by-cap" && <FanoutExclusionNotice />}
      {standing.kind === "revoked" && <DeviceRevokedNotice code={standing.code} />}
      {ready && <span className="sr-only" data-testid="room-ready">{t("chat.ready")}</span>}
      {waitingHandshake && <HandshakeAcceptanceNotice {...acceptanceNotice} onReconcile={() => { void retryHandshake(); }} onReset={returnToConversations} />}
      {error && <div className="error-banner" role="alert">{error}{!ready && <button type="button" onClick={() => setSetupAttempt((value) => value + 1)}>{t("chat.retry")}</button>}</div>}
      {receiptError && <p className="error-banner" role="alert">{receiptError}</p>}
      {receiveError && <p className="error-banner" role="alert">{receiveError}</p>}
      {otherUnread > 0 && <p className="status-line other-rooms-notice" role="status" data-testid="other-rooms-notice">{t("room.otherRoomsNotice", { count: otherUnread })}</p>}
      <section className="timeline" aria-label={t("chat.timelineLabel")}>
        {history.hasMore && (
          <div className="timeline-older">
            <div className="timeline-sentinel" aria-hidden="true" />
            <button type="button" className="secondary-action" onClick={() => void loadOlder()} disabled={history.loading}>
              {history.loading ? t("timeline.loadingOlder") : t("timeline.loadOlder")}
            </button>
          </div>
        )}
        {state.messages.length === 0 ? (
          <p className="empty-state">{t("chat.empty")}</p>
        ) : withDaySeparators(timeline).map((item) => (item.kind === "day"
          ? <p key={`day-${item.key}`} className="day-separator"><time dateTime={item.key}>{dayLabel(item.atMs, now, locale)}</time></p>
          : <MessageBubble key={item.message.id} message={item.message} counterpartLabel={bootstrap?.counterpartAccountId || undefined} onRetry={standing.kind === "active" && messengerRef.current?.recoveryState(item.message.id) !== "terminal" ? retry : undefined}
              onCancel={messengerRef.current?.canCancel(item.message.id) ? () => void cancel(item.message.id) : undefined} />
        ))}
      </section>
      {showJump && <button type="button" className="jump-latest" onClick={jumpToLatest}>{t("timeline.jumpLatest")}</button>}
      <form className="composer" onSubmit={sendMessage}>
        <label htmlFor="message-input">{t("chat.composerLabel")}</label>
        <textarea
          id="message-input"
          data-testid="message-input"
          value={draft}
          onChange={(event) => setDraft(event.target.value)}
          onKeyDown={onComposerKeyDown}
          rows={2}
          placeholder={t("chat.composerPlaceholder")}
          disabled={!composerEnabled}
          aria-describedby="composer-hint"
        />
        <button type="submit" data-testid="send-button" disabled={!composerEnabled || measure.state === "empty" || measure.state === "over"}>{t("chat.send")}</button>
        <p id="composer-hint" className={`composer-hint hint-${measure.state}`}>{hint}</p>
        <span className="sr-only" aria-live="polite">{measure.state === "over" ? t("composer.overAnnounce") : measure.state === "near" ? t("composer.nearAnnounce") : ""}</span>
      </form>
    </main>
  );
}

/** §7.3 :8036-8040 的阻斷畫面：UNLOCK_REQUIRED 顯示「解鎖以繼續」；RECOVERY_REQUIRED 不提供明文或主執行緒退路。 */
export function VaultGate({ session, children }: { session: AuthSession; children: React.ReactNode }) {
  const vault = getVault();
  const [, setTick] = useState(0);
  const [credential, setCredential] = useState("");
  const [resetting, setResetting] = useState(false);
  const [restoreKind, setRestoreKind] = useState<RestoreKind | null>(null);
  const [setup, setSetup] = useState<{ token: string; ready: boolean } | null>(null);
  const [retrySetup, setRetrySetup] = useState(0);
  const state = vault.state;
  useEffect(() => {
    setSetup(null);
    if (state !== "ready") return;
    const controller = new AbortController();
    const end = performance.now() + 20_000;
    const current = () => !controller.signal.aborted && performance.now() < end;
    const timer = window.setTimeout(() => {
      controller.abort();
      setSetup({ token: session.accessToken, ready: false });
    }, 20_000);
    const finish = (ok: boolean) => {
      if (controller.signal.aborted) return;
      window.clearTimeout(timer);
      setSetup({ token: session.accessToken, ready: ok && current() });
    };
    void vault.finishRegistration(session, current, controller.signal).then(() => finish(true), () => finish(false));
    return () => { controller.abort(); window.clearTimeout(timer); };
  }, [vault, state, session.accountId, session.deviceId, session.accessToken, retrySetup]);
  useEffect(() => vault.subscribe(() => setTick((value) => value + 1)), [vault]);
  useEffect(() => { void vault.check(session); }, [session, vault]);
  useEffect(() => { if (vault.state === "ready") { setResetting(false); setRestoreKind(null); } }, [vault.state]);
  // PREVIEW UX-1（U2）：鎖定畫面即向伺服器確認工作階段；權杖到期、無效或已全域登出就直接回登入並明示原因（不必先解鎖），
  // 本機加密資料保留。離線或其他錯誤不擋本機解鎖。
  useEffect(() => {
    if (vault.state !== "unlock_required") return;
    let active = true;
    void (async () => {
      try {
        const response = await fetch("/ecas/v1/account/protected", { headers: { authorization: `Bearer ${session.accessToken}` } });
        if (!active || response.ok) return;
        const body = (await response.json().catch(() => ({}))) as { errcode?: unknown };
        if (active && typeof body.errcode === "string" && classifyAuthorityRefusal(body.errcode) === "signed_out") endSessionForAuthority(body.errcode);
      } catch {
        // 離線：允許在本機解鎖，連線恢復後各頁的請求會再判定。
      }
    })();
    return () => { active = false; };
  }, [session.accessToken, vault.state]);
  const submit = (event: React.FormEvent) => {
    event.preventDefault();
    const value = credential;
    setCredential("");
    void vault.unlock(session, value);
  };
  if (state === "ready") {
    if (setup?.token !== session.accessToken) return <main><p role="status">{t("vault.checking")}</p>
      <button onClick={() => endSessionByUser("local")}>{t("vault.logout")}</button></main>;
    if (!setup.ready) return <main><p role="alert">{t("auth.finishSetup")}</p>
      <button onClick={() => setRetrySetup(value => value + 1)}>{t("auth.continue")}</button>
      <button onClick={() => endSessionByUser("local")}>{t("vault.logout")}</button></main>;
    // PREVIEW RECOVERY-1（R4）：未取得持久儲存時，列表與設定頁以文字警示（聊天室 P-04 版面不變，不放警示）。
    return <div data-testid="vault-gate" data-vault-state="ready">{window.location.pathname !== "/chat" && <StoragePersistenceNotice />}{children}</div>;
  }
  return (
    <main className="auth-shell" data-testid="vault-gate" data-vault-state={state} aria-labelledby="vault-title">
      <p className="eyebrow">{t("vault.eyebrow")}</p>
      <StoragePersistenceNotice />
      {state === "tab_blocked" ? <>
        <h1 id="vault-title">{t("vault.tabBlockedTitle")}</h1>
        <p>{t("vault.tabBlockedBody")}</p>
        <button type="button" onClick={() => { void vault.check(session); }}>{t("vault.retakeLock")}</button>
      </> : state === "recovery_required" ? <>
        <h1 id="vault-title">{t("vault.recoveryTitle")}</h1>
        {/* PREVIEW RECOVERY-1（R4）：伺服器有此設備、本機資料卻不見 → 三個明確選項；不建立新身分（同一 device_id 不重新 genesis）。 */}
        {__EXINE_FULL__ && <p className="auth-summary">{t("vault.recoverySummary", { account: session.accountId })}</p>}
        {!__EXINE_FULL__ ? <p>{t("devices.singleScope")}</p> : restoreKind ? <RestoreForm kind={restoreKind} target={{ kind: "session", session }} onRestored={() => setRestoreKind(null)} onCancel={() => setRestoreKind(null)} />
          : <RecoveryOptions onChoose={(choice) => {
            if (choice !== "link") { setRestoreKind(choice); return; }
            vault.signOut(); clearSession(); navigate("/auth/link", { replace: true });
          }} />}
      </> : resetting ? <>
        <h1 id="vault-title">{t("vault.resetTitle")}</h1>
        <PhraseResetForm session={session} onCancel={() => setResetting(false)} />
      </> : <>
        <h1 id="vault-title">{t("vault.unlockTitle")}</h1>
        <p className="auth-summary">{t("vault.unlockSummary")}</p>
        <form className="auth-form" onSubmit={submit}>
          <label htmlFor="unlock-credential-entry">{t("vault.credentialLabel")}</label>
          <input id="unlock-credential-entry" type="password" autoComplete="off" value={credential} onChange={(event) => setCredential(event.target.value)} disabled={state !== "unlock_required"} required autoFocus />
          <button className="primary-action" type="submit" disabled={state !== "unlock_required"}>{state === "bootstrapping" ? t("vault.unlocking") : state === "checking" ? t("vault.checking") : t("vault.unlock")}</button>
        </form>
        {/* PREVIEW RECOVERY-1（R2）：忘記口令時以 24 詞在 Worker 內重設；不重新 genesis、不改設備身分。 */}
        <button type="button" className="secondary-action" onClick={() => setResetting(true)} disabled={state !== "unlock_required"}>{t("vault.forgot")}</button>
        {/* PREVIEW UX-1（U2）：換帳號或借用電腦時，不必先解鎖也能登出（本機資料保留）。 */}
        <button type="button" className="secondary-action" onClick={() => endSessionByUser("local")}>{t("vault.logout")}</button>
      </>}
      {vault.error && <p className="error-banner" role="alert">{vault.error}</p>}
    </main>
  );
}

/** 站內路由：pushState 導覽不重新載入頁面，因此整頁只有一個已解鎖 Worker。 */
function useLocationKey(): string {
  const [key, setKey] = useState(() => `${window.location.pathname}${window.location.search}`);
  useEffect(() => {
    const update = () => setKey(`${window.location.pathname}${window.location.search}`);
    window.addEventListener("popstate", update);
    window.addEventListener("exine:navigate", update);
    return () => { window.removeEventListener("popstate", update); window.removeEventListener("exine:navigate", update); };
  }, []);
  return key;
}

/** PREVIEW UX-1：分頁標題＝頁面名稱（不含對話名稱或內容）。 */
function titleKeyFor(path: string, signedIn: boolean): MessageKey {
  if (path === "/chat") return "title.chat";
  if (path === "/settings/devices") return "title.devices";
  if (path === "/settings") return "title.settings";
  if (path === "/auth/login") return "title.login";
  if (path === "/auth/register") return "title.register";
  if (path === "/auth/link") return "title.link";
  return signedIn ? "title.list" : "title.app";
}

/** PREVIEW UX-1：未讀總數（RoomWatcher 摘要）放進分頁標題；只有這個元件隨摘要更新重新渲染。 */
function UnreadTitle() {
  const watcher = useRoomWatcher();
  const total = watcher.totalUnread();
  useEffect(() => { setUnreadTotal(total); }, [total]);
  return null;
}

export default function App() {
  const locationKey = useLocationKey();
  const locale = useLocale();
  // PREVIEW RECOVERY-1（R4）：啟動時即請求持久儲存（結果由 StoragePersistenceNotice 呈現）。
  useEffect(() => { void requestPersistentStorage(); }, []);
  const path = window.location.pathname;
  const session = readSession();
  const signedIn = Boolean(session);
  useEffect(() => { setPageTitle(t(titleKeyFor(path, signedIn))); }, [locationKey, locale, path, signedIn]);
  return <><UnreadTitle /><UpdateBanner /><RootOfflineNotice path={path} />{route(path, locationKey, session)}</>;
}

function route(path: string, locationKey: string, session: AuthSession | null) {
  if (path === "/auth/link") return __EXINE_FULL__
    ? <LinkDeviceScreen key={locationKey} onLinked={() => navigate("/", { replace: true })} />
    : <main className="auth-shell"><p>{t("devices.singleScope")}</p><a href="/auth/login">{t("common.backToLogin")}</a></main>;
  if (path === "/auth/login" || path === "/auth/register") {
    return <AuthScreen key={locationKey} mode={path.endsWith("register") ? "register" : "login"} onAuthenticated={() => navigate("/", { replace: true })} />;
  }
  if (path === "/settings/devices" && session) return <VaultGate session={session}><DeviceSettings key={locationKey} session={session} /></VaultGate>;
  if (path === "/settings" && session) return <VaultGate session={session}><SettingsScreen key={locationKey} session={session} /></VaultGate>;
  if (path === "/chat") return session ? <VaultGate session={session}><ChatRoom key={locationKey} /></VaultGate> : <ChatRoom key={locationKey} />;
  if (session) return <VaultGate session={session}><ConversationList key={locationKey} user={session.accountId} session={session} /></VaultGate>;
  return <AuthLanding onNavigate={(mode) => window.location.assign(`/auth/${mode}`)} />;
}
