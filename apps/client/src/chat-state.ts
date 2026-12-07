// Live P-04 room state, projected onto the message-contract.ts state machine.
//
// Before this round the room modelled a message as `{ id, sender, text, state }`
// with `text: string`, i.e. it assumed every message is already renderable
// plaintext. That assumption is what message-contract.ts was written to remove:
// a message crosses the Worker boundary, so `encrypted` / `decrypting` /
// `decrypted` / `undecryptable` are all first-class states the timeline has to
// be able to hold and render.
//
// This module therefore stores `MessageBody` rather than a flat string, and
// plaintext exists only inside the `decrypted` branch (Baseline §8.6).

import type {
  MessageBody,
  MessageDeliveryState,
  TimelineMessage,
} from "./message-contract";
import { t } from "./i18n";

export type Participant = "alice" | "bob";

/**
 * Delivery domain used by this room. It is the contract's
 * `MessageDeliveryState` verbatim — not a locally narrowed three-value copy.
 */
export type DeliveryState = MessageDeliveryState;

/**
 * A room message is the contract's `TimelineMessage` plus the display identity
 * the P-04 header needs in order to label a bubble "你" / "Alice" / "Bob".
 * `authorship`, `body`, `delivery` and `source` all come from the contract.
 */
export type ChatMessage = TimelineMessage & {
  readonly sender: Participant;
  /** PREVIEW B-03b-2：由同帳號另一台設備送出（自我同步），而非對方。 */
  readonly ownAccount?: boolean;
  /** PREVIEW B-03b-2：最近一次送出失敗的原因（僅 delivery 為 failed 時存在）。 */
  readonly failure?: SendFailure;
  /** PREVIEW UX-1：寄件時間（送出前為本機撰寫時間，入列後為伺服器回執時間）；只供顯示。 */
  readonly createdAtMs?: number;
  /** PREVIEW UX-1：伺服器序號（入列後才有）；歷史分頁與已讀標記用。 */
  readonly sequence?: string;
};

/** 送出失敗的可呈現原因；`stage` 對應 multi-device-fanout.ts 的 SendStage。 */
export type SendFailure = { code: string; stage: "roster" | "seal" | "post"; attempts: number; subject?: "self" | "peer" | "room" | "cap"; timedOut?: boolean; singleDeviceScope?: boolean; waitingForHead?: boolean; recovery?: "terminal" | "review" | "order"; localOutcome?: "blocked_awaiting_acceptance" | "blocked_terminal_acceptance" };

export function describeHandshakeLocalOutcome(result: { outcome: "blocked_awaiting_acceptance" } | { outcome: "reply_buffer_overflow"; reason: "max_messages" | "max_bytes" | "ttl_expired" }): string {
  if (result.outcome === "blocked_awaiting_acceptance") return t("handshake.blockedAwaitingAcceptance");
  return t(result.reason === "max_messages" ? "handshake.replyBufferOverflowCount" : result.reason === "max_bytes" ? "handshake.replyBufferOverflowBytes" : "handshake.replyBufferOverflowTimeout");
}
export function describeHandshakeAcceptanceState(state: { kind: "terminal_failed"; errcode: string; requiresReset: boolean }): string {
  return t("handshake.terminal", { code: state.errcode });
}

/**
 * PREVIEW B-03b-2：把送出失敗轉成使用者可讀的文字（附錯誤碼），不只靠顏色或單一「傳送失敗」。
 * 傳輸中斷時伺服器是否已寫入未知，因此只說「無法確認」，不說「未送出」；其餘皆為明確未送出。
 * PREVIEW UX-1：送出期限（30 秒）到時結果同樣未知，另以逾時說明。
 */
export function describeSendFailure(failure: SendFailure): string {
  if (failure.waitingForHead) return t("chat.queueBlocked");
  if (failure.recovery === "terminal") return t("chat.sendTerminated");
  if (failure.recovery === "review") return t("chat.retryOriginal");
  if (failure.recovery === "order") return t("chat.chooseOrder");
  const { code, stage, attempts } = failure;
  if (failure.localOutcome) return t(failure.localOutcome === "blocked_awaiting_acceptance" ? "handshake.blockedAwaitingAcceptance" : "handshake.terminal", { code });
  if (failure.singleDeviceScope) return t("handshake.singleDevice", { code });
  if (failure.timedOut) return t("send.timeout", { code });
  if (failure.subject === "peer") return t("sendFailure.peer", { code });
  if (failure.subject === "room") return t("sendFailure.room", { code });
  if (code === "EC_ROSTER_ACCESS_DENIED") return t("sendFailure.capped", { code });
  if (code === "EC_DEVICE_REVOKED" || code === "EC_DEVICE_BINDING_INVALID") return t("sendFailure.revoked", { code });
  if (stage === "roster") return t("sendFailure.roster", { code });
  if (stage === "seal") return t("sendFailure.seal", { code });
  if (code === "EC_IDENTITY_UNAVAILABLE") return t("sendFailure.transport", { code });
  if (code === "EC_INVALID_REQUEST" && attempts >= 2) return t("sendFailure.churn", { code });
  return t("sendFailure.rejected", { code });
}

export type ChatState = {
  messages: ChatMessage[];
  offline: boolean;
  resumed: boolean;
};

/**
 * Authority error codes this client knows how to classify, with the retry
 * policy each one carries.
 *
 * - `EC_RATCHET_HEADER_INVALID` (architecture L8255): "Reject before any ratchet
 *   state mutation; do not attempt decryption or reset automatically."
 * - `EC_RATCHET_ALL_ZERO_DH` (L8257): "require authenticated reset."
 * - `EC_RATCHET_AEAD_AUTH_FAILED` (L8258): "Discard provisional state; do not
 *   delete skipped keys or advance counters."
 *   → all three are non-retryable from the timeline.
 * - `EC_WORKER_KEYREF_INVALIDATED` (L7577 §6): "fails closed with retryable".
 * - `EC_WORKER_QUEUE_SATURATED` (L7579 §8): rejected "with bounded retry
 *   metadata".
 *   → both retryable.
 *
 * Anything else is treated as non-retryable: the conservative choice, because a
 * failure this client cannot name is a failure it cannot prove is transient.
 */
const RETRYABLE_DECRYPTION_FAILURES: ReadonlySet<string> = new Set([
  "EC_WORKER_KEYREF_INVALIDATED",
  "EC_WORKER_QUEUE_SATURATED",
]);

/**
 * PREVIEW SKIP-1: architecture §7.5 also registers `RATCHET_OUT_OF_SYNC` (L8271,
 * "Double Ratchet state diverged → initiate ec.ratchet_reset") without the `EC_`
 * prefix. The Worker raises it when a gap exceeds max_skip or the per-DPS
 * skipped-key cache is full (L14171, L18606). It is kept verbatim and is not
 * retryable: the same envelope would be rejected again.
 */
const AUTHORITY_CODES_WITHOUT_PREFIX: ReadonlySet<string> = new Set(["RATCHET_OUT_OF_SYNC"]);

export type DecryptionFailure = { code: string; retry: "allowed" | "forbidden" };

/**
 * Turn a rejected Worker call into the `undecryptable` branch's payload.
 *
 * The Worker raises authority codes (`EC_...`) as the `Error` message. A
 * rejection that is not an authority code means the Worker channel itself
 * failed to deliver a verdict rather than the envelope being bad, which is the
 * documented meaning of the retryable `EC_WORKER_KEYREF_INVALIDATED`; the raw
 * message is deliberately not surfaced, so a transport string can never be
 * mistaken for message content.
 */
export function classifyDecryptionFailure(error: unknown): DecryptionFailure {
  const message = error instanceof Error ? error.message : String(error);
  const code = /^EC_[A-Z0-9_]+$/u.test(message) || AUTHORITY_CODES_WITHOUT_PREFIX.has(message) ? message : "EC_WORKER_KEYREF_INVALIDATED";
  return { code, retry: RETRYABLE_DECRYPTION_FAILURES.has(code) ? "allowed" : "forbidden" };
}

/** PREVIEW UX-1：時間與伺服器序號（可選；只在有值時寫入訊息，舊路徑的狀態物件不變）。 */
export type MessagePosition = { createdAtMs?: number; sequence?: string };

export type ChatAction =
  /** Local compose: we authored the plaintext, so the body starts `decrypted`. */
  | ({ type: "message-sending"; id: string; sender: Participant; plaintext: string; queued?: boolean } & MessagePosition)
  | ({ type: "message-sent"; id: string } & MessagePosition)
  | { type: "message-failed"; id: string; failure?: SendFailure }
  | { type: "message-cancelled"; id: string }
  /**
   * An envelope arrived and the Worker call has been dispatched. The timeline
   * gets a real row immediately, in `decrypting`, so a message in flight is
   * neither blank nor prematurely shown as plaintext.
   */
  | ({ type: "message-decrypting"; id: string; sender: Participant; ownAccount?: boolean } & MessagePosition)
  | ({ type: "message-decrypted"; id: string; sender: Participant; plaintext: string; ownAccount?: boolean } & MessagePosition)
  | ({
      type: "message-undecryptable";
      id: string;
      sender: Participant;
      code: string;
      retry: "allowed" | "forbidden";
      ownAccount?: boolean;
    } & MessagePosition)
  /** PREVIEW UX-1：較早的一頁歷史（已依序號遞增）插到時間軸最前面；已在時間軸上的識別碼略過。 */
  | { type: "history-prepend"; messages: ChatMessage[] }
  | { type: "offline" }
  | { type: "online" };

export const initialChatState: ChatState = {
  messages: [],
  offline: false,
  resumed: false,
};

function replace(
  state: ChatState,
  id: string,
  update: (message: ChatMessage) => ChatMessage,
): ChatState {
  return {
    ...state,
    messages: state.messages.map((message) => (message.id === id ? update(message) : message)),
  };
}

function positionOf(action: MessagePosition): MessagePosition {
  return {
    ...(typeof action.createdAtMs === "number" ? { createdAtMs: action.createdAtMs } : {}),
    ...(typeof action.sequence === "string" ? { sequence: action.sequence } : {}),
  };
}

/**
 * Set the body of an inbound message, inserting the row if this is the first
 * time we have seen the id. Insert-or-update keyed on the authority
 * `message_id` is what keeps an SSE replay from duplicating a row.
 */
function withInboundBody(
  state: ChatState,
  id: string,
  sender: Participant,
  body: MessageBody,
  ownAccount?: boolean,
  position: MessagePosition = {},
): ChatState {
  const existing = state.messages.some((message) => message.id === id);
  if (existing) return replace(state, id, (message) => ({ ...message, body, ...position }));
  const message: ChatMessage = {
    id,
    sender,
    authorship: "remote",
    body,
    delivery: "sent",
    source: "authority",
    ...(ownAccount ? { ownAccount: true } : {}),
    ...position,
  };
  return { ...state, messages: [...state.messages, message] };
}

export function chatReducer(state: ChatState, action: ChatAction): ChatState {
  switch (action.type) {
    case "message-sending": {
      const delivery = action.queued ? "offline-queued" : "sending";
      const existing = state.messages.some((message) => message.id === action.id);
      if (existing) return replace(state, action.id, ({ failure: _cleared, ...message }) => message.delivery === "sent" ? message : { ...message, delivery });
      const message: ChatMessage = {
        id: action.id,
        sender: action.sender,
        authorship: "local",
        body: { state: "decrypted", plaintext: action.plaintext },
        delivery,
        source: "authority",
        ...positionOf(action),
      };
      return { ...state, messages: [...state.messages, message] };
    }
    case "message-sent":
      return replace(state, action.id, ({ failure: _cleared, ...message }) => ({ ...message, delivery: "sent", ...positionOf(action) }));
    case "message-failed":
      return replace(state, action.id, (message) => message.delivery === "sent" ? message : ({ ...message, delivery: "failed", ...(action.failure ? { failure: action.failure } : {}) }));
    case "message-cancelled":
      return { ...state, messages: state.messages.filter(message => message.id !== action.id || message.delivery === "sent") };
    case "message-decrypting":
      return withInboundBody(state, action.id, action.sender, { state: "decrypting" }, action.ownAccount, positionOf(action));
    case "message-decrypted":
      return withInboundBody(state, action.id, action.sender, {
        state: "decrypted",
        plaintext: action.plaintext,
      }, action.ownAccount, positionOf(action));
    case "message-undecryptable":
      return withInboundBody(state, action.id, action.sender, {
        state: "undecryptable",
        code: action.code,
        retry: action.retry,
      }, action.ownAccount, positionOf(action));
    case "history-prepend": {
      const known = new Set(state.messages.map((message) => message.id));
      const older = action.messages.filter((message) => !known.has(message.id));
      return older.length === 0 ? state : { ...state, messages: [...older, ...state.messages] };
    }
    case "offline":
      return { ...state, offline: true, resumed: false };
    case "online":
      return { ...state, offline: false, resumed: true };
    default:
      return state;
  }
}
