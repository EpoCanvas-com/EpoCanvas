/**
 * 本設備 route 的 SSE 連線（ECCP §8.2 Exine SSE client contract）。PREVIEW UX-1 自 App.tsx ChatRoom 抽出，聊天室與列表背景收訊共用，
 * 行為與抽出前相同：fetch()+ReadableStream（EventSource 無法帶 Authorization，權杖不得進網址）、指數退避加抖動、30 秒心跳看門狗、
 * 游標過期（410／400）即丟棄重來、401／403 交呼叫端判定（登出或唯讀）、PREVIEW AUTHZ-1 終止幀不推進游標也不重連。
 * 只負責連線與事件；拉取、解密與畫面狀態由呼叫端處理。未簽發；無 secure 宣稱。
 */
import { SSE_HEARTBEAT_TIMEOUT_MS, backoffDelayMs, createSseParser, type SseEvent } from "./stream-reader";
import { STREAM_TERMINATED_EVENT, parseStreamTermination } from "./session-authority";

export type EnvelopeStreamHandlers = {
  getAccessToken: () => string;
  /** 連線成功（HTTP 200 且有本文）；`resumed` 表示先前曾離線。開啟串流本身就是同步點，呼叫端應立即拉取一次。 */
  onOpen: (resumed: boolean) => void;
  /** 一則帶 data 的推送事件（游標已更新）。 */
  onPush: (event: SseEvent) => void;
  /** 連線失敗或被關閉，將依退避重連。 */
  onOffline: () => void;
  /** 401／403：回傳 true 表示已處理（例如登出或撤銷），不再重連。 */
  onRefused: (code: string, status: number) => boolean;
  /** 伺服器重新授權失敗送出的終止幀（無游標、非信封）。 */
  onTerminated: (code: string) => void;
};

export type EnvelopeStream = {
  close(): void;
  /** 測試與診斷：模擬斷線（中止目前連線並依退避重連）。 */
  simulateDisconnect(): void;
  /** 立即重新連線（取消等待中的退避）；已關閉者無作用。 */
  reconnectNow(): void;
  readonly cursor: string | null;
  readonly offline: boolean;
  /** 目前退避的嘗試次數（0 起），供重連狀態顯示。 */
  readonly attempt: number;
};

export function openEnvelopeStream(routeToken: string, handlers: EnvelopeStreamHandlers, initialCursor: string | null = null): EnvelopeStream {
  let attempt = 0;
  let disposed = false;
  let offline = false;
  let generation = 0;
  let cursor = initialCursor;
  let controller = new AbortController();
  let reconnectTimer: number | null = null;
  let watchdogTimer: number | null = null;

  const clearWatchdog = () => {
    if (watchdogTimer !== null) window.clearTimeout(watchdogTimer);
    watchdogTimer = null;
  };
  const armWatchdog = (connection: AbortController) => {
    clearWatchdog();
    // §8.2: 30s without any frame → abort this connection (never its replacement) and reconnect.
    watchdogTimer = window.setTimeout(() => connection.abort(), SSE_HEARTBEAT_TIMEOUT_MS);
  };
  const markOffline = () => {
    offline = true;
    handlers.onOffline();
  };
  const scheduleReconnect = (delay: number) => {
    if (reconnectTimer !== null || disposed) return;
    reconnectTimer = window.setTimeout(() => {
      reconnectTimer = null;
      if (!disposed) void connect();
    }, delay);
  };

  const connect = async (): Promise<void> => {
    const connection = new AbortController();
    controller = connection;
    const current = generation;
    try {
      const query = cursor ? `?since=${encodeURIComponent(cursor)}` : "";
      const response = await fetch(`/api/linear-silo/v1/envelopes/${encodeURIComponent(routeToken)}/stream${query}`, {
        headers: { authorization: `Bearer ${handlers.getAccessToken()}`, accept: "text/event-stream" },
        signal: connection.signal,
      });
      if (response.status === 401 || response.status === 403) {
        const body = (await response.json().catch(() => ({}))) as { errcode?: string };
        if (handlers.onRefused(typeof body.errcode === "string" ? body.errcode : "EC_DEVICE_REVOKED", response.status)) return;
        throw new Error(`stream connect failed (${response.status})`);
      }
      if (response.status === 410 || response.status === 400) {
        // §8.2: expired/unknown cursor → discard it and resync from the server.
        cursor = null;
        throw new Error("stream cursor rejected");
      }
      if (!response.ok || !response.body) throw new Error(`stream connect failed (${response.status})`);
      attempt = 0;
      const resumed = offline;
      offline = false;
      armWatchdog(connection);
      handlers.onOpen(resumed);
      const parse = createSseParser({
        onFrame: () => armWatchdog(connection),
        onEvent: (event) => {
          if (event.event === STREAM_TERMINATED_EVENT) {
            const termination = parseStreamTermination(event.data);
            if (termination) handlers.onTerminated(termination.errcode);
            return;
          }
          if (event.id) cursor = event.id;
          handlers.onPush(event);
        },
      });
      const reader = response.body.pipeThrough(new TextDecoderStream()).getReader();
      for (;;) {
        const { done, value } = await reader.read();
        if (done) break;
        if (value) parse(value);
      }
      throw new Error("stream closed by server");
    } catch {
      // 已關閉，或已被 reconnectNow 以新連線取代：舊連線的失敗不再排程重連。
      if (disposed || current !== generation) return;
      markOffline();
      const delay = backoffDelayMs(attempt);
      attempt += 1;
      scheduleReconnect(delay);
    }
  };
  void connect();

  return {
    close() {
      disposed = true;
      controller.abort();
      if (reconnectTimer !== null) window.clearTimeout(reconnectTimer);
      reconnectTimer = null;
      clearWatchdog();
    },
    simulateDisconnect() {
      if (disposed) return;
      controller.abort();
      markOffline();
      scheduleReconnect(backoffDelayMs(0));
    },
    reconnectNow() {
      if (disposed || !offline) return;
      // 網路恢復或使用者要求：退避從頭計算（若這次立即重連仍失敗，下一次在 0.5 秒左右，而非離線期間累積的長延遲）。
      attempt = 0;
      generation += 1;
      if (reconnectTimer !== null) window.clearTimeout(reconnectTimer);
      reconnectTimer = null;
      controller.abort();
      void connect();
    },
    get cursor() { return cursor; },
    get offline() { return offline; },
    get attempt() { return attempt; },
  };
}
