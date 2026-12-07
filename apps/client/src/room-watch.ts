/**
 * PREVIEW UX-1（ALPHA-1-UX-1-20261107）U1：列表背景收訊與未讀摘要（RoomWatcher）。
 *
 * - 已解鎖且已登入時，對每個房間開啟本設備 route 的 SSE（openEnvelopeStream，與聊天室同一套 §8.2 規則），每次推送與每 45 秒
 *   安全網經「同一個」MultiDeviceMessenger 拉取：Worker 解密、落 DSK 封裝歷史並 ACK。主執行緒只拿到摘要（最新一則與未讀數）。
 * - 進入某房間時聊天室先 suspend() 該房間：關閉其串流並等待進行中的拉取結束，之後由聊天室獨占收訊；離開時 resume()。
 *   同一 messenger 的拉取由其內部佇列串行化，因此即使交接時重疊也不會重複解密。
 * - 摘要只由 Worker 本機歷史產生（history-summary），不向伺服器取明文；未讀依已讀標記（read-state.ts）計算。
 * - 工作階段失效 → 與聊天室同一處理（session-control.ts）；設備撤銷 → 停止全部串流不再重連；Vault 非 READY（登出、
 *   Worker 遺失、鎖定）→ 全部停止並清空草稿。不寫 __exineDeliveryStats（那是聊天室的驗收計數，不得被背景拉取提前滿足）。
 * 未簽發；無 secure 宣稱。
 */
import { useSyncExternalStore } from "react";
import type { AuthSession } from "./auth";
import type { Conversation } from "./conversation-list";
import { clearDrafts } from "./drafts";
import { openEnvelopeStream, type EnvelopeStream } from "./envelope-stream";
import { MessengerError, type HistoryView, type MultiDeviceMessenger } from "./multi-device-fanout";
import { notifyIncoming } from "./notify";
import { readMarker, subscribeReadMarkers } from "./read-state";
import { classifyAuthorityRefusal } from "./session-authority";
import { endSessionForAuthority } from "./session-control";
import { getVault } from "./vault";

export type RoomSummary = {
  roomReference: string;
  opaqueRoomRef: string;
  counterpartAccountId: string;
  createdAtMs: number;
  last: HistoryView | null;
  unread: number;
};

const SAFETY_NET_POLL_MS = 45_000;
const START_RETRY_MS = 15_000;

type Channel = {
  room: Conversation;
  messenger: MultiDeviceMessenger | null;
  stream: EnvelopeStream | null;
  cursor: string | null;
  poll: number | null;
  retry: number | null;
  pulling: Promise<void> | null;
  draining?: Promise<void>;
  drainRetry?: number;
  pullAgain: boolean;
  suspended: boolean;
  starting: boolean;
  summaryTicket: number;
};

const scopeOf = (session: AuthSession) => ({ accountId: session.accountId, deviceId: session.deviceId });

export class RoomWatcher {
  private session: AuthSession | null = null;
  private readonly channels = new Map<string, Channel>();
  private readonly summaries = new Map<string, RoomSummary>();
  private readonly suspended = new Set<string>();
  private readonly listeners = new Set<() => void>();
  private generation = 0;
  private revoked = false;
  private version = 0;
  private subscribed = false;
  private roomsFetch: Promise<void> | null = null;

  readonly subscribe = (listener: () => void): (() => void) => {
    this.listeners.add(listener);
    return () => { this.listeners.delete(listener); };
  };

  readonly getSnapshot = (): number => this.version;

  private emit(): void {
    this.version += 1;
    for (const listener of this.listeners) listener();
  }

  summaryFor(roomReference: string): RoomSummary | undefined {
    return this.summaries.get(roomReference);
  }

  totalUnread(excludeRoomReference: string | null = null): number {
    let total = 0;
    for (const summary of this.summaries.values()) if (summary.roomReference !== excludeRoomReference) total += summary.unread;
    return total;
  }

  /** 任一房間的串流正在重連（離線）。 */
  get offline(): boolean {
    for (const channel of this.channels.values()) if (channel.stream?.offline) return true;
    return false;
  }

  /** 重連中串流的最大自動重試次數（離線橫幅顯示用）。 */
  get reconnectAttempt(): number {
    let attempt = 0;
    for (const channel of this.channels.values()) if (channel.stream?.offline) attempt = Math.max(attempt, channel.stream.attempt);
    return attempt;
  }

  /** 對話列表每次讀到房間清單時呼叫；只對新出現的房間建立連線，消失的房間關閉。 */
  start(session: AuthSession, rooms: readonly Conversation[]): void {
    if (getVault().state !== "ready" || this.revoked) return;
    if (this.session && (this.session.accountId !== session.accountId || this.session.deviceId !== session.deviceId)) this.stop();
    this.ensureSubscriptions();
    this.session = session;
    let changed = false;
    const wanted = new Set(rooms.map((room) => room.room_reference));
    for (const room of rooms) {
      const existing = this.channels.get(room.room_reference);
      if (existing) { existing.room = room; continue; }
      const channel: Channel = { room, messenger: null, stream: null, cursor: null, poll: null, retry: null, pulling: null, pullAgain: false, suspended: this.suspended.has(room.room_reference), starting: false, summaryTicket: 0 };
      this.channels.set(room.room_reference, channel);
      this.summaries.set(room.room_reference, { roomReference: room.room_reference, opaqueRoomRef: room.opaque_room_ref, counterpartAccountId: room.counterpart_account_id, createdAtMs: room.created_at_ms, last: null, unread: 0 });
      changed = true;
      if (!channel.suspended) void this.startChannel(channel, this.generation);
    }
    for (const [roomReference, channel] of this.channels) {
      if (wanted.has(roomReference)) continue;
      this.closeChannel(channel);
      this.channels.delete(roomReference);
      this.summaries.delete(roomReference);
      changed = true;
    }
    if (changed) this.emit();
  }

  /** 聊天室直接開啟（未經列表）時，取一次房間清單以便監看其他房間。 */
  async ensureRooms(session: AuthSession): Promise<void> {
    if (this.channels.size > 0 || this.roomsFetch) return this.roomsFetch ?? undefined;
    this.roomsFetch = (async () => {
      try {
        const response = await fetch(`/api/rooms?user=${encodeURIComponent(session.accountId)}`, { headers: { authorization: `Bearer ${session.accessToken}` } });
        if (!response.ok) return;
        const body = (await response.json().catch(() => ({}))) as { rooms?: unknown };
        if (Array.isArray(body.rooms)) this.start(session, body.rooms as Conversation[]);
      } catch {
        // 離線：之後回到列表時再建立。
      } finally {
        this.roomsFetch = null;
      }
    })();
    return this.roomsFetch;
  }

  /** 聊天室接手：關閉該房間的串流並等待進行中的拉取結束。 */
  async suspend(roomReference: string): Promise<void> {
    this.suspended.add(roomReference);
    const channel = this.channels.get(roomReference);
    if (!channel) return;
    channel.suspended = true;
    this.closeStream(channel);
    if (channel.retry !== null) window.clearTimeout(channel.retry);
    channel.retry = null;
    await channel.pulling?.catch(() => undefined);
    await channel.draining;
  }

  /** 聊天室離開：恢復該房間的背景收訊。 */
  resume(roomReference: string): void {
    this.suspended.delete(roomReference);
    const channel = this.channels.get(roomReference);
    if (!channel || !this.session || this.revoked) return;
    channel.suspended = false;
    void this.refreshSummary(roomReference);
    if (channel.stream) return;
    if (channel.messenger) this.openChannelStream(channel, this.generation);
    else void this.startChannel(channel, this.generation);
  }

  /** 聊天室收到訊息或標記已讀後，重算該房間摘要；首次可交出聊天室使用中的 messenger。 */
  refresh(roomReference: string, messenger?: MultiDeviceMessenger): void {
    const channel = this.channels.get(roomReference);
    if (!channel) return;
    if (!channel.messenger && messenger) channel.messenger = messenger;
    void this.refreshSummary(roomReference);
  }

  /** 使用者按「立即重新連線」：取消退避等待。 */
  reconnectNow(): void {
    for (const channel of this.channels.values()) channel.stream?.reconnectNow();
  }

  stop(): void {
    this.generation += 1;
    for (const channel of this.channels.values()) this.closeChannel(channel);
    const hadState = this.channels.size > 0 || this.summaries.size > 0 || this.session !== null;
    this.channels.clear();
    this.summaries.clear();
    this.session = null;
    this.revoked = false;
    clearDrafts();
    if (hadState) this.emit();
  }

  private ensureSubscriptions(): void {
    if (this.subscribed) return;
    this.subscribed = true;
    const vault = getVault();
    vault.subscribe(() => { if (vault.state !== "ready" && this.session) this.stop(); });
    subscribeReadMarkers((roomReference) => { void this.refreshSummary(roomReference); });
    // PREVIEW UX-1（U3）：瀏覽器回報離線即中止串流並轉離線（不等 30 秒心跳）；恢復連線即重連（不等退避），隨後拉取補齊。
    window.addEventListener("offline", () => {
      for (const channel of this.channels.values()) channel.stream?.simulateDisconnect();
      this.emit();
    });
    window.addEventListener("online", () => {
      this.reconnectNow();
      this.emit();
    });
  }

  private async startChannel(channel: Channel, generation: number): Promise<void> {
    if (channel.starting || channel.stream || !this.session) return;
    channel.starting = true;
    const session = this.session;
    const roomReference = channel.room.room_reference;
    try {
      const vault = getVault();
      if (!channel.messenger) {
        const routeToken = await vault.routeToken(session, roomReference);
        if (generation !== this.generation) return;
        channel.messenger = vault.messengerFor(session, { roomReference, opaqueRoomRef: channel.room.opaque_room_ref, counterpartAccountId: channel.room.counterpart_account_id }, routeToken);
      }
      await this.refreshSummary(roomReference);
      if (generation !== this.generation || channel.suspended || channel.stream) return;
      this.openChannelStream(channel, generation);
    } catch (error) {
      if (error instanceof MessengerError && this.refused(error.code, error.status)) return;
      if (generation === this.generation && !channel.suspended && channel.retry === null) {
        channel.retry = window.setTimeout(() => { channel.retry = null; void this.startChannel(channel, generation); }, START_RETRY_MS);
      }
    } finally {
      channel.starting = false;
    }
  }

  private openChannelStream(channel: Channel, generation: number): void {
    const messenger = channel.messenger;
    if (!messenger || channel.stream || generation !== this.generation) return;
    channel.stream = openEnvelopeStream(messenger.routeToken, {
      getAccessToken: () => this.session?.accessToken ?? "",
      onOpen: () => {
        this.emit();
        void this.pull(channel, generation);
        this.startDrain(channel, messenger, generation);
      },
      onPush: (event) => { messenger.enqueueStreamEvent(event.data); void this.pull(channel, generation); },
      onOffline: () => this.emit(),
      onRefused: (code, status) => this.refused(code, status),
      onTerminated: (code) => { this.refused(code, 0); },
    }, channel.cursor);
    channel.poll = window.setInterval(() => {
      void this.pull(channel, generation);
      this.startDrain(channel, messenger, generation);
    }, SAFETY_NET_POLL_MS);
  }

  private startDrain(channel: Channel, messenger: MultiDeviceMessenger, generation: number): void {
    if (messenger.sendBusy || channel.draining || channel.suspended || generation !== this.generation) return;
    channel.draining = this.sendQueued(channel, messenger, generation).finally(() => {
      channel.draining = undefined;
      if (!channel.suspended && generation === this.generation && navigator.onLine && messenger.queueHead && !messenger.queueHead.paused) {
        window.clearTimeout(channel.drainRetry);
        channel.drainRetry = window.setTimeout(() => this.startDrain(channel, messenger, generation), 3000);
      }
    });
  }

  private async sendQueued(channel: Channel, messenger: MultiDeviceMessenger, generation: number): Promise<void> {
    const active = () => generation === this.generation && channel.messenger === messenger && !channel.suspended && navigator.onLine;
    let next: string | undefined;
    try {
      while (active()) {
        const result = await messenger.deliverOutgoing(next, true, active);
        if (!active() || result.state !== "sent") return;
        await this.refreshSummary(channel.room.room_reference);
        next = messenger.queueHead?.messageId;
        if (!next) return;
      }
    } catch (error) {
      if (active() && error instanceof MessengerError && error.subject === "self") this.refused(error.code, error.status);
    }
  }

  private async pull(channel: Channel, generation: number): Promise<void> {
    if (generation !== this.generation || channel.suspended || !channel.messenger) return;
    if (channel.pulling) { channel.pullAgain = true; return; }
    const roomReference = channel.room.room_reference;
    channel.pulling = (async () => {
      do {
        channel.pullAgain = false;
        try {
          const inbox = await channel.messenger!.fetchInbox();
          if (generation !== this.generation) return;
          if (inbox.messages.length > 0 || inbox.failures.length > 0) await this.refreshSummary(roomReference);
          if (inbox.messages.some((message) => message.senderAccountId !== this.session?.accountId)) notifyIncoming();
        } catch (error) {
          if (error instanceof MessengerError && this.refused(error.code, error.status)) return;
          // 暫時性錯誤（離線、Worker 忙）：等下一次推送或安全網輪詢。
        }
      } while (channel.pullAgain && !channel.suspended && generation === this.generation);
    })().finally(() => { channel.pulling = null; });
    await channel.pulling;
  }

  private async refreshSummary(roomReference: string): Promise<void> {
    const channel = this.channels.get(roomReference);
    const session = this.session;
    if (!channel?.messenger || !session) return;
    const ticket = ++channel.summaryTicket;
    try {
      const marker = readMarker(scopeOf(session), roomReference);
      const summary = await channel.messenger.historySummary(marker ?? undefined);
      if (ticket !== channel.summaryTicket || this.channels.get(roomReference) !== channel) return;
      this.summaries.set(roomReference, { roomReference, opaqueRoomRef: channel.room.opaque_room_ref, counterpartAccountId: channel.room.counterpart_account_id, createdAtMs: channel.room.created_at_ms, last: summary.last, unread: summary.unread });
      this.emit();
    } catch {
      // Worker 暫時不可用：保留上次摘要。
    }
  }

  /** 伺服器即時授權拒絕：工作階段失效 → 結束工作階段；撤銷（或其他 401）→ 停止全部串流不再重連。回傳是否已處理。 */
  private refused(code: string, status: number): boolean {
    const outcome = classifyAuthorityRefusal(code);
    if (outcome === "signed_out") {
      if (this.session) endSessionForAuthority(code);
      return true;
    }
    if (outcome === "revoked" || status === 401) {
      this.revoked = true;
      for (const channel of this.channels.values()) this.closeChannel(channel);
      this.emit();
      return true;
    }
    return false;
  }

  private closeStream(channel: Channel): void {
    window.clearTimeout(channel.drainRetry);
    if (channel.stream) channel.cursor = channel.stream.cursor;
    channel.stream?.close();
    channel.stream = null;
    if (channel.poll !== null) window.clearInterval(channel.poll);
    channel.poll = null;
  }

  private closeChannel(channel: Channel): void {
    this.closeStream(channel);
    if (channel.retry !== null) window.clearTimeout(channel.retry);
    channel.retry = null;
    channel.suspended = true;
  }
}

let current: RoomWatcher | null = null;
export function getRoomWatcher(): RoomWatcher {
  current ??= new RoomWatcher();
  return current;
}

/** React：摘要或連線狀態改變時重新渲染。 */
export function useRoomWatcher(): RoomWatcher {
  const watcher = getRoomWatcher();
  useSyncExternalStore(watcher.subscribe, watcher.getSnapshot, watcher.getSnapshot);
  return watcher;
}
