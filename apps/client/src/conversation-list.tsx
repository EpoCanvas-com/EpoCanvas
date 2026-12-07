import { useCallback, useEffect, useRef, useState } from "react";
import type { AuthSession } from "./auth";
import { classifyAuthorityRefusal } from "./session-authority";
import { getVault, navigate } from "./vault";
import type { HandshakeEscrow } from "./multi-device-fanout";
import { formatListTime, previewText, sortByActivity } from "./chat-format";
import { t, useLocale } from "./i18n";
import { getRoomWatcher, useRoomWatcher, type RoomSummary } from "./room-watch";
import { endSessionForAuthority } from "./session-control";
import { WatcherConnectivityBanner, useOnline } from "./connectivity";
import { formatError } from "./error-catalog";

/** PREVIEW UX-1（U3）：失敗原因若是錯誤碼即以對映說明呈現；否則（HTTP 狀態等）照原文附上。 */
function failureDetail(cause: unknown, fallbackCode: string): string {
  const raw = cause instanceof Error ? cause.message : fallbackCode;
  return /^[A-Z][A-Z0-9_]+$/u.test(raw) ? formatError(raw) : raw;
}

export function formatSingleDeviceScopeFailure(_context: "create_room" | "send", code: string): string {
  return t("handshake.singleDevice", { code });
}
function roomFailure(cause: unknown, context: "error.createRoom" | "error.prepareHandshake", fallbackCode: string): string {
  if (cause instanceof Error && cause.message === "EC_DEVICE_BINDING_INVALID") {
    return __EXINE_FULL__ ? t("sendFailure.peer", { code: cause.message }) : formatSingleDeviceScopeFailure("create_room", cause.message);
  }
  return t(context, { detail: failureDetail(cause, fallbackCode) });
}

export type Conversation = {
  opaque_room_ref: string;
  room_reference: string;
  counterpart_account_id: string;
  counterpart_device_id: string | null;
  room_state: "active";
  membership_state: "joined";
  counterpart_membership_state: "joined";
  membership_epoch: number;
  created_at_ms: number;
};

type PendingRoom = HandshakeEscrow & { role: "creator" | "invitee"; redeemed: boolean };
type RoomStatus = { created: boolean; active: boolean; roomId: string | null; roomReference?: string | null; pending?: PendingRoom[] };
type ListResponse = { rooms: Conversation[] };

/**
 * PREVIEW UX-1 U1：已登入時的對話列：最後訊息預覽（只用 Worker 本機歷史）、時間、未讀數，依最近活動排序。
 * 預覽元素標 data-sensitive 與 message-body，截圖一律遮蔽。testid 仍只有 conversation- 前綴一個（既有規格以此計數）。
 */
function SessionConversationRows({ rooms, session, onOpen }: { rooms: Conversation[]; session: AuthSession; onOpen: (room: Conversation) => void }) {
  const watcher = useRoomWatcher();
  const locale = useLocale();
  const now = Date.now();
  const rows = sortByActivity(rooms.map((room) => {
    const summary: RoomSummary | undefined = watcher.summaryFor(room.room_reference);
    return { key: room.room_reference, room, summary, activityMs: summary?.last?.createdAtMs ?? room.created_at_ms };
  }));
  return (
    <section className="conversation-list" aria-label={t("list.ariaList")}>
      <p className="section-kicker">{t("list.kicker", { count: rooms.length })}</p>
      {rows.map(({ room, summary, activityMs }) => {
        const last = summary?.last ?? null;
        const unread = summary?.unread ?? 0;
        const own = last !== null && (last.direction === "out" || last.senderAccountId === session.accountId);
        return (
          <button className="conversation-item" type="button" key={room.room_reference} onClick={() => onOpen(room)} data-testid={`conversation-${room.opaque_room_ref}`}>
            <span className="conversation-copy">
              <strong>{room.counterpart_account_id}</strong>
              <span className="room-preview message-body" data-sensitive="message">{last ? previewText(last.plaintext, own, locale) : t("list.noMessages")}</span>
            </span>
            <span className="conversation-side">
              <time className="room-time" dateTime={new Date(activityMs).toISOString()}>{formatListTime(activityMs, now, locale)}</time>
              {unread > 0 && <span className="unread-badge" role="note" aria-label={t("list.unread", { count: unread })}>{unread > 99 ? "99+" : unread}</span>}
              <span className="conversation-state">
                <span className="state-dot" aria-hidden="true" />
                <span>{t("list.active")}</span>
              </span>
            </span>
          </button>
        );
      })}
    </section>
  );
}

/**
 * PREVIEW N-01b：登入後的 P-03。建房者建立房間並取得邀請字串（不透明 si1 token）自行轉交；受邀者貼上字串兌換，
 * 等建房者 Worker 準備 X3DH initial 後由自己的 Worker 簽 accept 八欄送出（F02）。握手與簽章都在 Worker 內完成。
 */
function SessionConversationList({ user, session, rooms, loading, error, reload, pending, onOpen }: {
  user: string; session: AuthSession; rooms: Conversation[]; loading: boolean; error: string | null; reload: () => Promise<void>; pending: PendingRoom[]; onOpen: (room: Conversation) => void;
}) {
  const vault = getVault();
  const online = useOnline();
  const [counterpartAccountId, setCounterpartAccountId] = useState("");
  const [counterpartDevice, setCounterpartDevice] = useState("");
  const [trustedKey, setTrustedKey] = useState("");
  const [showIdentity, setShowIdentity] = useState(false);
  const [inviteToken, setInviteToken] = useState<string | null>(null);
  const [inviteInput, setInviteInput] = useState("");
  const [progress, setProgress] = useState<string | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);
  const [actionPending, setActionPending] = useState(false);
  const [copyState, setCopyState] = useState<"copied" | "failed" | null>(null);
  const preparing = useRef(new Set<string>());
  const accepting = useRef<AbortController | null>(null);

  /** PREVIEW UX-1：邀請字串一鍵複製（剪貼簿 API；不可用時請使用者手動選取）。 */
  const copyInvite = async () => {
    if (!inviteToken) return;
    try {
      await navigator.clipboard.writeText(inviteToken);
      setCopyState("copied");
    } catch {
      setCopyState("failed");
    }
  };

  const runAccept = useCallback(async (start: { inviteToken?: string; roomReference?: string }) => {
    if (accepting.current) return;
    const controller = new AbortController();
    accepting.current = controller;
    setActionError(null);
    setProgress(t("list.redeeming"));
    try {
      await vault.acceptInvite(session, start, controller.signal, () => setProgress(t("list.redeemedWaiting")));
      setProgress(null);
      setInviteInput("");
      await reload();
    } catch (acceptError) {
      setProgress(null);
      if (!controller.signal.aborted) setActionError(t("error.acceptInvite", { detail: failureDetail(acceptError, "EC_SOVEREIGN_ACCEPTANCE_INVALID") }));
    } finally {
      if (accepting.current === controller) accepting.current = null;
    }
  }, [reload, session, vault]);

  useEffect(() => () => accepting.current?.abort(), []);

  // 建房者：受邀設備兌換後，自動在 Worker 內準備握手；受邀者：重新整理後續接已兌換的邀請。
  useEffect(() => {
    for (const entry of pending) {
      if (entry.role === "creator" && entry.state === "accepted_pending" && !preparing.current.has(entry.room_reference)) {
        preparing.current.add(entry.room_reference);
        void vault.resumeRoomHandshake(session, entry)
          // PREVIEW UX-1：開場訊息由列表頁送出（不經聊天室），送出後重算該房間摘要，建房者的預覽才會更新。
          .then(async () => { await reload(); getRoomWatcher().refresh(entry.room_reference); })
          .catch((prepareError: unknown) => {
            preparing.current.delete(entry.room_reference);
            setActionError(roomFailure(prepareError, "error.prepareHandshake", "EC_X3DH_METADATA_MISMATCH"));
          });
      }
      if (entry.role === "invitee" && entry.state === "prepared" && entry.redeemed && !accepting.current) void runAccept({ roomReference: entry.room_reference });
    }
  }, [pending, runAccept, session, vault, reload]);

  const createRoom = async (event: React.FormEvent) => {
    event.preventDefault();
    if (counterpartAccountId.trim().length === 0) { setActionError(t("list.counterpartRequired")); return; }
    setActionPending(true);
    setActionError(null);
    try {
      const response = await fetch("/api/room/create", {
        method: "POST",
        headers: { "content-type": "application/json", authorization: `Bearer ${session.accessToken}` },
        body: JSON.stringify({ user, account_id: session.accountId, device_id: session.deviceId, counterpart_account_id: counterpartAccountId.trim(),
          counterpart_device_id: counterpartDevice.trim(), counterpart_identity_key: trustedKey.trim() }),
      });
      const body = (await response.json().catch(() => ({}))) as { invite_token?: unknown; errcode?: unknown; room_reference: string; opaque_room_ref: string };
      if (!response.ok || typeof body.invite_token !== "string") throw new Error(typeof body.errcode === "string" ? body.errcode : String(response.status));
      await vault.prepareRoomHandshake(session, { roomReference: body.room_reference, opaqueRoomRef: body.opaque_room_ref, counterpartAccountId: counterpartAccountId.trim() }, counterpartDevice.trim(), trustedKey.trim());
      setCounterpartDevice("");
      setTrustedKey("");
      if (body.invite_token.includes("#") || !vault.identityPublicKey) throw new Error("EC_DEVICE_BINDING_INVALID");
      const contact = [body.room_reference, session.accountId, session.deviceId, vault.identityPublicKey];
      setInviteToken(body.invite_token + "#contact=" + encodeURIComponent(JSON.stringify(contact)));
      setCopyState(null);
      setCounterpartAccountId("");
      await reload();
    } catch (createError) {
      setActionError(roomFailure(createError, "error.createRoom", "EC_INVALID_REQUEST"));
    } finally {
      setActionPending(false);
    }
  };

  const creatorPending = pending.filter((entry) => entry.role === "creator");
  return (
    <main className="app-shell list-shell">
      <header className="list-header">
        <div>
          <p className="eyebrow">EXINE · P-03</p>
          <h1>{t("list.title")}</h1>
          <p className="room-meta">{t("list.meta", { user })}</p>
          {vault.fingerprint && <p className="room-meta">{t("common.fingerprint")} <code data-testid="device-fingerprint">{vault.fingerprint}</code></p>}
        </div>
        <span className="room-chip" role="note" aria-label={t("list.pagePurpose")}>{t("list.homeChip")}</span>
        <button type="button" className="secondary-action" onClick={() => navigate("/settings")}>{t("list.settings")}</button>
        <button type="button" className="secondary-action" onClick={() => navigate("/settings/devices")}>{t("list.devices")}</button>
      </header>
      {loading && <p className="status-line" role="status" aria-live="polite">{t("list.loading")}</p>}
      {loading && <div className="list-skeleton" aria-hidden="true"><span /><span /><span /></div>}
      <WatcherConnectivityBanner />
      {error && <p className="error-banner" role="alert">{error}</p>}
      {actionError && <p className="error-banner" role="alert">{actionError}</p>}
      {progress && <p className="status-line" role="status" aria-live="polite" data-testid="accept-progress">{progress}</p>}
      {rooms.length > 0 && <SessionConversationRows rooms={rooms} session={session} onOpen={onOpen} />}
      {!loading && rooms.length === 0 && <section className="empty-list" aria-label={t("list.emptyLabel")}><h2>{t("list.emptyTitle")}</h2><p>{online ? t("list.emptyHint") : t("list.offlineEmpty")}</p></section>}
      <section className="empty-list" aria-label={t("list.createSection")}>
        <h2>{t("list.createTitle")}</h2>
        <button type="button" className="secondary-action" id="show-device-identity" aria-controls="local-device-identity" aria-expanded={showIdentity} onClick={() => setShowIdentity(!showIdentity)}>{t("list.shareIdentity")}</button>
        <dl id="local-device-identity" hidden={!showIdentity}>
          <dt>{t("list.ownDevice")}</dt><dd data-testid="own-device-id">{session.deviceId}</dd>
          <dt>{t("list.ownIdentity")}</dt><dd data-testid="own-identity-key">{vault.identityPublicKey}</dd>
        </dl>
        {creatorPending.length > 0 && <p data-testid="creator-pending">{t("list.creatorPending")}</p>}
        <form className="room-create-form" onSubmit={(event) => void createRoom(event)}>
          <label htmlFor="counterpart-account-input">{t("list.counterpartLabel")}</label>
          <input id="counterpart-account-input" value={counterpartAccountId} onChange={(event) => setCounterpartAccountId(event.target.value)} autoComplete="off" placeholder={t("list.counterpartPlaceholder")} />
          <label htmlFor="counterpart-device-input">{t("list.peerDevice")}</label>
          <input id="counterpart-device-input" required autoComplete="off" value={counterpartDevice} onChange={(event) => setCounterpartDevice(event.target.value)} />
          <label htmlFor="counterpart-identity-input">{t("list.peerIdentity")}</label>
          <input id="counterpart-identity-input" required autoComplete="off" value={trustedKey} onChange={(event) => setTrustedKey(event.target.value)} />
          <button type="submit" className="primary-action" disabled={actionPending}>{actionPending ? t("common.processing") : t("list.createRoom")}</button>
        </form>
        {inviteToken && <>
          <label htmlFor="invite-string">{t("list.inviteLabel")}</label>
          <textarea id="invite-string" data-testid="invite-string" readOnly value={inviteToken} rows={3} />
          <button type="button" className="secondary-action invite-copy" onClick={() => void copyInvite()}>{t("invite.copy")}</button>
          {copyState && <p className="room-meta" role="status">{copyState === "copied" ? t("invite.copied") : t("invite.copyFailed")}</p>}
        </>}
      </section>
      <section className="empty-list" aria-label={t("list.acceptSection")}>
        <h2>{t("list.acceptSection")}</h2>
        <form className="room-create-form" onSubmit={(event) => { event.preventDefault(); if (inviteInput.trim()) void runAccept({ inviteToken: inviteInput.trim() }); }}>
          <label htmlFor="invite-token-input">{t("list.inviteInputLabel")}</label>
          <input id="invite-token-input" value={inviteInput} onChange={(event) => setInviteInput(event.target.value)} autoComplete="off" placeholder={t("list.inviteInputPlaceholder")} />
          <button type="submit" className="primary-action" disabled={Boolean(progress)}>{t("list.redeem")}</button>
        </form>
      </section>
    </main>
  );
}

export function ConversationList({ user, session }: { user: string; session?: AuthSession }) {
  const [rooms, setRooms] = useState<Conversation[]>([]);
  const [roomStatus, setRoomStatus] = useState<RoomStatus>({ created: false, active: false, roomId: null });
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [actionPending, setActionPending] = useState(false);
  const [counterpartAccountId, setCounterpartAccountId] = useState("");
  const [revokedCode, setRevokedCode] = useState<string | null>(null);

  const load = useCallback(async () => {
    let reached = false;
    try {
      const headers = session ? { authorization: `Bearer ${session.accessToken}` } : undefined;
      const [roomsResponse, statusResponse] = await Promise.all([
        fetch(`/api/rooms?user=${encodeURIComponent(user)}`, { headers }),
        fetch(`/api/room?user=${encodeURIComponent(user)}`, { headers }),
      ]);
      reached = true;
      if (!roomsResponse.ok) {
        // PREVIEW DEVICE-ADD-1：被撤銷的設備在列表頁也要明示並停止輪詢，不顯示成讀取失敗。
        const refused = (await roomsResponse.json().catch(() => ({}))) as { errcode?: unknown };
        if (session && typeof refused.errcode === "string" && classifyAuthorityRefusal(refused.errcode) === "revoked") { setRevokedCode(refused.errcode); return; }
        // PREVIEW UX-1（U2）：工作階段失效（權杖過期、無效、全域登出、閒置）→ 回登入並明示原因；本機加密資料保留並維持鎖定。
        if (session && typeof refused.errcode === "string" && classifyAuthorityRefusal(refused.errcode) === "signed_out") { endSessionForAuthority(refused.errcode); return; }
        throw new Error(t("list.loadFailed", { status: roomsResponse.status }));
      }
      if (!statusResponse.ok) throw new Error(t("list.statusFailed", { status: statusResponse.status }));
      const list = (await roomsResponse.json()) as ListResponse;
      const status = (await statusResponse.json()) as RoomStatus;
      setRooms(list.rooms);
      setRoomStatus(status);
      setError(null);
      // PREVIEW UX-1：已登入時對每個房間背景收訊（預覽、未讀、通知）。
      if (session) getRoomWatcher().start(session, list.rooms);
    } catch (loadError) {
      // PREVIEW UX-1（U3／U5）：網路層失敗（fetch 被拒）不顯示瀏覽器的原始英文錯誤字串；離線時由連線橫幅說明，線上卻連不上時顯示本地化的讀取失敗；
      // 保留上次的列表。取得回應之後才發生的錯誤照常顯示，不當成網路失敗吞掉。
      if (!reached) { setError(navigator.onLine ? t("list.loadFailedGeneric") : null); return; }
      setError(loadError instanceof Error ? loadError.message : t("list.loadFailedGeneric"));
    } finally {
      setLoading(false);
    }
  }, [session, user]);

  useEffect(() => {
    if (revokedCode) return;
    let cancelled = false;
    void load();
    const timer = window.setInterval(() => {
      if (!cancelled) void load();
    }, 700);
    return () => {
      cancelled = true;
      window.clearInterval(timer);
    };
  }, [load, revokedCode]);

  useEffect(() => {
    const focusKey = `exine:p03-focus:${user}`;
    const restoreFocus = () => {
      const opaqueRoomRef = window.sessionStorage.getItem(focusKey);
      if (!opaqueRoomRef) return;
      const target = [...document.querySelectorAll("button")]
        .find((button) => button.getAttribute("data-testid") === `conversation-${opaqueRoomRef}`);
      if (!target) return;
      target.focus();
      window.sessionStorage.removeItem(focusKey);
    };
    restoreFocus();
    window.addEventListener("pageshow", restoreFocus);
    return () => window.removeEventListener("pageshow", restoreFocus);
  }, [rooms, user]);

  const startConversation = async () => {
    setActionPending(true);
    setError(null);
    try {
      const creating = session ? !roomStatus.created : user === "alice";
      if (session && creating && counterpartAccountId.trim().length === 0) {
        throw new Error(t("list.counterpartRequired"));
      }
      const endpoint = creating ? "/api/room/create" : "/api/room/accept";
      const response = await fetch(endpoint, {
        method: "POST",
        headers: { "content-type": "application/json", ...(session ? { authorization: `Bearer ${session.accessToken}` } : {}) },
        body: JSON.stringify({
          user,
          account_id: session?.accountId,
          device_id: session?.deviceId,
          counterpart_account_id: creating ? counterpartAccountId.trim() : undefined,
          room_reference: roomStatus.roomReference,
        }),
      });
      if (!response.ok) throw new Error(t(creating ? "list.fixtureCreateFailed" : "list.fixtureJoinFailed", { status: response.status }));
      setCounterpartAccountId("");
      await load();
    } catch (actionError) {
      setError(actionError instanceof Error ? actionError.message : t("list.fixtureStartGeneric"));
    } finally {
      setActionPending(false);
    }
  };

  const openConversation = (room: Conversation) => {
    window.sessionStorage.setItem(`exine:p03-origin:${user}`, window.location.href);
    window.sessionStorage.setItem(`exine:p03-focus:${user}`, room.opaque_room_ref);
    const query = `room_reference=${encodeURIComponent(room.room_reference)}`;
    // PREVIEW N-01b：站內導覽，保留已解鎖的同一個 Worker 與 P-03 已準備的握手。
    if (session) navigate(`/chat?${query}`);
    else window.location.assign(`/chat?user=${encodeURIComponent(user)}&${query}`);
  };

  if (revokedCode) {
    return <main className="app-shell list-shell"><p className="device-notice notice-revoked" role="alert" data-testid="device-revoked-notice">{t("list.revoked", { code: revokedCode })}</p></main>;
  }
  if (session) {
    return <SessionConversationList user={user} session={session} rooms={rooms} loading={loading} error={error} reload={load} pending={roomStatus.pending ?? []} onOpen={openConversation} />;
  }

  return (
    <main className="app-shell list-shell">
      <header className="list-header">
        <div>
          <p className="eyebrow">EXINE · P-03</p>
          <h1>{t("list.title")}</h1>
          <p className="room-meta">{t("list.meta", { user: user === "alice" ? "Alice" : user === "bob" ? "Bob" : user })}</p>
        </div>
        <span className="room-chip" role="note" aria-label={t("list.pagePurpose")}>{t("list.homeChip")}</span>
      </header>
      {loading && <p className="status-line" role="status" aria-live="polite">{t("list.loading")}</p>}
      {error && <p className="error-banner" role="alert">{error}</p>}
      {!loading && !error && rooms.length > 0 && (
        <section className="conversation-list" aria-label={t("list.ariaList")}>
          <p className="section-kicker">{t("list.kicker", { count: rooms.length })}</p>
          {rooms.map((room) => (
            <button
              className="conversation-item"
              type="button"
              key={room.room_reference}
              onClick={() => openConversation(room)}
              data-testid={`conversation-${room.opaque_room_ref}`}
            >
              <span className="conversation-copy">
                <strong>{room.counterpart_account_id}</strong>
                <span>{room.counterpart_device_id ? t("list.deviceLine", { device: room.counterpart_device_id }) : t("list.devicePending")}</span>
              </span>
              <span className="conversation-state">
                <span className="state-dot" aria-hidden="true" />
                <span>{t("list.active")}</span>
              </span>
            </button>
          ))}
        </section>
      )}
      {!loading && !error && rooms.length === 0 && (
        <section className="empty-list" aria-label={t("list.emptyLabel")}>
          <h2>{t("list.emptyTitle")}</h2>
          <p>
            {roomStatus.created && !roomStatus.active && ((session && user !== "alice") || (!session && user !== "alice"))
              ? t("list.fixtureEmptyJoin")
              : roomStatus.created && !roomStatus.active
                ? t("list.fixtureEmptyWaiting")
                : t("list.fixtureEmptyStart")}
          </p>
          {session && !roomStatus.created && (
            <form className="room-create-form" onSubmit={(event) => { event.preventDefault(); void startConversation(); }}>
              <label htmlFor="counterpart-account-input">{t("list.counterpartLabel")}</label>
              <input
                id="counterpart-account-input"
                value={counterpartAccountId}
                onChange={(event) => setCounterpartAccountId(event.target.value)}
                autoComplete="off"
                required
                placeholder={t("list.counterpartPlaceholder")}
              />
              <button type="submit" className="primary-action" disabled={actionPending}>
                {actionPending ? t("common.processing") : t("list.createRoom")}
              </button>
            </form>
          )}
          {((!session && (!roomStatus.created || (user !== "alice" && !roomStatus.active))) || (session && roomStatus.created && !roomStatus.active)) ? (
            <button type="button" className="primary-action" onClick={() => void startConversation()} disabled={actionPending}>
              {actionPending ? t("common.processing") : session ? t("list.acceptInvite") : user === "alice" ? t("list.startNew") : t("list.joinPending")}
            </button>
          ) : null}
        </section>
      )}
    </main>
  );
}
