/**
 * PREVIEW UX-1（ALPHA-1-UX-1-20261107）U3：離線橫幅與自動重連狀態（列表與設定頁；聊天室由狀態列呈現）。
 * 離線＝瀏覽器回報 navigator.onLine=false；重連中＝線上但背景收訊的串流仍在退避等待。皆提供「立即重新連線」（取消退避等待）。
 * 只描述連線事實，不宣稱同步完成（Baseline §5.3：reconnected 只證明 transport 恢復）。未簽發；無 secure 宣稱。
 */
import { useSyncExternalStore } from "react";
import { t } from "./i18n";
import { applyUpdate, useUpdateState } from "./pwa";
import { useRoomWatcher } from "./room-watch";
import { getVault } from "./vault";

function subscribeOnline(listener: () => void): () => void {
  window.addEventListener("online", listener);
  window.addEventListener("offline", listener);
  return () => {
    window.removeEventListener("online", listener);
    window.removeEventListener("offline", listener);
  };
}

export function useOnline(): boolean {
  return useSyncExternalStore(subscribeOnline, () => navigator.onLine, () => true);
}

export function ConnectivityBanner({ online, reconnecting, attempt, onReconnect }: { online: boolean; reconnecting: boolean; attempt: number; onReconnect?: () => void }) {
  if (online && !reconnecting) return null;
  return (
    <div className="status-line status-offline connectivity-banner" role="status" data-testid="connectivity-banner">
      <p>{online ? t("connectivity.reconnecting", { attempt }) : t("connectivity.offline")}</p>
      {onReconnect && <button type="button" className="secondary-action" onClick={onReconnect}>{t("connectivity.reconnectNow")}</button>}
    </div>
  );
}

/** 以背景收訊（RoomWatcher）的串流狀態呈現。 */
export function WatcherConnectivityBanner() {
  const online = useOnline();
  const watcher = useRoomWatcher();
  return <ConnectivityBanner online={online} reconnecting={watcher.offline} attempt={watcher.reconnectAttempt} onReconnect={() => watcher.reconnectNow()} />;
}

/**
 * PREVIEW UX-1（U5）：沒有自己的連線狀態的畫面（登入、註冊、解鎖、恢復、設備管理）在離線時顯示的提示。
 * 已解鎖的列表與設定頁有 WatcherConnectivityBanner、聊天室有狀態列，這裡不重複顯示。
 */
export function RootOfflineNotice({ path }: { path: string }) {
  const online = useOnline();
  const vault = getVault();
  const vaultState = useSyncExternalStore((listener) => vault.subscribe(listener), () => vault.state, () => vault.state);
  const ownBanner = path === "/chat" || (vaultState === "ready" && (path === "/" || path === "/settings"));
  if (online || ownBanner) return null;
  return <ConnectivityBanner online={false} reconnecting={false} attempt={0} />;
}

/** PREVIEW UX-1（U5）：新版已安裝、等待套用時的提示。 */
export function UpdateBanner() {
  const update = useUpdateState();
  if (update !== "available") return null;
  return (
    <div className="status-line update-banner" role="status" data-testid="update-banner">
      <p>{t("update.available")}</p>
      <button type="button" className="secondary-action" onClick={applyUpdate}>{t("update.reload")}</button>
    </div>
  );
}
