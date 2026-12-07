/**
 * PREVIEW UX-1（ALPHA-1-UX-1-20261107）U1：分頁開著時的新訊息系統通知（Notification API；不是 Web Push，分頁關閉即不再通知）。
 * Baseline §6.9、§7.4：通知內容固定，不含寄件者、房間或訊息內容。只有使用者在設定中啟用、且瀏覽器已授權，並且分頁不在前景時才顯示。
 * window.__exineNotifications 只記錄已顯示通知的標題與本文（固定字串），供驗收讀取。未簽發；無 secure 宣稱。
 */
import { t } from "./i18n";

const PREFERENCE_KEY = "exine:notify-system";

export type NotificationPermissionState = "unsupported" | "default" | "granted" | "denied";

export function notificationPermission(): NotificationPermissionState {
  if (typeof Notification === "undefined") return "unsupported";
  return Notification.permission;
}

export function systemNotificationsEnabled(): boolean {
  try { return window.localStorage.getItem(PREFERENCE_KEY) === "on"; } catch { return false; }
}

/** 啟用時向瀏覽器請求授權（必須由使用者動作觸發）；回傳啟用後的實際狀態。 */
export async function setSystemNotifications(enabled: boolean): Promise<boolean> {
  if (!enabled) {
    try { window.localStorage.removeItem(PREFERENCE_KEY); } catch { /* 無法寫入時維持關閉。 */ }
    return false;
  }
  if (typeof Notification === "undefined") return false;
  const permission = Notification.permission === "default" ? await Notification.requestPermission() : Notification.permission;
  if (permission !== "granted") return false;
  try { window.localStorage.setItem(PREFERENCE_KEY, "on"); } catch { return false; }
  return true;
}

export function notifyIncoming(): void {
  if (!systemNotificationsEnabled() || notificationPermission() !== "granted") return;
  if (document.visibilityState === "visible" && document.hasFocus()) return;
  const title = t("notify.title");
  const body = t("notify.body");
  try {
    new Notification(title, { body, tag: "exine-new-message" });
  } catch {
    return;
  }
  const log = window as Window & { __exineNotifications?: Array<{ title: string; body: string }> };
  (log.__exineNotifications ??= []).push({ title, body });
}
