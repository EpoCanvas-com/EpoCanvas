/**
 * PREVIEW UX-1（ALPHA-1-UX-1-20261107）U2：此瀏覽器最近一次成功匯出加密備份的時間（只記時間，不含任何備份內容或口令）。
 * 以帳號＋設備分開存放於 localStorage；清除網站資料時與本機加密資料一併消失。設定頁據此顯示備份狀態。
 */
type Ids = { accountId: string; deviceId: string };

const keyOf = (ids: Ids) => `exine:backup-exported:${ids.accountId}:${ids.deviceId}`;

export function recordBackupExport(ids: Ids, atMs: number): void {
  try { window.localStorage.setItem(keyOf(ids), String(atMs)); } catch { /* 只影響狀態顯示。 */ }
}

export function lastBackupExport(ids: Ids): number | null {
  try {
    const value = Number(window.localStorage.getItem(keyOf(ids)));
    return Number.isSafeInteger(value) && value > 0 ? value : null;
  } catch {
    return null;
  }
}
