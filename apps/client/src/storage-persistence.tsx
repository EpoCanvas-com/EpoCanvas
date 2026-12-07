import { useEffect, useState } from "react";
import { t } from "./i18n";

// ── PREVIEW — ALPHA-1-RECOVERY-1-20261107（R4）：持久儲存請求與警示 ───────────────────────────────────────────────
// 啟動時向瀏覽器請求 navigator.storage.persist()；未取得（或瀏覽器不支援）時，本機加密資料可能在空間不足或清除網站資料時
// 被刪除，介面以文字警示並提示匯出加密備份。只讀取瀏覽器回報，不推測。未簽發；無 secure 宣稱。
let request: Promise<boolean> | null = null;

export function requestPersistentStorage(): Promise<boolean> {
  request ??= (async () => {
    try {
      const storage = globalThis.navigator?.storage;
      if (!storage?.persist) return false;
      return (await storage.persisted?.()) === true || await storage.persist();
    } catch {
      return false;
    }
  })();
  return request;
}

export function StoragePersistenceNotice() {
  const [persisted, setPersisted] = useState<boolean | null>(null);
  useEffect(() => {
    let active = true;
    void requestPersistentStorage().then((granted) => { if (active) setPersisted(granted); });
    return () => { active = false; };
  }, []);
  if (persisted !== false) return null;
  return <p className="device-notice storage-notice" role="note" data-testid="storage-persistence-warning">
    {t("storage.notPersistedNotice")}
  </p>;
}
