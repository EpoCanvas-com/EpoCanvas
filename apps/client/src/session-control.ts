/**
 * PREVIEW UX-1（ALPHA-1-UX-1-20261107）U2：結束工作階段的單一處理點（聊天室、列表、背景收訊、設定頁、解鎖畫面共用）。
 * - 伺服器判定工作階段失效（logout_all、閒置、權杖到期或無效，§4.3.3 L4946-L4952）：endSessionForAuthority。
 * - 使用者自行登出（此設備／所有設備）：endSessionByUser。
 * 兩者都停止所有收訊、關閉 Worker（記憶體中的金鑰與解鎖狀態丟棄）、丟棄權杖、清空草稿，回到登入並明示原因；
 * 不刪除 IndexedDB，本機加密資料保留並維持鎖定（重新登入後須重新解鎖）。未簽發；無 secure 宣稱。
 */
import { clearSession } from "./auth";
import { clearDrafts } from "./drafts";
import { getRoomWatcher } from "./room-watch";
import { rememberSignedOutNotice } from "./session-authority";
import { getVault, navigate } from "./vault";

export type LogoutKind = "local" | "all";
const LOGOUT_NOTICE_KEY = "exine:logout-notice";

function teardown(): void {
  getRoomWatcher().stop();
  getVault().signOut();
  clearSession();
  clearDrafts();
}

export function endSessionForAuthority(code: string): void {
  teardown();
  rememberSignedOutNotice(code);
  navigate("/auth/login", { replace: true });
}

/** 使用者登出。伺服器沒有單一設備登出端點：「此設備」只移除本機權杖（到期前在伺服器端仍有效，畫面如實說明）。 */
export function endSessionByUser(kind: LogoutKind): void {
  teardown();
  try { window.sessionStorage.setItem(LOGOUT_NOTICE_KEY, kind); } catch { /* 只影響提示。 */ }
  navigate("/auth/login", { replace: true });
}

/** 登入畫面一次性提示：只讀不清（StrictMode 會重複呼叫初始化函式），掛載後再 take。 */
export function peekLogoutNotice(): LogoutKind | null {
  const kind = window.sessionStorage.getItem(LOGOUT_NOTICE_KEY);
  return kind === "local" || kind === "all" ? kind : null;
}

export function takeLogoutNotice(): void {
  window.sessionStorage.removeItem(LOGOUT_NOTICE_KEY);
}
