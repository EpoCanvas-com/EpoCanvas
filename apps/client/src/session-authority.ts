/**
 * PREVIEW AUTHZ-1（ALPHA-1-AUTHZ-1-20261107）：伺服器即時授權拒絕的客戶端分類與 SSE 終止幀。
 *
 * - 工作階段失效（logout_all、帳號終止、token_version 推進、JWT 失效或到期、閒置逾期）：§4.3.3 L4946-L4952 要求丟棄權杖、
 *   轉為登出狀態並重新走完整登入；本機加密資料保留且維持鎖定（重新登入後仍須解鎖）。
 * - 設備撤銷／解除綁定：§9.1 L8552-L8556 唯讀模式，維持既有撤銷提示，不轉為登出。
 * - 長連線中途失效時，伺服器送出 `event: ec.stream.terminated`（PREVIEW 讀法，無 id、不推進游標）後關閉。
 * 未簽發；無 secure 宣稱。
 */

export const STREAM_TERMINATED_EVENT = "ec.stream.terminated";
export const SIGNED_OUT_NOTICE_KEY = "exine:signed-out-notice";

export type AuthorityOutcome = "signed_out" | "revoked";

const SIGNED_OUT_CODES = new Set([
  "EC_TOKEN_OBSOLETE",
  "EC_ACCOUNT_STATE_INVALID",
  "EC_TOKEN_VERSION_INVALID",
  "EC_ACCESS_TOKEN_INVALID",
  "EC_TOKEN_INVALID",
  "EC_DEVICE_IDLE_EXPIRED",
]);
const REVOKED_CODES = new Set(["EC_DEVICE_REVOKED", "EC_DEVICE_BINDING_INVALID"]);
const EC_CODE = /^EC_[A-Z0-9_]+$/u;

export function classifyAuthorityRefusal(code: string, subject: "self" | "peer" | "room" | "cap" = "self"): AuthorityOutcome | null {
  if (subject !== "self") return null;
  if (SIGNED_OUT_CODES.has(code)) return "signed_out";
  if (REVOKED_CODES.has(code)) return "revoked";
  return null;
}

export type StreamTermination = { errcode: string; reauthentication?: string };

export function parseStreamTermination(data: string): StreamTermination | null {
  let body: unknown;
  try {
    body = JSON.parse(data);
  } catch {
    return null;
  }
  if (body === null || typeof body !== "object" || Array.isArray(body)) return null;
  const { errcode, reauthentication } = body as { errcode?: unknown; reauthentication?: unknown };
  if (typeof errcode !== "string" || !EC_CODE.test(errcode)) return null;
  return typeof reauthentication === "string" ? { errcode, reauthentication } : { errcode };
}

/** 登出原因只存 EC 碼（不存任何權杖或訊息），供登入畫面一次性顯示。 */
export function rememberSignedOutNotice(code: string): void {
  if (EC_CODE.test(code)) window.sessionStorage.setItem(SIGNED_OUT_NOTICE_KEY, code);
}

/** 只讀不清（供元件初始化時無副作用地讀取；React StrictMode 會重複呼叫初始化函式）。 */
export function peekSignedOutNotice(): string | null {
  const code = window.sessionStorage.getItem(SIGNED_OUT_NOTICE_KEY);
  return code !== null && EC_CODE.test(code) ? code : null;
}

export function takeSignedOutNotice(): string | null {
  const code = peekSignedOutNotice();
  window.sessionStorage.removeItem(SIGNED_OUT_NOTICE_KEY);
  return code;
}
