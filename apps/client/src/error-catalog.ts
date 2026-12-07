/**
 * PREVIEW UX-1（ALPHA-1-UX-1-20261107）U3：錯誤碼 → 使用者訊息與可採取的動作。
 * - crypto-runtime：ECCP §7.5（L8243-L8299）55 列逐列對映，清單順序與規格表一致（測試在執行時解析規格原文比對）。
 * - service：服務端錯誤碼的客戶端本地說明；依 L8313-L8319 範圍條款，不宣稱由 §7.5 定義。
 * - unsupported：未來保留碼（L8301-L8312，MUST NOT expose either UI path）與任何未知碼——只說「無法辨識」並保留碼，不自動重試。
 * 文字集中在 locales/errors-*.ts。未簽發；無 secure 宣稱。
 */
import { getLocale, type Locale } from "./i18n";
import { errorsEn } from "./locales/errors-en";
import { errorsZhHant } from "./locales/errors-zh-Hant";

export type ErrorScope = "crypto-runtime" | "service" | "unsupported";
export type ErrorSurface = { code: string; scope: ErrorScope; message: string; action: string };

type CryptoRuntimeCode = keyof typeof errorsZhHant.cryptoRuntime;
type ServiceCode = keyof typeof errorsZhHant.service;

/** §7.5 表格的 55 個碼，依規格列序。 */
export const CRYPTO_RUNTIME_CODES = Object.keys(errorsZhHant.cryptoRuntime) as readonly CryptoRuntimeCode[];
/** §7.5 之後的未來保留碼（不屬 v7.4.0 §7.5；不得露出其 UI 路徑）。 */
export const FUTURE_RESERVED_CODES: readonly string[] = ["EC_SHBF_QUOTA_EXCEEDED", "EC_SHBF_RETRIEVAL_UNAVAILABLE"];
export const SERVICE_CODES = Object.keys(errorsZhHant.service) as readonly ServiceCode[];

const tables = { "zh-Hant": errorsZhHant, en: errorsEn } as const;

export function describeError(code: string, locale: Locale = getLocale()): ErrorSurface {
  const table = tables[locale];
  if (!FUTURE_RESERVED_CODES.includes(code)) {
    if (Object.hasOwn(table.cryptoRuntime, code)) {
      const [message, action] = table.cryptoRuntime[code as CryptoRuntimeCode];
      return { code, scope: "crypto-runtime", message, action };
    }
    if (Object.hasOwn(table.service, code)) {
      const [message, action] = table.service[code as ServiceCode];
      return { code, scope: "service", message, action };
    }
  }
  const [message, action] = table.unsupported;
  return { code, scope: "unsupported", message: message.replace("{code}", code), action };
}

/** 一句完整說明：訊息（碼）動作。未知碼的訊息本身已含碼，不重複。 */
export function formatError(code: string, locale: Locale = getLocale()): string {
  const surface = describeError(code, locale);
  if (surface.scope === "unsupported") return locale === "en" ? `${surface.message} ${surface.action}` : `${surface.message}${surface.action}`;
  return locale === "en" ? `${surface.message} (${code}) ${surface.action}` : `${surface.message}（${code}）${surface.action}`;
}
