/**
 * PREVIEW UX-1（ALPHA-1-UX-1-20261107）U1：聊天介面的純邏輯（字數與大小、按鍵、日期分組、時間、列表預覽、分頁標題、排序）。
 * 上限依 §23 L17049-L17055：每則載荷 standard 64 KB、elevated 32 KB（超過即 413 EC_PAYLOAD_TOO_LARGE）。客戶端不知道伺服器姿態，
 * 取兩者較小值並扣除 X3DH initial 容器開銷，以 30,000 個 UTF-8 位元組為送出上限（明文不加填充，密文長度＝明文位元組數）。
 * 時間只供顯示（Baseline §6.8）。未簽發；無 secure 宣稱。
 */
import { intlLocale, t, type Locale } from "./i18n";

export const MAX_MESSAGE_BYTES = 30_000;
const NEAR_LIMIT_BYTES = MAX_MESSAGE_BYTES * 0.8;
/** 一次自 Worker 取回並渲染的歷史則數。 */
export const HISTORY_PAGE_SIZE = 30;
export const PREVIEW_MAX_CHARS = 80;

const encoder = new TextEncoder();
const clockFormatters = new Map<Locale, Intl.DateTimeFormat>();

export type DraftState = "empty" | "ok" | "near" | "over";
export type DraftMeasure = { chars: number; bytes: number; state: DraftState };

/** 以實際會送出的內容（去頭尾空白）計算字數（Unicode 純量值）與 UTF-8 位元組。 */
export function measureDraft(text: string): DraftMeasure {
  const sent = text.trim();
  const chars = Array.from(sent).length;
  const bytes = encoder.encode(sent).length;
  const state: DraftState = chars === 0 ? "empty" : bytes > MAX_MESSAGE_BYTES ? "over" : bytes >= NEAR_LIMIT_BYTES ? "near" : "ok";
  return { chars, bytes, state };
}

/** 以 1,000 位元組為 1 KB、保留一位小數，供提示文字使用。 */
export function kilobytes(bytes: number): string {
  return (bytes / 1000).toFixed(1);
}

export type ComposerKey = { key: string; shiftKey: boolean; altKey: boolean; ctrlKey: boolean; metaKey: boolean; isComposing: boolean; keyCode: number };

/** Enter（含 Ctrl／Cmd+Enter）送出；Shift／Alt+Enter 交給瀏覽器換行；輸入法選字中（isComposing 或 keyCode 229）一律不送出。 */
export function composerKeyAction(event: ComposerKey): "send" | "default" {
  if (event.key !== "Enter" || event.isComposing || event.keyCode === 229) return "default";
  if (event.shiftKey || event.altKey) return "default";
  return "send";
}

function startOfLocalDay(ms: number): number {
  const date = new Date(ms);
  return new Date(date.getFullYear(), date.getMonth(), date.getDate()).getTime();
}

export function localDayKey(ms: number): string {
  const date = new Date(ms);
  return `${date.getFullYear()}-${String(date.getMonth() + 1).padStart(2, "0")}-${String(date.getDate()).padStart(2, "0")}`;
}

export type TimelineItem<T> = { kind: "day"; key: string; atMs: number } | { kind: "message"; message: T };

/** 依本機日期插入分隔；沒有時間的訊息（尚未取得伺服器時間）接在目前這一組之後，不另起分隔。 */
export function withDaySeparators<T extends { createdAtMs?: number }>(messages: readonly T[]): TimelineItem<T>[] {
  const items: TimelineItem<T>[] = [];
  let currentKey: string | null = null;
  for (const message of messages) {
    if (typeof message.createdAtMs === "number") {
      const key = localDayKey(message.createdAtMs);
      if (key !== currentKey) {
        items.push({ kind: "day", key, atMs: message.createdAtMs });
        currentKey = key;
      }
    }
    items.push({ kind: "message", message });
  }
  return items;
}

/** 以本機日曆日判定（不以 24 小時差判定，避開日光節約時間）；未來時間（時鐘偏差）歸為 earlier，顯示完整日期。 */
function relativeDay(ms: number, nowMs: number): "today" | "yesterday" | "earlier" {
  const now = new Date(startOfLocalDay(nowMs));
  const today = now.getTime();
  const tomorrow = new Date(now.getFullYear(), now.getMonth(), now.getDate() + 1).getTime();
  const yesterday = new Date(now.getFullYear(), now.getMonth(), now.getDate() - 1).getTime();
  if (ms >= today && ms < tomorrow) return "today";
  if (ms >= yesterday && ms < today) return "yesterday";
  return "earlier";
}

export function dayLabel(ms: number, nowMs: number, locale: Locale): string {
  const relative = relativeDay(ms, nowMs);
  if (relative === "today") return t("time.today", undefined, locale);
  if (relative === "yesterday") return t("time.yesterday", undefined, locale);
  return new Intl.DateTimeFormat(intlLocale(locale), { dateStyle: "full" }).format(ms);
}

export function formatClock(ms: number, locale: Locale): string {
  let formatter = clockFormatters.get(locale);
  if (!formatter) {
    formatter = new Intl.DateTimeFormat(intlLocale(locale), { hour: "2-digit", minute: "2-digit", hourCycle: "h23", timeZone: "UTC" });
    clockFormatters.set(locale, formatter);
  }
  // Read the local clock on each call; the cached formatter only localizes its digits and layout.
  const local = new Date(ms);
  return formatter.format((local.getHours() * 60 + local.getMinutes()) * 60_000);
}

/** 列表時間：今天顯示時分、昨天顯示「昨天」、同年顯示月日、其餘顯示年月日。 */
export function formatListTime(ms: number, nowMs: number, locale: Locale): string {
  const relative = relativeDay(ms, nowMs);
  if (relative === "today") return formatClock(ms, locale);
  if (relative === "yesterday") return t("time.yesterday", undefined, locale);
  const sameYear = new Date(ms).getFullYear() === new Date(nowMs).getFullYear();
  const options: Intl.DateTimeFormatOptions = sameYear
    ? { month: locale === "en" ? "short" : "long", day: "numeric" }
    : { year: "numeric", month: "numeric", day: "numeric" };
  return new Intl.DateTimeFormat(intlLocale(locale), options).format(ms);
}

/** 列表預覽：空白與換行收成一個空格，超過 80 字截斷；自己（或自己的其他設備）送出的加前綴。只用本機已解密內容。 */
export function previewText(text: string, own: boolean, locale: Locale): string {
  const collapsed = text.replace(/\s+/gu, " ").trim();
  const characters = Array.from(collapsed);
  const clipped = characters.length > PREVIEW_MAX_CHARS ? `${characters.slice(0, PREVIEW_MAX_CHARS).join("")}…` : collapsed;
  return own ? `${t("list.ownPrefix", undefined, locale)}${clipped}` : clipped;
}

export function titleWithUnread(base: string, unread: number): string {
  if (unread <= 0) return base;
  return `(${unread > 99 ? "99+" : unread}) ${base}`;
}

export function sortByActivity<T extends { activityMs: number; key: string }>(items: readonly T[]): T[] {
  return [...items].sort((left, right) => right.activityMs - left.activityMs || (left.key < right.key ? -1 : left.key > right.key ? 1 : 0));
}
