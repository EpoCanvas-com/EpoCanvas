/**
 * PREVIEW UX-1（ALPHA-1-UX-1-20261107）U4：介面字串集中管理。繁體中文為預設，English 為第二語言。
 * 字典在 locales/；en 以型別強制與 zh-Hant 同一組鍵（缺鍵即 tsc 失敗）。語言偏好存 localStorage（非敏感），切換即更新 <html lang>。
 * 架構要求逐字顯示的協議識別碼、錯誤碼、雜湊與時間戳不翻譯。未簽發；無 secure 宣稱。
 */
import { useSyncExternalStore } from "react";
import { en } from "./locales/en";
import { zhHant } from "./locales/zh-Hant";

export type Locale = "zh-Hant" | "en";
export type MessageKey = keyof typeof zhHant;
export const LOCALES: readonly Locale[] = ["zh-Hant", "en"];

const dictionaries: Record<Locale, Record<MessageKey, string>> = { "zh-Hant": zhHant, en };
const STORAGE_KEY = "exine:locale";
const listeners = new Set<() => void>();
let current: Locale = readStoredLocale();

function readStoredLocale(): Locale {
  try {
    return globalThis.localStorage?.getItem(STORAGE_KEY) === "en" ? "en" : "zh-Hant";
  } catch {
    return "zh-Hant";
  }
}

export function getLocale(): Locale {
  return current;
}

export function setLocale(locale: Locale): void {
  if (!LOCALES.includes(locale)) return;
  current = locale;
  try { globalThis.localStorage?.setItem(STORAGE_KEY, locale); } catch { /* 私密模式等無法寫入時只影響本次頁面。 */ }
  applyDocumentLanguage();
  for (const listener of listeners) listener();
}

/** 把目前語言寫到 <html lang>（啟動與切換時呼叫）。 */
export function applyDocumentLanguage(): void {
  if (typeof document !== "undefined") document.querySelector("html")?.setAttribute("lang", current);
}

export function subscribeLocale(listener: () => void): () => void {
  listeners.add(listener);
  return () => { listeners.delete(listener); };
}

/** 依鍵取字串；{name} 以參數替換。缺參數時保留原占位，不吞掉。 */
export function t(key: MessageKey, params?: Record<string, string | number>, locale: Locale = current): string {
  const template = dictionaries[locale][key] ?? dictionaries["zh-Hant"][key];
  if (!params) return template;
  return template.replace(/\{(\w+)\}/gu, (match, name: string) => (name in params ? String(params[name]) : match));
}

/** Intl 使用的語言標籤（繁中以 zh-TW 格式化日期與時間）。 */
export function intlLocale(locale: Locale = current): string {
  return locale === "en" ? "en" : "zh-TW";
}

/** React：語言切換時重新渲染。 */
export function useLocale(): Locale {
  return useSyncExternalStore(subscribeLocale, getLocale, getLocale);
}

export function messagesFor(locale: Locale): Readonly<Record<MessageKey, string>> {
  return dictionaries[locale];
}
