/**
 * PREVIEW UX-1（ALPHA-1-UX-1-20261107）U4：主題（跟隨系統／淺色／深色）。偏好存 localStorage（非敏感）；手動選擇時在 <html>
 * 設 data-theme 覆寫 prefers-color-scheme，跟隨系統時移除。token 值不變（styles.css 以同一組深色值覆寫）。未簽發；無 secure 宣稱。
 */
import { useSyncExternalStore } from "react";

export type ThemePreference = "system" | "light" | "dark";
const STORAGE_KEY = "exine:theme";
const listeners = new Set<() => void>();
let current: ThemePreference = readStoredTheme();

function readStoredTheme(): ThemePreference {
  try {
    const stored = globalThis.localStorage?.getItem(STORAGE_KEY);
    return stored === "light" || stored === "dark" ? stored : "system";
  } catch {
    return "system";
  }
}

export function getTheme(): ThemePreference {
  return current;
}

/** 把偏好套到 <html>（啟動與切換時呼叫）。 */
export function applyTheme(): void {
  if (typeof document === "undefined") return;
  const root = document.querySelector("html");
  if (!root) return;
  if (current === "system") root.removeAttribute("data-theme");
  else root.setAttribute("data-theme", current);
}

export function setTheme(preference: ThemePreference): void {
  current = preference;
  try {
    if (preference === "system") globalThis.localStorage?.removeItem(STORAGE_KEY);
    else globalThis.localStorage?.setItem(STORAGE_KEY, preference);
  } catch { /* 無法寫入時只影響本次頁面。 */ }
  applyTheme();
  for (const listener of listeners) listener();
}

function subscribe(listener: () => void): () => void {
  listeners.add(listener);
  return () => { listeners.delete(listener); };
}

export function useTheme(): ThemePreference {
  return useSyncExternalStore(subscribe, getTheme, getTheme);
}
