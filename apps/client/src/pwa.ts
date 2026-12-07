/**
 * PREVIEW UX-1（ALPHA-1-UX-1-20261107）U5：service worker 註冊與更新流程。
 * - 啟動時註冊 /sw.js（scope "/"）；只在安全情境（https 或 localhost／127.0.0.1）且瀏覽器支援時。
 * - 新版：瀏覽器在導覽或檢查更新時發現新的 sw.js，安裝完成後進入 waiting；畫面提示「有新版本」，使用者按下才送 SKIP_WAITING，
 *   新版接手（controllerchange）後重新載入。重新載入會關閉加密 Worker，需再次輸入解鎖口令；本機加密資料不受影響。
 * - 首次安裝的 clients.claim 也會觸發 controllerchange；只有使用者要求更新時才重新載入。未簽發；無 secure 宣稱。
 */
import { useSyncExternalStore } from "react";

export type UpdateState = "idle" | "checking" | "current" | "available" | "unavailable";

let registration: ServiceWorkerRegistration | null = null;
let state: UpdateState = "idle";
let reloadRequested = false;
const listeners = new Set<() => void>();

function set(next: UpdateState): void {
  if (state === next) return;
  state = next;
  for (const listener of listeners) listener();
}

function markWaiting(reg: ServiceWorkerRegistration): void {
  if (reg.waiting && navigator.serviceWorker.controller) set("available");
}

function watch(reg: ServiceWorkerRegistration): void {
  reg.addEventListener("updatefound", () => {
    const installing = reg.installing;
    installing?.addEventListener("statechange", () => {
      if (installing.state === "installed") markWaiting(reg);
      if (installing.state === "redundant" && state === "checking") set("current");
    });
  });
}

export function registerServiceWorker(): void {
  if (typeof navigator === "undefined" || !("serviceWorker" in navigator) || !window.isSecureContext) return;
  navigator.serviceWorker.addEventListener("controllerchange", () => { if (reloadRequested) window.location.reload(); });
  navigator.serviceWorker.addEventListener("message", event => {
    if (event.source === navigator.serviceWorker.controller && event.data?.type === "TARGET_CHANGED") window.location.reload();
  });
  void navigator.serviceWorker.register("/sw.js", { scope: "/" }).then((reg) => {
    registration = reg;
    watch(reg);
    markWaiting(reg);
  }).catch(() => set("unavailable"));
  document.addEventListener("visibilitychange", () => {
    if (document.visibilityState === "visible") void registration?.update().catch(() => undefined);
  });
}

/** 使用者在設定按「檢查更新」：要求瀏覽器立即比對 sw.js；有新版時安裝完成即轉為 available。 */
export async function checkForUpdate(): Promise<void> {
  const reg = registration;
  if (!reg) { set("unavailable"); return; }
  if (reg.waiting) { markWaiting(reg); return; }
  set("checking");
  try {
    await reg.update();
  } catch {
    set("unavailable");
    return;
  }
  if (reg.waiting) markWaiting(reg);
  else if (!reg.installing) set("current");
}

/** 套用新版：通知等待中的新 service worker 接手，接手後重新載入。 */
export function applyUpdate(): void {
  const waiting = registration?.waiting;
  if (!waiting) return;
  reloadRequested = true;
  waiting.postMessage({ type: "SKIP_WAITING" });
}

function subscribe(listener: () => void): () => void {
  listeners.add(listener);
  return () => { listeners.delete(listener); };
}

export function useUpdateState(): UpdateState {
  return useSyncExternalStore(subscribe, () => state, () => state);
}
