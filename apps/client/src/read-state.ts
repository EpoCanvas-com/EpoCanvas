/**
 * PREVIEW UX-1（ALPHA-1-UX-1-20261107）U1：各房間已讀標記＝已在畫面上讀過的最大伺服器序號。
 * 只存房間參考與序號（公開中繼資料，不含任何訊息內容），以帳號＋設備分開存放於 localStorage；只前進不倒退（以數值比較）。
 * 未讀數由 Worker 依此標記計算（history-summary）。未簽發；無 secure 宣稱。
 */
export type ReadScope = { accountId: string; deviceId: string };

const SEQUENCE = /^(0|[1-9][0-9]*)$/u;
const listeners = new Set<(roomReference: string) => void>();

const storageKey = (scope: ReadScope) => `exine:read-markers:${scope.accountId}:${scope.deviceId}`;

function load(scope: ReadScope): Record<string, string> {
  try {
    const parsed = JSON.parse(window.localStorage.getItem(storageKey(scope)) ?? "{}") as unknown;
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return {};
    return Object.fromEntries(Object.entries(parsed as Record<string, unknown>).filter((entry): entry is [string, string] => typeof entry[1] === "string" && SEQUENCE.test(entry[1])));
  } catch {
    return {};
  }
}

export function readMarker(scope: ReadScope, roomReference: string): string | null {
  return load(scope)[roomReference] ?? null;
}

/** 標記前進才寫入並通知；回傳是否前進。 */
export function markRead(scope: ReadScope, roomReference: string, sequence: string): boolean {
  if (!SEQUENCE.test(sequence)) return false;
  const markers = load(scope);
  const previous = markers[roomReference];
  if (previous !== undefined && BigInt(previous) >= BigInt(sequence)) return false;
  markers[roomReference] = sequence;
  try { window.localStorage.setItem(storageKey(scope), JSON.stringify(markers)); } catch { return false; }
  for (const listener of listeners) listener(roomReference);
  return true;
}

export function subscribeReadMarkers(listener: (roomReference: string) => void): () => void {
  listeners.add(listener);
  return () => { listeners.delete(listener); };
}
