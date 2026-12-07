/**
 * PREVIEW UX-1（ALPHA-1-UX-1-20261107）U1：各房間未送出的草稿，只在本頁記憶體（不寫任何儲存）。
 * Baseline §5.2、§7.4：鎖定、登出、帳號切換時必須清空（RoomWatcher.stop 與 session-control 呼叫 clearDrafts）。
 */
const drafts = new Map<string, string>();

export function readDraft(roomReference: string): string {
  return drafts.get(roomReference) ?? "";
}

export function saveDraft(roomReference: string, text: string): void {
  if (text.length > 0) drafts.set(roomReference, text);
  else drafts.delete(roomReference);
}

export function clearDrafts(): void {
  drafts.clear();
}
