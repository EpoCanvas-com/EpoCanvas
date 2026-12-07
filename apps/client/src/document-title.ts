/**
 * PREVIEW UX-1（ALPHA-1-UX-1-20261107）U1：分頁標題＝頁面名稱，前面加未讀總數。只含頁面種類與數字，不含對話名稱或內容。
 */
import { titleWithUnread } from "./chat-format";

let base = "Exine";
let unread = 0;

function apply(): void {
  if (typeof document !== "undefined") document.title = titleWithUnread(base, unread);
}

export function setPageTitle(next: string): void {
  base = next;
  apply();
}

export function setUnreadTotal(count: number): void {
  unread = count;
  apply();
}
