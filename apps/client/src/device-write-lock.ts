// PREVIEW HS-1：鎖由寫入資料的 Worker 自己持有；Worker 結束即由瀏覽器釋放，禁止 steal。
let ownedDevice: string | null = null;
let acquiring: Promise<boolean> | null = null;
let writer: string | null = null;
let observing = false;
let channel: BroadcastChannel | null = null;
const transactions = new Set<IDBTransaction>();
let lost = false;

export function protectDeviceTransaction(tx: IDBTransaction): void {
  assertDeviceWriteLock();
  transactions.add(tx);
  const done = () => transactions.delete(tx);
  tx.addEventListener("complete", done, { once: true });
  tx.addEventListener("abort", done, { once: true });
}

export function observeDeviceWrites(): void { observing = true; }
export function reportDeviceWrite(phase: "start" | "end"): void {
  if (!observing) return;
  channel ??= new BroadcastChannel("exine-hs1-writers");
  writer ??= crypto.randomUUID();
  channel.postMessage({ deviceId: ownedDevice, writer, phase });
}
export function assertDeviceWriteLock(): void {
  if (!ownedDevice || lost) throw new Error("EC_WORKER_KEYREF_INVALIDATED");
}
export async function acquireDeviceWriteLock(deviceId: string): Promise<boolean> {
  if (lost) return false;
  if (ownedDevice) return ownedDevice === deviceId;
  if (!globalThis.navigator?.locks) return false;
  if (acquiring) return await acquiring && ownedDevice === deviceId;
  acquiring = new Promise<boolean>((resolve) => {
    void navigator.locks.request(`exine-device-write:${deviceId}`, { mode: "exclusive", ifAvailable: true }, async (lock) => {
      if (!lock) { resolve(false); return; }
      ownedDevice = deviceId;
      resolve(true);
      // 鎖的存活範圍即 Worker 存活範圍；沒有把寫入權交回主執行緒的空窗。
      await new Promise<void>(() => {});
    }).catch(() => {
      if (ownedDevice) {
        lost = true;
        ownedDevice = null;
        for (const tx of transactions) { try { tx.abort(); } catch { /* 已結束的交易沒有後續寫入。 */ } }
      }
      resolve(false);
    });
  });
  try { return await acquiring; } finally { acquiring = null; }
}
