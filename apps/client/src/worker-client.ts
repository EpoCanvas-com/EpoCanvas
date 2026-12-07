export type User = string;

type WorkerResponse = { id: string; ok: boolean; result?: unknown; error?: string };

/** PREVIEW N-01b：name 決定 Worker 端模式（exine-vault＝未解鎖即拒絕金鑰操作）；onLost 在 Worker 錯誤事件時通知擁有者。 */
export type BrowserWorkerOptions = { name?: string; onLost?: () => void };

export class BrowserWorkerClient {
  private readonly worker: Worker;
  private readonly pending = new Map<string, { resolve: (value: unknown) => void; reject: (error: Error) => void }>();

  constructor(options: BrowserWorkerOptions = {}) {
    this.worker = new Worker("/assets/crypto-worker.js", { type: "module", name: options.name ?? "exine-p04-opaque" });
    this.worker.addEventListener("message", (event: MessageEvent<WorkerResponse>) => {
      const response = event.data;
      const entry = this.pending.get(response.id);
      if (!entry) return;
      this.pending.delete(response.id);
      if (response.ok) entry.resolve(response.result);
      else entry.reject(new Error(response.error ?? "worker operation failed"));
    });
    this.worker.addEventListener("error", (event) => {
      console.error("P04 crypto worker error", event.message);
      for (const entry of this.pending.values()) entry.reject(new Error("Worker unavailable"));
      this.pending.clear();
      options.onLost?.();
    });
  }

  call<T>(op: string, user: User, payload: Record<string, unknown> = {}): Promise<T> {
    const id = crypto.randomUUID();
    return new Promise<T>((resolve, reject) => {
      this.pending.set(id, { resolve: resolve as (value: unknown) => void, reject });
      this.worker.postMessage({ id, op, user, payload });
    });
  }

  close(): void {
    this.worker.terminate();
    for (const entry of this.pending.values()) entry.reject(new Error("Worker closed"));
    this.pending.clear();
  }
}
