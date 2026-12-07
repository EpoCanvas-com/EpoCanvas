// PREVIEW — ALPHA-1-B02C-CLIENT-PREKEY-20261031
// B-02 客戶端半部（OPK 低水位補充／SPK 週期輪轉／Worker 不透明邊界）。
// 本檔不構成任何 Phase／批次／profile 完成證據；未簽發；無 secure 宣稱。

export type SecurityPosture = "standard" | "elevated";

export interface PreKeyWorkerPort {
  call<T>(op: string, user: string, payload?: Record<string, unknown>): Promise<T>;
}

export interface InjectableClock {
  nowMs(): number;
  setInterval(callback: () => unknown, intervalMs: number): unknown;
  clearInterval(handle: unknown): void;
}

export interface ControllableClock extends InjectableClock {
  advanceByMs(deltaMs: number): Promise<void>;
  setNowMs(nextNowMs: number): Promise<void>;
  activeTimerCount(): number;
}

export interface PreKeyMaintenanceResult {
  checked: boolean;
  provisioned: boolean;
  spkRotated: boolean;
  currentSpkId: number;
  opkReplenishedCount: number;
  availableOpkCount: number;
}

export interface PreKeyLifecycleOptions {
  worker: PreKeyWorkerPort;
  user: string;
  accountId: string;
  deviceId: string;
  getAccessToken: () => string;
  ecasBaseUrl?: string;
  fetchImpl?: typeof fetch;
  clock?: InjectableClock;
  securityPosture?: SecurityPosture;
  lowWatermark?: number;
  targetOpkPoolSize?: number;
  initialOpkCount?: number;
  checkIntervalMs?: number;
}

interface WorkerSpkDescriptor {
  spkId: number;
  spkPublicBase64: string;
  spkSignatureBase64: string;
  notBeforeMs: number;
  notAfterMs: number;
  rotationDueAtMs: number;
  spkRef: string;
}

interface WorkerOpkItem {
  opkId: number;
  opkPublicBase64: string;
  opkRef: string;
}

interface WorkerProvisionResult extends WorkerSpkDescriptor {
  deviceId: string;
  identityPublicBase64: string;
  identityRef: string;
  opkBatch: WorkerOpkItem[];
}

interface WorkerPublicState {
  initialized: boolean;
  deviceId: string;
  identityPublicBase64: string | null;
  identityRef: string | null;
  currentSpk: WorkerSpkDescriptor | null;
  pendingSpk: WorkerSpkDescriptor | null;
  pendingOpkCount: number;
  allocatedOpkCount: number;
}

interface UploadResponseBody {
  accepted?: boolean;
  available_opk_count?: number;
  errcode?: string;
  violation?: string;
}

interface StatusResponseBody {
  accepted?: boolean;
  device_id?: string;
  available_opk_count?: number;
  errcode?: string;
}

export const OPK_LOW_WATERMARK = 20;
export const OPK_TARGET_POOL_SIZE = 100;
export const SPK_ROTATION_STANDARD_MS = 7 * 24 * 60 * 60 * 1_000;
export const SPK_ROTATION_ELEVATED_MS = 3 * 24 * 60 * 60 * 1_000;
export const SPK_SERVER_GRACE_MS = 48 * 60 * 60 * 1_000;
export const DEFAULT_PREKEY_CHECK_INTERVAL_MS = 15 * 60 * 1_000;

function defaultSystemClock(): InjectableClock {
  return {
    nowMs: () => Date.now(),
    setInterval: (callback, intervalMs) => globalThis.setInterval(() => void callback(), intervalMs),
    clearInterval: (handle) => globalThis.clearInterval(handle as ReturnType<typeof globalThis.setInterval>),
  };
}

export function createControllableClock(initialNowMs: number): ControllableClock {
  let currentMs = Math.floor(initialNowMs);
  let nextHandleId = 1;
  const timers = new Map<number, { intervalMs: number; nextFireMs: number; callback: () => unknown }>();

  return {
    nowMs: () => currentMs,
    setInterval: (callback, intervalMs) => {
      const safeInterval = Math.max(1, Math.floor(intervalMs));
      const handle = nextHandleId;
      nextHandleId += 1;
      timers.set(handle, {
        intervalMs: safeInterval,
        nextFireMs: currentMs + safeInterval,
        callback,
      });
      return handle;
    },
    clearInterval: (handle) => {
      if (typeof handle === "number") {
        timers.delete(handle);
      }
    },
    advanceByMs: async (deltaMs: number) => {
      if (!Number.isFinite(deltaMs) || deltaMs < 0) {
        throw new Error("EC_INVALID_REQUEST");
      }
      currentMs += Math.floor(deltaMs);
      for (const [handle, timer] of [...timers.entries()]) {
        if (!timers.has(handle)) continue;
        if (currentMs >= timer.nextFireMs) {
          timer.nextFireMs = currentMs + timer.intervalMs;
          await Promise.resolve(timer.callback());
        }
      }
    },
    setNowMs: async (nextNowMs: number) => {
      if (!Number.isFinite(nextNowMs) || nextNowMs < 0) {
        throw new Error("EC_INVALID_REQUEST");
      }
      currentMs = Math.floor(nextNowMs);
      for (const timer of timers.values()) {
        timer.nextFireMs = currentMs + timer.intervalMs;
      }
    },
    activeTimerCount: () => timers.size,
  };
}

export class PreKeyLifecycleClient {
  private readonly worker: PreKeyWorkerPort;
  private readonly user: string;
  private readonly accountId: string;
  private readonly deviceId: string;
  private readonly getAccessToken: () => string;
  private readonly ecasBaseUrl: string;
  private readonly fetchImpl: typeof fetch;
  private readonly clock: InjectableClock;
  private readonly securityPosture: SecurityPosture;
  private readonly lowWatermark: number;
  private readonly targetOpkPoolSize: number;
  private readonly initialOpkCount: number;
  private readonly checkIntervalMs: number;

  private timerHandle: unknown = null;
  private disposed = false;
  private inFlightChain: Promise<unknown> = Promise.resolve();

  constructor(options: PreKeyLifecycleOptions) {
    this.worker = options.worker;
    this.user = options.user;
    this.accountId = options.accountId;
    this.deviceId = options.deviceId;
    this.getAccessToken = options.getAccessToken;
    this.ecasBaseUrl = (options.ecasBaseUrl ?? "").replace(/\/+$/u, "");
    this.fetchImpl = options.fetchImpl ?? ((input, init) => globalThis.fetch(input, init));
    this.clock = options.clock ?? defaultSystemClock();
    this.securityPosture = options.securityPosture ?? "standard";
    this.lowWatermark = options.lowWatermark ?? OPK_LOW_WATERMARK;
    this.targetOpkPoolSize = options.targetOpkPoolSize ?? OPK_TARGET_POOL_SIZE;
    this.initialOpkCount = options.initialOpkCount ?? OPK_TARGET_POOL_SIZE;
    this.checkIntervalMs = options.checkIntervalMs ?? DEFAULT_PREKEY_CHECK_INTERVAL_MS;
  }

  private runExclusive<T>(task: () => Promise<T>): Promise<T> {
    const next = this.inFlightChain.then(task, task);
    this.inFlightChain = next.then(
      () => undefined,
      () => undefined,
    );
    return next;
  }

  private ensureTimerStarted(): void {
    if (this.disposed || this.timerHandle !== null || this.checkIntervalMs <= 0) {
      return;
    }
    this.timerHandle = this.clock.setInterval(async () => {
      if (this.disposed) return;
      try {
        await this.checkAndMaintain();
      } catch {
        // 定期背景檢查若遇網路暫時失敗，保留 staged 批次供下次週期／重連重試。
      }
    }, this.checkIntervalMs);
  }

  private async fetchStatus(): Promise<number> {
    const response = await this.fetchImpl(`${this.ecasBaseUrl}/ecas/v1/prekeys/status`, {
      method: "GET",
      headers: {
        authorization: `Bearer ${this.getAccessToken()}`,
      },
    });
    const body = (await response.json().catch(() => ({}))) as StatusResponseBody;
    if (!response.ok || body.accepted !== true || typeof body.available_opk_count !== "number") {
      throw new Error(body.errcode ?? `EC_PREKEY_STATUS_HTTP_${response.status}`);
    }
    return body.available_opk_count;
  }

  private async uploadPreKeyPayload(
    identityPublicBase64: string,
    spk: WorkerSpkDescriptor,
    opkBatch: WorkerOpkItem[],
  ): Promise<number> {
    const response = await this.fetchImpl(`${this.ecasBaseUrl}/ecas/v1/prekeys/upload`, {
      method: "POST",
      headers: {
        authorization: `Bearer ${this.getAccessToken()}`,
        "content-type": "application/json",
      },
      body: JSON.stringify({
        descriptor_version: 1,
        device_id: this.deviceId,
        identity_key: identityPublicBase64,
        spk_public: spk.spkPublicBase64,
        spk_signature: spk.spkSignatureBase64,
        spk_id: spk.spkId,
        not_before_ms: String(spk.notBeforeMs),
        not_after_ms: String(spk.notAfterMs),
        opk_batch: opkBatch.map((item) => ({
          opk_id: item.opkId,
          opk_public: item.opkPublicBase64,
        })),
      }),
    });
    const body = (await response.json().catch(() => ({}))) as UploadResponseBody;
    if (!response.ok || body.accepted !== true || typeof body.available_opk_count !== "number") {
      throw new Error(body.errcode ?? `EC_PREKEY_UPLOAD_HTTP_${response.status}`);
    }
    return body.available_opk_count;
  }

  async onLogin(): Promise<PreKeyMaintenanceResult> {
    return this.runExclusive(async () => {
      const nowMs = this.clock.nowMs();
      const state = await this.worker.call<WorkerPublicState>("get-prekey-public-state", this.user, {});

      if (!state.initialized || !state.currentSpk || !state.identityPublicBase64) {
        const provisioned =
          state.initialized && state.pendingSpk && state.identityPublicBase64
            ? {
                deviceId: state.deviceId,
                identityPublicBase64: state.identityPublicBase64,
                identityRef: state.identityRef ?? "",
                ...state.pendingSpk,
                opkBatch: (
                  await this.worker.call<{ opkBatch: WorkerOpkItem[] }>("prepare-opk-replenishment", this.user, {
                    neededCount: this.initialOpkCount,
                    nowMs,
                  })
                ).opkBatch,
              }
            : await this.worker.call<WorkerProvisionResult>("provision-prekeys", this.user, {
                accountId: this.accountId,
                deviceId: this.deviceId,
                nowMs,
                securityPosture: this.securityPosture,
                initialOpkCount: this.initialOpkCount,
              });

        const availableOpkCount = await this.uploadPreKeyPayload(
          provisioned.identityPublicBase64,
          provisioned,
          provisioned.opkBatch,
        );

        await this.worker.call("commit-prekey-upload", this.user, {
          spkId: provisioned.spkId,
          opkIds: provisioned.opkBatch.map((item) => item.opkId),
          uploadedAtMs: nowMs,
        });

        this.ensureTimerStarted();
        return {
          checked: true,
          provisioned: true,
          spkRotated: false,
          currentSpkId: provisioned.spkId,
          opkReplenishedCount: provisioned.opkBatch.length,
          availableOpkCount,
        };
      }

      const result = await this.performCheckAndMaintainInternal();
      this.ensureTimerStarted();
      return result;
    });
  }

  private async performCheckAndMaintainInternal(): Promise<PreKeyMaintenanceResult> {
    const nowMs = this.clock.nowMs();
    const state = await this.worker.call<WorkerPublicState>("get-prekey-public-state", this.user, {});
    if (!state.initialized || !state.currentSpk || !state.identityPublicBase64) {
      throw new Error("EC_WORKER_KEYREF_INVALIDATED");
    }

    const serverAvailableCount = await this.fetchStatus();
    const spkDue = nowMs >= state.currentSpk.rotationDueAtMs;
    const opkLow = serverAvailableCount < this.lowWatermark;

    if (!spkDue && !opkLow) {
      return {
        checked: true,
        provisioned: false,
        spkRotated: false,
        currentSpkId: state.currentSpk.spkId,
        opkReplenishedCount: 0,
        availableOpkCount: serverAvailableCount,
      };
    }

    const targetSpk = spkDue
      ? await this.worker.call<WorkerSpkDescriptor>("prepare-spk-rotation", this.user, {
          nowMs,
          securityPosture: this.securityPosture,
        })
      : state.currentSpk;

    const neededCount = opkLow
      ? Math.min(OPK_TARGET_POOL_SIZE, Math.max(0, this.targetOpkPoolSize - serverAvailableCount))
      : 0;

    const opkBatch =
      neededCount > 0
        ? (
            await this.worker.call<{ opkBatch: WorkerOpkItem[] }>("prepare-opk-replenishment", this.user, {
              neededCount,
              nowMs,
            })
          ).opkBatch
        : [];

    const updatedAvailableCount = await this.uploadPreKeyPayload(state.identityPublicBase64, targetSpk, opkBatch);

    await this.worker.call("commit-prekey-upload", this.user, {
      spkId: targetSpk.spkId,
      opkIds: opkBatch.map((item) => item.opkId),
      uploadedAtMs: nowMs,
    });

    return {
      checked: true,
      provisioned: false,
      spkRotated: spkDue,
      currentSpkId: targetSpk.spkId,
      opkReplenishedCount: opkBatch.length,
      availableOpkCount: updatedAvailableCount,
    };
  }

  async checkAndMaintain(): Promise<PreKeyMaintenanceResult> {
    return this.runExclusive(() => this.performCheckAndMaintainInternal());
  }

  dispose(): void {
    this.disposed = true;
    if (this.timerHandle !== null) {
      this.clock.clearInterval(this.timerHandle);
      this.timerHandle = null;
    }
  }
}
