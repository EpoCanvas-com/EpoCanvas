/**
 * PREVIEW DEVICE-ADD-1（ALPHA-1-DEVICE-ADD-1-20261107）：§16 Path A／§16.1 場景 A 的介面。
 *
 * - LinkDeviceScreen（新設備）：密碼 → TOTP → 顯示 OOB 配對碼 → 既有設備認領後顯示 SAS12 與指紋對 → 核准後設定本設備解鎖口令 → 啟用。
 * - DeviceSettings（既有設備）：設備清單與撤銷（二次確認）、核准或拒絕新設備請求。
 *
 * 主執行緒只持有公鑰、密文、SAS、OOB（本來就要給人看）與不透明的 link_secret；私鑰與 RK 不出 Worker。
 * 密碼與口令只在輸入欄位的元件狀態，送出後立即清空；不寫入網址、儲存或日誌。
 * 掃描配對碼、重新整理後續接尚未核准的流程均未提供（重新整理＝新 Worker＝預置金鑰消失，須重新開始）。未簽發；無 secure 宣稱。
 */
import { useCallback, useEffect, useRef, useState } from "react";
import { saveSession, type AuthSession } from "./auth";
import { newIdempotencyKeyV7 } from "./eccp-ids";
import { intlLocale, t, useLocale, type MessageKey } from "./i18n";
import { classifyAuthorityRefusal } from "./session-authority";
import { endSessionForAuthority } from "./session-control";
import { getVault, navigate } from "./vault";
import { BackupPanel } from "./recovery";

const POLL_MS = 1_500;

type Fingerprints = { oldDeviceKey: string; newDeviceKey: string };
type ApiResult = { status: number; body: Record<string, unknown> };

async function api(method: "GET" | "POST", path: string, options: { body?: Record<string, unknown>; token?: string } = {}): Promise<ApiResult> {
  const response = await fetch(path, {
    method,
    headers: {
      ...(options.body ? { "content-type": "application/json" } : {}),
      ...(options.token ? { authorization: `Bearer ${options.token}` } : {}),
    },
    body: options.body ? JSON.stringify(options.body) : undefined,
  });
  return { status: response.status, body: (await response.json().catch(() => ({}))) as Record<string, unknown> };
}

const codeOf = (result: ApiResult): string => (typeof result.body.errcode === "string" ? result.body.errcode : `HTTP ${result.status}`);
const workerCode = (error: unknown): string => (error instanceof Error && /^EC_[A-Z0-9_]+$/u.test(error.message) ? error.message : "EC_WORKER_KEYREF_INVALIDATED");

function PairingCompare({ sas, sasTestId, fingerprints }: { sas: string; sasTestId: string; fingerprints: Fingerprints }) {
  return <>
    <p>{t("link.compareIntro")}</p>
    <p className="pair-code" data-testid={sasTestId}>{sas}</p>
    <div data-testid="link-fingerprints">
      <p className="room-meta">{t("link.oldFingerprint")} <code>{fingerprints.oldDeviceKey}</code></p>
      <p className="room-meta">{t("link.newFingerprint")} <code>{fingerprints.newDeviceKey}</code></p>
    </div>
  </>;
}

type LinkPhase = "credentials" | "totp" | "waiting" | "set_credential" | "completed_login" | "failed";
type LinkRequest = { transferRequestId: string; linkSecret: string; deviceId: string };

export function LinkDeviceScreen({ initial, onStarted, onLinked }: { initial?: { accountId: string; password: string }; onStarted?: () => void; onLinked: (session: AuthSession) => void }) {
  const [phase, setPhase] = useState<LinkPhase>("credentials");
  const [accountId, setAccountId] = useState(initial?.accountId ?? "");
  const [password, setPassword] = useState("");
  const [totp, setTotp] = useState("");
  const [credential, setCredential] = useState("");
  const [credentialConfirm, setCredentialConfirm] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [failure, setFailure] = useState<string | null>(null);
  const [pending, setPending] = useState(false);
  const [oob, setOob] = useState<string | null>(null);
  const [compare, setCompare] = useState<{ sas: string; fingerprints: Fingerprints } | null>(null);
  const prepared = useRef<{ linkId: string; deviceId: string; expiresAtMs: number; transferRequestId: string; dekPublic: string; bundle: Record<string, unknown> } | null>(null);
  const request = useRef<LinkRequest | null>(null);
  const confirmation = useRef<{ confirmationTag: string; completionSignature?: string } | null>(null);
  const started = useRef(false);

  const begin = useCallback(async (account: string, secret: string) => {
    setError(null); setPending(true);
    try {
      const answer = await api("POST", "/ecas/v1/devices/link/start", { body: { account_id: account, password: secret } });
      if (answer.status !== 200) throw new Error(answer.body.errcode === "EC_AUTHENTICATION_FAILED" ? t("auth.errorCredentials") : t("link.startFailed", { code: codeOf(answer) }));
      // 新 Worker：確保此瀏覽器先前的流程或工作階段不留在記憶體。
      const vault = getVault();
      vault.signOut();
      const deviceId = String(answer.body.device_id);
      const local = await vault.worker.call<{ transferRequestId: string; oob: string; deviceEncryptionKeyPublicBase64: string; bundle: Record<string, unknown> }>("link-new-prepare", "vault", { accountId: account, deviceId });
      prepared.current = { linkId: String(answer.body.link_id), deviceId, expiresAtMs: Number(answer.body.expires_at_ms), transferRequestId: local.transferRequestId, dekPublic: local.deviceEncryptionKeyPublicBase64, bundle: local.bundle };
      setOob(local.oob);
      setPhase("totp");
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : t("common.unreachableAuth"));
    } finally {
      setPassword(""); setPending(false);
    }
  }, []);

  useEffect(() => {
    if (!initial || started.current) return;
    started.current = true;
    // 密碼交給 start 後立即通知上層清除，不留在任何元件狀態（畫面承諾「只在本次提交使用」）。
    const secret = initial.password;
    onStarted?.();
    void begin(initial.accountId, secret);
  }, [begin, initial, onStarted]);

  const submitCredentials = (event: React.FormEvent) => {
    event.preventDefault();
    if (!accountId.trim() || password.length === 0) { setError(t("link.credentialsRequired")); return; }
    void begin(accountId.trim(), password);
  };

  const submitTotp = async (event: React.FormEvent) => {
    event.preventDefault(); setError(null);
    const local = prepared.current;
    if (!local) return;
    if (!/^\d{6}$/u.test(totp)) { setError(t("common.totpRequired")); return; }
    setPending(true);
    try {
      const bundle = local.bundle as { identityPublicBase64: string; spkPublicBase64: string; spkSignatureBase64: string; spkId: number; notBeforeMs: number; notAfterMs: number; opkBatch: Array<{ opkId: number; opkPublicBase64: string }> };
      const answer = await api("POST", "/ecas/v1/devices/link/request", { body: {
        link_id: local.linkId,
        totp_code: totp,
        transfer_request_id: local.transferRequestId,
        device_encryption_key_public: local.dekPublic,
        prekeys: {
          descriptor_version: 1,
          device_id: local.deviceId,
          identity_key: bundle.identityPublicBase64,
          spk_public: bundle.spkPublicBase64,
          spk_signature: bundle.spkSignatureBase64,
          spk_id: bundle.spkId,
          not_before_ms: String(bundle.notBeforeMs),
          not_after_ms: String(bundle.notAfterMs),
          opk_batch: bundle.opkBatch.map((opk) => ({ opk_id: opk.opkId, opk_public: opk.opkPublicBase64 })),
        },
      } });
      if (answer.status !== 201) {
        setError(answer.body.errcode === "EC_LOGIN_RESTART_REQUIRED" ? t("link.totpRestart", { code: codeOf(answer) }) : t("link.requestRefused", { code: codeOf(answer) }));
        return;
      }
      request.current = { transferRequestId: local.transferRequestId, linkSecret: String(answer.body.link_secret), deviceId: local.deviceId };
      setTotp("");
      setPhase("waiting");
    } catch {
      setError(t("common.unreachableAuth"));
    } finally {
      setPending(false);
    }
  };

  const fail = useCallback(async (message: string, options: { abort?: boolean } = {}) => {
    const current = request.current;
    if (options.abort && current) await api("POST", "/ecas/v1/devices/link/abort", { body: { transfer_request_id: current.transferRequestId, link_secret: current.linkSecret } }).catch(() => undefined);
    request.current = null;
    confirmation.current = null;
    getVault().signOut();
    setFailure(message);
    setOob(null); setCompare(null);
    setPhase("failed");
  }, []);

  useEffect(() => {
    if (phase !== "waiting") return;
    let cancelled = false;
    let inFlight = false;
    const poll = async () => {
      const current = request.current;
      if (inFlight || !current) return;
      inFlight = true;
      try {
        const answer = await api("POST", "/ecas/v1/devices/link/status", { body: { transfer_request_id: current.transferRequestId, link_secret: current.linkSecret } });
        if (cancelled) return;
        if (answer.status !== 200) { await fail(t("link.requestInvalid", { code: codeOf(answer) })); return; }
        const state = String(answer.body.state);
        if (state === "expired") { await fail(t("link.requestExpired")); return; }
        if (state === "rejected") { await fail(t("link.requestRejected")); return; }
        if (state === "aborted" || state === "completed") { await fail(t("link.requestEnded")); return; }
        if (state !== "claimed" && state !== "approved") return;
        const approver = { approverDeviceId: answer.body.approver_device_id, approverDekBase64: answer.body.approver_device_encryption_key_public };
        const worker = getVault().worker;
        setCompare(await worker.call<{ sas: string; fingerprints: Fingerprints }>("link-new-view", "vault", approver));
        if (state !== "approved") return;
        try {
          const opened = await worker.call<{ confirmationTag: string; completionSignature?: string }>("link-new-open", "vault", {
            ...approver, approverIdentityBase64: answer.body.approver_identity_key_public, etv1Base64: answer.body.etv1,
            approvedAtMs: answer.body.approved_at_ms, approvalSignature: answer.body.approval_signature,
            endorsementSignature: answer.body.endorsement_signature,
          });
          if (cancelled) return;
          confirmation.current = opened;
          setPhase("set_credential");
        } catch (cause) {
          await fail(t("link.verifyFailed", { code: workerCode(cause) }), { abort: true });
        }
      } catch {
        // 暫時性網路錯誤：下一輪再試；到期由伺服器狀態判定。
      } finally {
        inFlight = false;
      }
    };
    void poll();
    const timer = window.setInterval(() => void poll(), POLL_MS);
    return () => { cancelled = true; window.clearInterval(timer); };
  }, [fail, phase]);

  const finish = async (event: React.FormEvent) => {
    event.preventDefault(); setError(null);
    const current = request.current;
    const tag = confirmation.current;
    if (!current || !tag) return;
    if (credential !== credentialConfirm) { setError(t("common.credentialMismatch")); return; }
    setPending(true);
    const vault = getVault();
    try {
      let identity: string;
      try {
        identity = (await vault.worker.call<{ identityPublicBase64: string }>("link-new-commit", "vault", { credential })).identityPublicBase64;
      } catch (cause) {
        setError(workerCode(cause) === "EC_EPORK_V1_CREDENTIAL_INVALID" ? t("common.credentialRules") : t("auth.genesisFailed", { code: workerCode(cause) }));
        return;
      }
      let answer: ApiResult;
      try {
        answer = await api("POST", "/ecas/v1/devices/link/complete", { body: { transfer_request_id: current.transferRequestId, link_secret: current.linkSecret,
          confirmation_tag: tag.confirmationTag, completion_signature: tag.completionSignature } });
      } catch {
        // 結果未知：本機資料保留，再按一次重送同一確認標籤（Worker 落盤為冪等）。
        setError(t("link.completeUnreachable"));
        return;
      }
      if (answer.status !== 200) {
        if (answer.status >= 500) { setError(t("link.completeUnreachable")); return; }
        const link = { transfer_request_id: current.transferRequestId, link_secret: current.linkSecret };
        // Abort and complete serialize on the request row. Only a confirmed terminal refusal permits local cleanup.
        const stopped = await api("POST", "/ecas/v1/devices/link/abort", { body: link }).catch(() => null);
        const status = stopped?.status === 200 && stopped.body.state === "aborted" ? stopped
          : await api("POST", "/ecas/v1/devices/link/status", { body: link }).catch(() => null);
        if (status?.status !== 200) { setError(t("link.completeUnreachable")); return; }
        if (status.body.state === "completed") {
          getVault().signOut();
          confirmation.current = null;
          request.current = null;
          setOob(null); setCompare(null); setPhase("completed_login"); return;
        }
        if (!["aborted", "rejected", "expired"].includes(String(status.body.state))) {
          setError(t("link.completeUnreachable")); return;
        }
        await vault.worker.call("link-new-discard", "vault");
        await fail(t("link.completeRefused", { code: codeOf(answer) }));
        return;
      }
      const session: AuthSession = { accountId: String(answer.body.account_id), deviceId: String(answer.body.device_id), accessToken: String(answer.body.access_token) };
      saveSession(session);
      await vault.adoptLinkedDevice(session, identity);
      onLinked(session);
    } finally {
      setCredential(""); setCredentialConfirm(""); setPending(false);
    }
  };

  const cancel = () => { void fail(t("link.cancelled"), { abort: true }); };
  const restart = () => {
    setFailure(null); setError(null); setTotp(""); prepared.current = null;
    setPhase("credentials");
  };

  return <main className="auth-shell" aria-labelledby="link-title" data-testid="link-state" data-link-phase={phase}>
    <p className="eyebrow">{t("link.eyebrow")}</p>
    <h1 id="link-title">{t("link.title")}</h1>
    <p className="auth-summary">{t("link.summary")}</p>
    {phase === "credentials" && <form className="auth-form" onSubmit={submitCredentials}>
      <label htmlFor="link-account">{t("common.accountLabel")}</label>
      <input id="link-account" value={accountId} onChange={(event) => setAccountId(event.target.value)} autoComplete="username" required />
      <label htmlFor="link-password">{t("common.passwordLabel")}</label>
      <input id="link-password" type="password" value={password} onChange={(event) => setPassword(event.target.value)} autoComplete="current-password" required />
      <button className="primary-action" type="submit" disabled={pending}>{pending ? t("common.processing") : t("auth.continue")}</button>
    </form>}
    {phase === "totp" && <form className="auth-form" onSubmit={(event) => void submitTotp(event)}>
      <label htmlFor="link-totp">{t("common.totpLabel")}</label>
      <input id="link-totp" inputMode="numeric" pattern="[0-9]{6}" maxLength={6} value={totp} onChange={(event) => setTotp(event.target.value.replace(/\D/gu, "").slice(0, 6))} autoFocus required />
      <button className="primary-action" type="submit" disabled={pending}>{pending ? t("common.verifying") : t("link.submitRequest")}</button>
    </form>}
    {phase === "waiting" && <section aria-live="polite">
      <p>{t("link.waitingIntro")}</p>
      <p className="pair-code" data-testid="link-oob">{oob}</p>
      <p className="room-meta">{t("link.oobNote")}</p>
      {compare ? <PairingCompare sas={compare.sas} sasTestId="link-sas" fingerprints={compare.fingerprints} /> : <p role="status">{t("link.waitingApprover")}</p>}
      <button type="button" className="secondary-action" onClick={cancel}>{t("link.cancel")}</button>
    </section>}
    {phase === "set_credential" && <form className="auth-form" onSubmit={(event) => void finish(event)}>
      <p role="status">{t("link.approved")}</p>
      <label htmlFor="link-new-credential">{t("common.credentialRulesLabel")}</label>
      <input id="link-new-credential" type="password" value={credential} onChange={(event) => setCredential(event.target.value)} autoComplete="off" required />
      <label htmlFor="link-new-credential-confirm">{t("common.credentialConfirmLabel")}</label>
      <input id="link-new-credential-confirm" type="password" value={credentialConfirm} onChange={(event) => setCredentialConfirm(event.target.value)} autoComplete="off" required />
      <button className="primary-action" type="submit" disabled={pending}>{pending ? t("common.processing") : t("link.finish")}</button>
    </form>}
    {phase === "failed" && <section>
      <p className="error-banner" role="alert" data-testid="link-failure">{failure}</p>
      <button type="button" className="primary-action" onClick={restart}>{t("link.restart")}</button>
    </section>}
    {phase === "completed_login" && <p role="status">{t("link.completedLogin")}</p>}
    {error && <p className="error-banner" role="alert">{error}</p>}
    <p className="auth-switch"><a href="/auth/login">{t("common.backToLogin")}</a></p>
  </main>;
}

type DeviceRow = { device_id: string; state: string; current: boolean; registered_at_ms: number; last_authenticated_at_ms: number; revoked_at_ms: number | null };
type LinkRow = { transfer_request_id: string; state: string; new_device_id: string; approver_device_id: string | null; created_at_ms: number; expires_at_ms: number; paired?: boolean };
type Claimed = { transferRequestId: string; newDeviceId: string; newDek: string; newIdentity: string; sas: string; fingerprints: Fingerprints };

const LINK_STATE_LABELS: Record<string, MessageKey> = { pending: "devices.statePending", claimed: "devices.stateClaimed", approved: "devices.stateApproved", completed: "devices.stateCompleted", rejected: "devices.stateRejected", aborted: "devices.stateAborted" };
const formatTime = (ms: number) => new Date(ms).toLocaleString(intlLocale());

function ApprovalPanel({ session, requests, refused, load, pending, setPending }: {
  session: AuthSession; requests: LinkRow[]; refused: (answer: ApiResult) => boolean;
  load: () => Promise<void>; pending: boolean; setPending: (value: boolean) => void;
}) {
  const vault = getVault();
  const [claimed, setClaimed] = useState<Claimed | null>(null);
  const [oobInput, setOobInput] = useState("");
  const [credential, setCredential] = useState("");
  const [approveError, setApproveError] = useState<string | null>(null);

  const startApproval = async (row: LinkRow) => {
    setApproveError(null); setPending(true);
    try {
      const answer = await api("POST", "/ecas/v1/devices/link/claim", { token: session.accessToken, body: { transfer_request_id: row.transfer_request_id } });
      if (answer.status !== 200) {
        if (!refused(answer)) setApproveError(t("devices.claimFailed", { code: codeOf(answer) }));
        return;
      }
      const newDek = String(answer.body.new_device_encryption_key_public);
      const view = await vault.worker.call<{ sas: string; fingerprints: Fingerprints }>("link-approver-view", session.accountId, { transferRequestId: row.transfer_request_id, newDeviceId: row.new_device_id, newDekBase64: newDek });
      setClaimed({ transferRequestId: row.transfer_request_id, newDeviceId: row.new_device_id, newDek, newIdentity: String(answer.body.new_identity_key_public), ...view });
      await load();
    } catch (cause) {
      setApproveError(t("devices.sasFailed", { code: workerCode(cause) }));
    } finally {
      setPending(false);
    }
  };

  const submitApproval = async (event: React.FormEvent) => {
    event.preventDefault(); setApproveError(null);
    if (!claimed) return;
    if (!/^\d{6}$/u.test(oobInput)) { setApproveError(t("devices.oobRequired")); return; }
    const secret = credential;
    setCredential(""); setPending(true);
    try {
      let sealed: Record<string, unknown>;
      try {
        sealed = await vault.worker.call<Record<string, unknown>>("link-approver-seal", session.accountId, {
          transferRequestId: claimed.transferRequestId, newDeviceId: claimed.newDeviceId, newDekBase64: claimed.newDek, newIdentityBase64: claimed.newIdentity,
          oob: oobInput, credential: secret, approvedAtMs: Date.now(),
        });
      } catch (cause) {
        const code = workerCode(cause);
        setApproveError(code === "EC_EPORK_V1_AUTH_FAILED" ? t("vault.wrongCredential", { code }) : t("devices.approveFailed", { code }));
        return;
      }
      const answer = await api("POST", "/ecas/v1/devices/link/approve", { token: session.accessToken, body: sealed });
      if (answer.status !== 200) {
        if (!refused(answer)) setApproveError(t("devices.approveRefused", { code: codeOf(answer) }));
        return;
      }
      setClaimed(null); setOobInput("");
      await load();
    } catch {
      setApproveError(t("common.unreachableAuth"));
    } finally {
      setPending(false);
    }
  };

  const rejectRequest = async () => {
    if (!claimed) return;
    setPending(true);
    try {
      const answer = await api("POST", "/ecas/v1/devices/link/reject", { token: session.accessToken, body: { transfer_request_id: claimed.transferRequestId } });
      if (answer.status !== 200) {
        if (!refused(answer)) setApproveError(t("devices.rejectFailed", { code: codeOf(answer) }));
        return;
      }
      setClaimed(null); setOobInput(""); setCredential(""); setApproveError(null);
      await load();
    } catch {
      setApproveError(t("common.unreachableAuth"));
    } finally {
      setPending(false);
    }
  };

  const actionable = requests.filter((row) => row.state === "pending" || (row.state === "claimed" && row.approver_device_id === session.deviceId));
  return <section className="empty-list" aria-label={t("devices.requestsTitle")}>
      <h2>{t("devices.requestsTitle")}</h2>
      {requests.length === 0 && <p className="room-meta">{t("devices.noRequests")}</p>}
      {requests.map((row) => <p key={row.transfer_request_id} className="room-meta" data-testid={`link-request-${row.transfer_request_id}`}>
        {t("devices.requestRow", { device: row.new_device_id.slice(0, 8), state: LINK_STATE_LABELS[row.state] ? t(LINK_STATE_LABELS[row.state]) : row.state, time: formatTime(row.expires_at_ms) })}
      </p>)}
      {!claimed && actionable.map((row) => <button key={row.transfer_request_id} type="button" className="primary-action" data-testid="link-request-action" disabled={pending} onClick={() => void startApproval(row)}>
        {t(row.state === "pending" ? "devices.startApprove" : "devices.continueApprove", { device: row.new_device_id.slice(0, 8) })}
      </button>)}
      {claimed && <form className="auth-form" onSubmit={(event) => void submitApproval(event)}>
        <PairingCompare sas={claimed.sas} sasTestId="link-sas-approver" fingerprints={claimed.fingerprints} />
        <p className="room-meta">{t("devices.approveNote")}</p>
        <label htmlFor="link-oob-input">{t("devices.oobLabel")}</label>
        <input id="link-oob-input" inputMode="numeric" maxLength={6} autoComplete="off" value={oobInput} onChange={(event) => setOobInput(event.target.value.replace(/\D/gu, "").slice(0, 6))} required />
        <label htmlFor="link-approver-credential">{t("devices.approverCredentialLabel")}</label>
        <input id="link-approver-credential" type="password" autoComplete="off" value={credential} onChange={(event) => setCredential(event.target.value)} required />
        <button className="primary-action" type="submit" disabled={pending}>{t("devices.approve")}</button>
        <button className="secondary-action" type="button" disabled={pending} onClick={() => void rejectRequest()}>{t("devices.reject")}</button>
      </form>}
      {approveError && <p className="error-banner" role="alert" data-testid="link-approve-error">{approveError}</p>}
    </section>;
}

export function DeviceSettings({ session }: { session: AuthSession }) {
  useLocale();
  const [devices, setDevices] = useState<DeviceRow[]>([]);
  const [requests, setRequests] = useState<LinkRow[]>([]);
  const [revokedCode, setRevokedCode] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [confirming, setConfirming] = useState<string | null>(null);
  const [pending, setPending] = useState(false);

  /** 伺服器即時授權拒絕：工作階段失效 → 登出（與聊天室同一處理，session-control.ts）；撤銷 → 明示並停止輪詢。回傳是否已處理。 */
  const refused = useCallback((answer: ApiResult): boolean => {
    const code = codeOf(answer);
    const outcome = classifyAuthorityRefusal(code);
    if (outcome === "signed_out") {
      endSessionForAuthority(code);
      return true;
    }
    if (outcome === "revoked" || answer.status === 401) { setRevokedCode(code); return true; }
    return false;
  }, []);

  const recordedPairs = useRef(new Set<string>());
  const load = useCallback(async () => {
    try {
      const [deviceAnswer, requestAnswer] = await Promise.all([
        api("GET", "/ecas/v1/devices", { token: session.accessToken }),
        __EXINE_FULL__ ? api("GET", "/ecas/v1/devices/link/requests", { token: session.accessToken }) : null,
      ]);
      for (const answer of [deviceAnswer, requestAnswer]) {
        if (!answer || answer.status === 200) continue;
        if (!refused(answer)) setError(t("settings.devicesFailed", { code: codeOf(answer) }));
        return;
      }
      const devices = deviceAnswer.body.devices as DeviceRow[];
      setDevices(devices);
      if (requestAnswer) {
        const rows = requestAnswer.body.requests as LinkRow[];
        setRequests(rows);
        for (const row of rows) {
          if (!row.paired || row.state !== "completed" || row.approver_device_id !== session.deviceId
              || recordedPairs.current.has(row.transfer_request_id)
              || !devices.some(d => d.device_id === row.new_device_id && d.state === "active")) continue;
          const answer = await api("POST", "/ecas/v1/devices/link/endorsement", { token: session.accessToken,
            body: { account_id: session.accountId, device_id: row.new_device_id, opaque_room_ref: null } });
          if (answer.status !== 200) { setError(t("devices.approveFailed", { code: codeOf(answer) })); return; }
          try {
            await getVault().worker.call("link-confirm-device", session.accountId, {
              deviceId: row.new_device_id, transferRequestId: row.transfer_request_id, proof: answer.body,
            });
          } catch (error) { setError(t("devices.approveFailed", { code: workerCode(error) })); return; }
          recordedPairs.current.add(row.transfer_request_id);
        }
      }
      setError(null);
    } catch {
      setError(t("common.unreachableAuth"));
    }
  }, [refused, session.accessToken, session.accountId, session.deviceId]);

  useEffect(() => {
    if (revokedCode) return;
    void load();
    const timer = window.setInterval(() => void load(), POLL_MS);
    return () => window.clearInterval(timer);
  }, [load, revokedCode]);

  const revoke = async (deviceId: string) => {
    setPending(true); setError(null);
    try {
      const answer = await api("POST", "/ecas/v1/revoke_device", { token: session.accessToken, body: { request_id: newIdempotencyKeyV7(), target_device_id: deviceId } });
      if (answer.status !== 200) {
        if (!refused(answer)) setError(t("devices.revokeFailed", { code: codeOf(answer) }));
        return;
      }
      setConfirming(null);
      await load();
    } catch {
      setError(t("common.unreachableAuth"));
    } finally {
      setPending(false);
    }
  };

  const back = <button type="button" className="back-button" aria-label={t("nav.backToList")} title={t("nav.backToList")} onClick={() => navigate("/")}>←</button>;
  if (revokedCode) {
    return <main className="app-shell list-shell">
      <header className="room-header">{back}<div><p className="eyebrow">{t("settings.eyebrow")}</p><h1>{t("devices.title")}</h1></div></header>
      <p className="device-notice notice-revoked" role="alert" data-testid="device-revoked-notice">{t("devices.revoked", { code: revokedCode })}</p>
    </main>;
  }
  return <main className="app-shell list-shell">
    <header className="room-header">
      {back}
      <div>
        <p className="eyebrow">{t("settings.eyebrow")}</p>
        <h1>{t("devices.title")}</h1>
        <p className="room-meta">{t("devices.meta", { account: session.accountId })}</p>
      </div>
    </header>
    {error && <p className="error-banner" role="alert">{error}</p>}
    {__EXINE_FULL__ ? <ApprovalPanel {...{ session, requests, refused, load, pending, setPending }} /> : <p>{t("devices.singleScope")}</p>}
    <section className="empty-list" aria-label={t("devices.listTitle")}>
      <h2>{t("devices.listTitle")}</h2>
      {devices.map((row) => <div key={row.device_id} className="device-row" data-testid={`device-row-${row.device_id}`}>
        <p><code data-testid={`device-row-id-${row.device_id}`}>{row.device_id.slice(0, 8)}</code>{row.current && <strong>{t("devices.currentSuffix")}</strong>}{row.state === "revoked" && <strong>{t("devices.revokedSuffix")}</strong>}</p>
        <p className="room-meta">{t("devices.rowTimes", { registered: formatTime(row.registered_at_ms), active: formatTime(row.last_authenticated_at_ms) })}</p>
        {!row.current && row.state === "active" && (confirming === row.device_id
          ? <p role="alert">{t("devices.revokeWarning")}
            <button type="button" className="primary-action" disabled={pending} onClick={() => void revoke(row.device_id)}>{t("devices.confirmRevoke")}</button>
            <button type="button" className="secondary-action" onClick={() => setConfirming(null)}>{t("settings.cancel")}</button>
          </p>
          : <button type="button" className="secondary-action" onClick={() => setConfirming(row.device_id)}>{t("devices.revoke")}</button>)}
      </div>)}
    </section>
    {__EXINE_FULL__ && <BackupPanel />}
  </main>;
}
