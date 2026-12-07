import { useEffect, useState } from "react";
import { LinkDeviceScreen } from "./device-link";
import { t } from "./i18n";
import { PhraseSetup, RecoveryChoiceScreen } from "./recovery";
import { peekSignedOutNotice, takeSignedOutNotice } from "./session-authority";
import { peekLogoutNotice, takeLogoutNotice } from "./session-control";
import { getVault } from "./vault";

export type AuthSession = { accountId: string; deviceId: string; accessToken: string };

const SESSION_KEY = "exine:auth-session";
/** PREVIEW DEVICE-ADD-1：此瀏覽器對應的 device_id（公開識別，非憑據）；登出後保留，重新登入才能回到同一台設備。 */
const bindingKey = (accountId: string) => `exine:device-binding:${accountId}`;
export const pendingKey = (account: string) => `exine:pending-registration:${account}`;
type PendingRegistration = { deviceKey: string; deviceId: string; allocationKid: string };

async function localRegistration(account: string): Promise<string | null> {
  const result = await getVault().registrationDevice(account);
  switch (result.status) {
    case "absent": return null;
    case "found": return result.deviceId;
    case "ambiguous_or_corrupt": throw new Error(t("auth.storageConflict"));
    default: throw new Error(t("auth.storageUnknown"));
  }
}

class DamagedRegistration extends Error {
  constructor(readonly raw: string) { super(t("auth.cacheDamaged")); }
}
function validRegistration(value: Partial<PendingRegistration> | null): value is PendingRegistration {
  return !!value && typeof value.deviceId === "string" && /^[\da-f]{8}-[\da-f]{4}-4[\da-f]{3}-[89ab][\da-f]{3}-[\da-f]{12}$/iu.test(value.deviceId) &&
    typeof value.allocationKid === "string" && /^[\w.-]{1,128}$/u.test(value.allocationKid) &&
    typeof value.deviceKey === "string" && /^[\w-]{42}[AEIMQUYcgkosw048]$/u.test(value.deviceKey);
}
export function readRegistration(account: string): PendingRegistration | null {
  let raw;
  try { raw = localStorage.getItem(pendingKey(account)); } catch { throw new Error(t("auth.storageUnknown")); }
  if (raw === null) return null;
  try {
    const value = JSON.parse(raw);
    if (validRegistration(value)) return value;
  } catch { /* Preserve the exact bytes for a user-confirmed repair. */ }
  throw new DamagedRegistration(raw);
}

function requestEnrollment(account: string, password: string, pending: PendingRegistration, resumeKey: string) {
  return json("/ecas/v1/account/create", { account_id: account, password,
    device_encryption_key_public: pending.deviceKey, enrollment_resume_key: resumeKey,
    allocation_kid: pending.allocationKid, allocated_device_id: pending.deviceId });
}

export function readSession(): AuthSession | null {
  try {
    const parsed = JSON.parse(window.localStorage.getItem(SESSION_KEY) ?? "null") as Partial<AuthSession> | null;
    return parsed && typeof parsed.accountId === "string" && typeof parsed.deviceId === "string" && typeof parsed.accessToken === "string" ? parsed as AuthSession : null;
  } catch {
    return null;
  }
}

export function saveSession(session: AuthSession): void {
  window.localStorage.setItem(bindingKey(session.accountId), session.deviceId);
  window.localStorage.setItem(SESSION_KEY, JSON.stringify(session));
}
export function clearSession(): void { window.localStorage.removeItem(SESSION_KEY); }

function errorText(body: unknown, fallback: string): string {
  const code = typeof body === "object" && body !== null && "errcode" in body ? String((body as { errcode: unknown }).errcode) : "";
  if (code === "EC_ACCOUNT_ALREADY_EXISTS") return t("auth.errorAccountExists");
  if (code === "EC_AUTHENTICATION_FAILED") return t("auth.errorCredentials");
  if (code === "EC_TOTP_ENROLLMENT_INVALID" || code === "EC_LOGIN_RESTART_REQUIRED") return t("auth.errorTotpRestart");
  return code ? t("auth.errorWithCode", { message: fallback, code }) : fallback;
}

async function json(path: string, body: Record<string, unknown>): Promise<Record<string, unknown>> {
  const response = await fetch(path, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body) });
  const payload = await response.json() as unknown;
  if (!response.ok) throw Object.assign(new Error(errorText(payload, t("auth.serverRefused"))), {
    status: response.status, errcode: (payload as { errcode?: unknown } | null)?.errcode,
  });
  return payload as Record<string, unknown>;
}

export function AuthScreen({ mode: initialMode, onAuthenticated }: { mode: "login" | "register"; onAuthenticated: (session: AuthSession) => void }) {
  const [mode, setMode] = useState(initialMode);
  const [accountId, setAccountId] = useState("");
  const [password, setPassword] = useState("");
  // PREVIEW N-01b：解鎖口令只存在這兩個輸入欄位的元件狀態，交給 Worker 後立即清空；不寫入網址、儲存或日誌。
  const [credential, setCredential] = useState("");
  const [credentialConfirm, setCredentialConfirm] = useState("");
  const [totp, setTotp] = useState("");
  const [enrollment, setEnrollment] = useState<{ id: string; secret: string; deviceId: string; accountId: string } | null>(null);
  const [repair, setRepair] = useState<{account: string; raw: string} | null>(null);
  const [issuedSession, setIssuedSession] = useState<AuthSession | null>(null);
  const [attempt, setAttempt] = useState<{ id: string; accountId: string; deviceId: string } | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [pending, setPending] = useState(false);
  const [linkStart, setLinkStart] = useState<{ accountId: string; password: string } | null>(null);
  // PREVIEW RECOVERY-1：口令已交給 Worker、等待助記詞抽查的註冊；抽查通過後才以 Worker 的設備加密公鑰建立帳號。
  const [phraseStep, setPhraseStep] = useState<{ accountId: string; deviceKey: string } | null>(null);
  // PREVIEW RECOVERY-1（R4）：登入時此瀏覽器沒有本機資料 → 三選項；密碼只留在元件狀態供還原時以備份設備重新登入。
  const [recoveryStart, setRecoveryStart] = useState<{ accountId: string; typedAccountId: string; password: string; boundDevice: boolean } | null>(null);
  // PREVIEW AUTHZ-1：伺服器即時授權拒絕（logout_all、閒置等）後回到登入時，一次性明示原因（只含 EC 碼）。
  const [signedOutCode] = useState(() => (mode === "login" ? peekSignedOutNotice() : null));
  useEffect(() => { if (signedOutCode) takeSignedOutNotice(); }, [signedOutCode]);
  // PREVIEW UX-1（U2）：使用者自行登出後回到登入時的一次性說明。
  const [logoutKind] = useState(() => (mode === "login" ? peekLogoutNotice() : null));
  useEffect(() => { if (logoutKind) takeLogoutNotice(); }, [logoutKind]);

  /** 先取得伺服器指派的設備編號並落盤，之後即使建帳回應中斷也能以同一設備繼續。 */
  const createAccount = async (pendingAccount: { accountId: string; deviceKey: string }) => {
    const account = pendingAccount.accountId;
    const resumeKey = btoa(String.fromCharCode(...crypto.getRandomValues(new Uint8Array(32))))
      .replaceAll("+", "-").replaceAll("/", "_").replaceAll("=", "");
    const pending = await navigator.locks.request(pendingKey(account), async () => {
      const prior = readRegistration(account);
      if (prior || localStorage.getItem(bindingKey(account)) || await localRegistration(account)) throw new Error(t("auth.localIdentity"));
      const allocation = await json("/ecas/v1/account/enrollment/prepare", { account_id: account, enrollment_resume_key: resumeKey });
      const registration = { deviceId: allocation.device_id as string, allocationKid: allocation.allocation_kid as string, deviceKey: pendingAccount.deviceKey };
      if (!validRegistration(registration)) throw new Error(t("auth.serverRefused"));
      try {
        await getVault().commitGenesis(account, registration.deviceId, resumeKey);
      } catch (cause) {
        throw new Error(t("auth.genesisFailed", { code: cause instanceof Error ? cause.message : "EC_INVALID_REQUEST" }));
      }
      localStorage.setItem(pendingKey(account), JSON.stringify(registration));
      return registration;
    });
    const created = await requestEnrollment(account, password, pending, resumeKey);
    setPassword("");
    acceptEnrollment(created, account, pending.deviceId);
  };

  function acceptEnrollment(response: Record<string, unknown>, account: string, deviceId: string) {
    const setup = response.totp as { status?: string; secret_base32?: string } | undefined;
    if (response.account_id !== account || response.device_id !== deviceId || typeof response.enrollment_id !== "string" ||
        !response.enrollment_id || setup?.status !== "pending" || !setup.secret_base32) throw new Error(t("auth.serverRefused"));
    setEnrollment({ id: response.enrollment_id, secret: setup.secret_base32, accountId: account, deviceId });
  }

  async function repairCache() {
    if (!repair || repair.account !== accountId.trim()) return;
    setPending(true);
    try {
      await navigator.locks.request(pendingKey(repair.account), async () => {
        if (localStorage.getItem(pendingKey(repair.account)) !== repair.raw) throw new Error(t("auth.storageUnknown"));
        if (localStorage.getItem(bindingKey(repair.account)) || await localRegistration(repair.account)) throw new Error(t("auth.localIdentity"));
        if (localStorage.getItem(pendingKey(repair.account)) !== repair.raw) throw new Error(t("auth.storageUnknown"));
        localStorage.removeItem(pendingKey(repair.account));
      });
      setError(null); setRepair(null);
    } catch (cause) { setError(cause instanceof Error && cause.message === t("auth.localIdentity") ? cause.message : t("auth.storageUnknown")); }
    finally { setPending(false); }
  }

  const phraseVerified = async () => {
    const pendingAccount = phraseStep;
    if (!pendingAccount) return;
    setPending(true); setError(null);
    try { await createAccount(pendingAccount); } catch (submitError) { setError(submitError instanceof Error ? submitError.message : t("common.unreachableAuth")); }
    finally { setPhraseStep(null); setPending(false); }
  };

  const submitCredentials = async (event: React.FormEvent) => {
    event.preventDefault(); setError(null);
    if (!accountId.trim() || password.length < 8) { setError(t("auth.missingFields")); return; }
    if (mode === "register" && credential !== credentialConfirm) { setError(t("common.credentialMismatch")); return; }
    setPending(true);
    try {
      if (mode === "register") {
        const account = accountId.trim();
        const prior = readRegistration(account);
        const localDevice = await localRegistration(account);
        if (prior && localDevice === prior.deviceId) {
          const resumeKey = await getVault().unlockRegistration(account, prior.deviceId, credential);
          const resumed = await requestEnrollment(account, password, prior, resumeKey);
          acceptEnrollment(resumed, account, prior.deviceId);
          setPassword("");
          return;
        }
        // PREVIEW RECOVERY-1：建立帳號前先顯示 24 詞並五題抽查（§4.4.1 Phase 1）；未通過的種子不會建立帳號或落盤。
        if (prior || localDevice || localStorage.getItem(bindingKey(account))) throw new Error(t("auth.localIdentity"));
        const prepared = await getVault().prepareGenesis(credential).catch((cause: unknown) => {
          throw new Error(cause instanceof Error && cause.message === "EC_EPORK_V1_CREDENTIAL_INVALID"
            ? t("common.credentialRules") : t("auth.prepareFailed"));
        });
        const pendingAccount = { accountId: accountId.trim(), deviceKey: prepared.deviceKey };
        if (prepared.phraseVerified) await createAccount(pendingAccount);
        else setPhraseStep(pendingAccount);
        return;
      } else {
        const account = accountId.trim();
        // PREVIEW DEVICE-ADD-1：帶本機綁定的 device_id 回到同一台設備；綁定失效（已撤銷）或沒有綁定時，伺服器回最早的 active 設備。
        const bound = window.localStorage.getItem(bindingKey(account)) ||
          await localRegistration(account);
        const started = await json("/ecas/v1/account/login", { account_id: account, password, ...(bound ? {device_id: bound} : {}) });
        if (started.account_id !== account || !started.device_id || (bound && started.device_id !== bound) ||
            typeof started.login_attempt_id !== "string" || !started.login_attempt_id) throw new Error(t("auth.serverRefused"));
        // 此瀏覽器確定沒有該設備的信封：不繼續 TOTP（不取得他台設備的權杖）。
        // PREVIEW RECOVERY-1（R4）：改為三選項（備份匯入／助記詞＋備份／以新設備身分加入 §16 Path A），不靜默建立新身分。
        if (!await getVault().hasLocalDevice(String(started.account_id), String(started.device_id)).catch(() => { throw new Error(t("auth.storageUnknown")); })) {
          if (!__EXINE_FULL__) { setPassword(""); setError(t("devices.singleScope")); return; }
          setRecoveryStart({ accountId: String(started.account_id), typedAccountId: account, password, boundDevice: bound === String(started.device_id) });
          setPassword("");
          return;
        }
        setAttempt({ id: String(started.login_attempt_id), accountId: String(started.account_id), deviceId: String(started.device_id) });
      }
      setPassword("");
    } catch (submitError) {
      if (submitError instanceof DamagedRegistration) setRepair({ account: accountId.trim(), raw: submitError.raw });
      setError(submitError instanceof Error ? submitError.message : t("common.unreachableAuth"));
    }
    finally { setCredential(""); setCredentialConfirm(""); setPending(false); }
  };

  const submitTotp = async (event: React.FormEvent) => {
    event.preventDefault(); setError(null); if (!/^\d{6}$/u.test(totp)) { setError(t("common.totpRequired")); return; }
    setPending(true);
    try {
      let currentAttempt = attempt;
      if (enrollment) {
        const confirmed = await json("/ecas/v1/account/totp/confirm", { enrollment_id: enrollment.id, totp_code: totp }).catch(cause => {
          setEnrollment(null);
          throw cause;
        });
        setEnrollment(null);
        if (confirmed.enrollment_status !== "active" || confirmed.account_id !== enrollment.accountId || confirmed.device_id !== enrollment.deviceId ||
            typeof confirmed.login_attempt_id !== "string" || !confirmed.login_attempt_id) throw new Error(t("auth.loginExpired"));
        currentAttempt = { id: String(confirmed.login_attempt_id), accountId: String(confirmed.account_id), deviceId: String(confirmed.device_id) };
        setAttempt(currentAttempt);
      }
      if (!currentAttempt) throw new Error(t("auth.loginExpired"));
      const issued = await json("/ecas/v1/account/totp/final", { login_attempt_id: currentAttempt.id, totp_code: totp });
      setAttempt(null);
      if (issued.token_type !== "Bearer" || typeof issued.access_token !== "string" || !issued.access_token) throw new Error(t("auth.loginExpired"));
      const session = { accountId: currentAttempt.accountId, deviceId: currentAttempt.deviceId, accessToken: issued.access_token };
      setIssuedSession(session);
      saveSession(session);
      onAuthenticated(session);
    } catch (submitError) {
      if ((submitError as {errcode?: unknown})?.errcode === "EC_LOGIN_RESTART_REQUIRED") {
        setAttempt(null);
        setMode("login");
      }
      setError(submitError instanceof Error ? submitError.message : t("auth.verifyFailed"));
    }
    finally { setTotp(""); setPending(false); }
  };

  const needsTotp = Boolean(enrollment || attempt);
  if (issuedSession) return <main><p role="alert">{error}</p><button onClick={() => {
    try { saveSession(issuedSession); onAuthenticated(issuedSession); } catch { setError(t("auth.storageUnknown")); }
  }}>{t("auth.continue")}</button></main>;
  if (__EXINE_FULL__ && linkStart) return <LinkDeviceScreen initial={linkStart} onStarted={() => setLinkStart({ accountId: linkStart.accountId, password: "" })} onLinked={onAuthenticated} />;
  if (__EXINE_FULL__ && recoveryStart) {
    return <RecoveryChoiceScreen login={{ accountId: recoveryStart.accountId, password: recoveryStart.password }} boundDevice={recoveryStart.boundDevice}
      onLink={() => { setLinkStart({ accountId: recoveryStart.typedAccountId, password: recoveryStart.password }); setRecoveryStart(null); }}
      onRestored={onAuthenticated} />;
  }
  return <main className="auth-shell" aria-labelledby="auth-title">
    <p className="eyebrow">EXINE · ECAS</p>
    <h1 id="auth-title">{mode === "login" ? t("auth.loginTitle") : t("auth.registerTitle")}</h1>
    <p className="auth-summary">{t("auth.summary")}</p>
    {signedOutCode && <p className="device-notice notice-signed-out" role="alert" data-testid="signed-out-notice">
      {t("auth.signedOutNotice", { code: signedOutCode })}
    </p>}
    {logoutKind && <p className="status-line" role="status" data-testid="logout-notice">
      {logoutKind === "all" ? t("logout.noticeAll") : t("logout.noticeLocal")}
    </p>}
    {phraseStep && !needsTotp ? <PhraseSetup onVerified={() => void phraseVerified()} /> : !needsTotp ? <form className="auth-form" onSubmit={(event) => void submitCredentials(event)}>
      <label htmlFor="account-id">{t("common.accountLabel")}</label><input id="account-id" value={accountId} onChange={(event) => setAccountId(event.target.value)} autoComplete="username" required />
      <label htmlFor="account-password">{t("auth.passwordLabel")}</label><input id="account-password" type="password" value={password} onChange={(event) => setPassword(event.target.value)} autoComplete={mode === "login" ? "current-password" : "new-password"} required minLength={8} />
      {mode === "register" && <>
        <label htmlFor="unlock-credential">{t("common.credentialRulesLabel")}</label>
        <input id="unlock-credential" type="password" value={credential} onChange={(event) => setCredential(event.target.value)} autoComplete="off" required />
        <label htmlFor="unlock-credential-confirm">{t("common.credentialConfirmLabel")}</label>
        <input id="unlock-credential-confirm" type="password" value={credentialConfirm} onChange={(event) => setCredentialConfirm(event.target.value)} autoComplete="off" required />
        <p className="auth-summary">{t("auth.registerCredentialSummary")} {t("auth.resumeRegistration")}</p>
      </>}
      <button className="primary-action" type="submit" disabled={pending}>{pending ? t("common.processing") : t("auth.continue")}</button>
    </form> : <form className="auth-form" onSubmit={(event) => void submitTotp(event)}>
      {enrollment && <p className="totp-secret" role="note">{t("auth.totpSecretNote")}<code>{enrollment.secret}</code></p>}
      <label htmlFor="totp-code">{t("common.totpLabel")}</label><input id="totp-code" inputMode="numeric" pattern="[0-9]{6}" maxLength={6} value={totp} onChange={(event) => setTotp(event.target.value.replace(/\D/gu, "").slice(0, 6))} autoFocus required />
      <button className="primary-action" type="submit" disabled={pending}>{pending ? t("common.verifying") : t("auth.verifyAndSignIn")}</button>
    </form>}
    {error && <p className="error-banner" role="alert">{error}</p>}
    {repair?.account === accountId.trim() && <button data-testid="registration-repair" disabled={pending} onClick={() => void repairCache()}>{t("auth.cacheRepair")}</button>}
    <p className="auth-switch">{mode === "login" ? <a href="/auth/register">{t("auth.createAccountLink")}</a> : <a href="/auth/login">{t("auth.haveAccountLink")}</a>}</p>
  </main>;
}

export function AuthLanding({ onNavigate }: { onNavigate: (mode: "login" | "register") => void }) {
  return <main className="auth-shell" aria-labelledby="welcome-title"><p className="eyebrow">{t("landing.eyebrow")}</p><h1 id="welcome-title">{t("landing.title")}</h1><p className="auth-summary">{t("landing.summary")}</p><div className="auth-actions"><button className="primary-action" onClick={() => onNavigate("login")}>{t("landing.login")}</button><button className="secondary-action" onClick={() => onNavigate("register")}>{t("landing.register")}</button></div></main>;
}
