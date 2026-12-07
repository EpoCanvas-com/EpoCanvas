import { useCallback, useEffect, useRef, useState } from "react";
import { saveSession, type AuthSession } from "./auth";
import { t, type MessageKey } from "./i18n";
import { getVault } from "./vault";

// ── PREVIEW — ALPHA-1-RECOVERY-1-20261107：助記詞顯示／抽查（R1）與忘記口令重設（R2）介面 ─────────────────────────────
// §4.4 L4995-L5031 Controlled Ephemeral Export：24 詞只存在本元件狀態，進入抽查、通過、失敗或離開畫面即清空並移除節點；
// 不寫網址、Web Storage、日誌，沒有任何複製到剪貼簿的控制。§4.4.1 L5089-L5097：60 秒軟上限，抽查期間暫停、返回才續。
// 抽查答案只在 Worker；答錯由 Worker 換新助記詞（Foolproof Reset）。未簽發；無 secure 宣稱。
// PREVIEW UX-1（U4）：介面字串改由 i18n 字典提供（繁中原句不變）。

type Prompt = { position: number; choices: string[] };
type Phase = "loading" | "show" | "expired" | "quiz" | "checking";

function codeOf(error: unknown): string {
  return error instanceof Error && /^EC_[A-Z0-9_]+$/u.test(error.message) ? error.message : "EC_WORKER_KEYREF_INVALIDATED";
}

export function PhraseSetup({ onVerified }: { onVerified: () => void }) {
  const vault = getVault();
  const [phase, setPhase] = useState<Phase>("loading");
  const [words, setWords] = useState<string[] | null>(null);
  const [prompts, setPrompts] = useState<Prompt[]>([]);
  const [answers, setAnswers] = useState<Record<number, string>>({});
  const [remainingMs, setRemainingMs] = useState(60_000);
  const [failure, setFailure] = useState<string | null>(null);
  const softCap = useRef(60_000);

  const reveal = useCallback(async (restartTimer: boolean) => {
    setPhase("loading");
    try {
      const shown = await vault.showPhrase();
      softCap.current = shown.softCapMs;
      if (restartTimer) setRemainingMs(shown.softCapMs);
      setWords(shown.words);
      setPhase("show");
    } catch (error) {
      setFailure(t("phrase.showFailed", { code: codeOf(error) }));
    }
  }, [vault]);

  useEffect(() => { void reveal(true); }, [reveal]);

  // 軟上限只在顯示階段倒數；到時移除詞節點並清空元件內的詞，可自行選擇重新顯示或開始抽查。
  useEffect(() => {
    if (phase !== "show") return undefined;
    const timer = window.setInterval(() => setRemainingMs((value) => Math.max(0, value - 1_000)), 1_000);
    return () => window.clearInterval(timer);
  }, [phase]);
  useEffect(() => {
    if (phase === "show" && remainingMs === 0) { setWords(null); setPhase("expired"); }
  }, [phase, remainingMs]);

  const startQuiz = async () => {
    setWords(null);
    setFailure(null);
    setPhase("loading");
    try {
      const quiz = await vault.startPhraseQuiz();
      setAnswers({});
      setPrompts(quiz.prompts);
      setPhase("quiz");
    } catch (error) {
      setFailure(t("phrase.quizStartFailed", { code: codeOf(error) }));
    }
  };

  const backOut = () => {
    setPrompts([]); setAnswers({});
    if (remainingMs > 0) void reveal(false); else setPhase("expired");
  };

  const submit = async (event: React.FormEvent) => {
    event.preventDefault();
    if (prompts.some((prompt) => !answers[prompt.position])) { setFailure(t("phrase.quizIncomplete")); return; }
    const picked = prompts.map((prompt) => answers[prompt.position]);
    setPrompts([]); setAnswers({});
    setPhase("checking");
    try {
      await vault.answerPhraseQuiz(picked);
      setFailure(null);
      onVerified();
    } catch (error) {
      const code = codeOf(error);
      setFailure(code === "EC_MNEMONIC_VERIFICATION_FAILED" ? t("phrase.quizFailedReset", { code }) : t("phrase.quizFailed", { code }));
      if (code === "EC_MNEMONIC_VERIFICATION_FAILED") void reveal(true);
    }
  };

  const seconds = Math.ceil(remainingMs / 1_000);
  return <section className="phrase-setup" data-testid="phrase-setup" data-phrase-phase={phase} aria-labelledby="phrase-title">
    <h2 id="phrase-title">{t("phrase.title")}</h2>
    <p className="auth-summary">{t("phrase.summary")}</p>
    {phase === "show" && words && <>
      <p className="phrase-timer" data-testid="phrase-timer" role="status" aria-live="off">{t("phrase.timer", { seconds })}</p>
      <ol className="phrase-grid" aria-label={t("phrase.gridLabel")}>
        {words.map((word, index) => <li key={index} data-testid="phrase-word"><span className="phrase-index">{index + 1}</span><span data-testid="phrase-word-text">{word}</span></li>)}
      </ol>
      <button type="button" className="primary-action" onClick={() => void startQuiz()}>{t("phrase.startQuiz")}</button>
    </>}
    {phase === "expired" && <>
      <p className="auth-summary" data-testid="phrase-expired">{t("phrase.expired")}</p>
      <div className="auth-actions">
        <button type="button" className="secondary-action" onClick={() => void reveal(true)}>{t("phrase.showAgain")}</button>
        <button type="button" className="primary-action" onClick={() => void startQuiz()}>{t("phrase.startQuiz")}</button>
      </div>
    </>}
    {phase === "quiz" && <form className="auth-form phrase-quiz" onSubmit={(event) => void submit(event)}>
      <p className="auth-summary">{t("phrase.quizIntro")}</p>
      {prompts.map((prompt) => <fieldset key={prompt.position} data-testid="phrase-quiz-prompt" data-position={prompt.position}>
        <legend>{t("phrase.quizLegend", { position: prompt.position })}</legend>
        {prompt.choices.map((choice) => <label key={choice} className="phrase-choice">
          <input type="radio" name={`phrase-quiz-${prompt.position}`} value={choice} checked={answers[prompt.position] === choice} onChange={() => setAnswers((current) => ({ ...current, [prompt.position]: choice }))} />
          <span data-testid="phrase-quiz-choice">{choice}</span>
        </label>)}
      </fieldset>)}
      <div className="auth-actions">
        <button type="button" className="secondary-action" onClick={backOut}>{t("phrase.backToPhrase")}</button>
        <button type="submit" className="primary-action">{t("phrase.submitQuiz")}</button>
      </div>
    </form>}
    {(phase === "loading" || phase === "checking") && <p className="auth-summary" role="status">{t("common.processing")}</p>}
    {failure && <p className="error-banner" role="alert">{failure}</p>}
  </section>;
}

/** R2：VaultGate 的「忘記口令」表單。助記詞與新口令只在欄位狀態，送出後立即清空。 */
export function PhraseResetForm({ session, onCancel }: { session: AuthSession; onCancel: () => void }) {
  const vault = getVault();
  const [phrase, setPhrase] = useState("");
  const [credential, setCredential] = useState("");
  const [confirm, setConfirm] = useState("");
  const [mismatch, setMismatch] = useState(false);
  const [retryAfterMs, setRetryAfterMs] = useState(0);
  const [pending, setPending] = useState(false);

  const refreshThrottle = useCallback(async () => setRetryAfterMs(await vault.recoveryRetryAfterMs(session)), [session, vault]);
  useEffect(() => { void refreshThrottle(); }, [refreshThrottle]);
  useEffect(() => {
    if (retryAfterMs <= 0) return undefined;
    const timer = window.setTimeout(() => void refreshThrottle(), Math.min(retryAfterMs, 1_000));
    return () => window.clearTimeout(timer);
  }, [refreshThrottle, retryAfterMs]);

  const submit = async (event: React.FormEvent) => {
    event.preventDefault();
    const values = { phrase, credential, confirm };
    setPhrase(""); setCredential(""); setConfirm("");
    if (values.credential !== values.confirm) { setMismatch(true); return; }
    setMismatch(false);
    setPending(true);
    try {
      const code = await vault.resetWithPhrase(session, values.phrase, values.credential);
      if (code) await refreshThrottle();
    } finally {
      setPending(false);
    }
  };

  const seconds = Math.ceil(retryAfterMs / 1_000);
  return <form className="auth-form" onSubmit={(event) => void submit(event)} data-testid="recovery-reset-form">
    <p className="auth-summary">{t("reset.summary")}</p>
    <label htmlFor="reset-phrase">{t("common.phraseInputLabel")}</label>
    <textarea id="reset-phrase" rows={4} value={phrase} onChange={(event) => setPhrase(event.target.value)} autoComplete="off" autoCapitalize="none" autoCorrect="off" spellCheck={false} required />
    <label htmlFor="reset-credential">{t("settings.newCredential")}</label>
    <input id="reset-credential" type="password" value={credential} onChange={(event) => setCredential(event.target.value)} autoComplete="off" required />
    <label htmlFor="reset-credential-confirm">{t("settings.newCredentialConfirm")}</label>
    <input id="reset-credential-confirm" type="password" value={confirm} onChange={(event) => setConfirm(event.target.value)} autoComplete="off" required />
    {mismatch && <p className="error-banner" role="alert">{t("settings.changeMismatch")}</p>}
    {retryAfterMs > 0 && <p className="auth-summary" data-testid="recovery-throttle" role="status">{t("reset.throttle", { seconds })}</p>}
    <div className="auth-actions">
      <button type="button" className="secondary-action" onClick={onCancel}>{t("reset.backToUnlock")}</button>
      <button type="submit" className="primary-action" disabled={pending || retryAfterMs > 0}>{t("reset.submit")}</button>
    </div>
  </form>;
}

// ── PREVIEW — ALPHA-1-RECOVERY-1-20261107：加密備份匯出（R3）與儲存遺失後的恢復（R4）介面 ────────────────────────────
// 匯出只交出密文：.epbak（由恢復金鑰衍生的 BEK 加密，§15.1）與以目前口令新封裝的 .epork（§15.5 Form B）。
// 匯入在 Worker 內完整驗證後才寫入空儲存；登入流程中的還原先解密備份取得 device_id，再以該設備完成 TOTP，不改設備身分。

const RESTORE_REASONS: Record<string, MessageKey> = {
  EC_EPORK_V1_FORMAT_INVALID: "restore.reasonFormat",
  EC_EPORK_V1_AUTH_FAILED: "restore.reasonAuth",
  EC_EPORK_V1_CREDENTIAL_INVALID: "restore.reasonCredential",
  EC_MNEMONIC_VERIFICATION_FAILED: "restore.reasonPhrase",
  EC_DEVICE_NOT_FOUND: "restore.reasonDevice",
  EC_INVALID_REQUEST: "restore.reasonState",
};
const restoreMessage = (code: string) => t("restore.message", { reason: t(RESTORE_REASONS[code] ?? "restore.reasonGeneric"), code });

function backupStamp(ms: number): string {
  const date = new Date(ms);
  const pad = (value: number) => String(value).padStart(2, "0");
  return `${date.getFullYear()}${pad(date.getMonth() + 1)}${pad(date.getDate())}-${pad(date.getHours())}${pad(date.getMinutes())}${pad(date.getSeconds())}`;
}

/** 設備管理頁的「加密備份」區塊。下載連結由使用者自行點擊（不自動觸發多檔下載）。 */
export function BackupPanel() {
  const vault = getVault();
  const [credential, setCredential] = useState("");
  const [pending, setPending] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [files, setFiles] = useState<Array<{ name: string; label: string; url: string }>>([]);
  useEffect(() => () => { for (const file of files) URL.revokeObjectURL(file.url); }, [files]);

  const submit = async (event: React.FormEvent) => {
    event.preventDefault();
    const value = credential;
    setCredential(""); setError(null); setPending(true);
    try {
      const exported = await vault.exportBackup(value);
      const stamp = backupStamp(exported.timestampMs);
      const link = (bytes: Uint8Array) => URL.createObjectURL(new Blob([bytes as unknown as BlobPart], { type: "application/octet-stream" }));
      setFiles([
        { name: `exine-backup-${stamp}.epbak`, label: t("backup.fileEpbak"), url: link(exported.epbak) },
        { name: `exine-backup-${stamp}.epork`, label: t("backup.fileEpork"), url: link(exported.epork) },
      ]);
    } catch (cause) {
      const code = codeOf(cause);
      setFiles([]);
      setError(code === "EC_EPORK_V1_AUTH_FAILED" ? t("backup.wrongCredential", { code }) : t("backup.exportFailed", { code }));
    } finally {
      setPending(false);
    }
  };

  return <section className="empty-list" aria-labelledby="backup-title" data-testid="backup-panel">
    <h2 id="backup-title">{t("backup.title")}</h2>
    <p className="room-meta">{t("backup.summary")}</p>
    <form className="auth-form" onSubmit={(event) => void submit(event)}>
      <label htmlFor="backup-credential">{t("settings.currentCredential")}</label>
      <input id="backup-credential" type="password" autoComplete="off" value={credential} onChange={(event) => setCredential(event.target.value)} required />
      <button className="primary-action" type="submit" disabled={pending}>{pending ? t("backup.exporting") : t("backup.export")}</button>
    </form>
    {files.length > 0 && <div data-testid="backup-exported" role="status">
      <p className="room-meta">{t("backup.ready")}</p>
      {files.map((file) => <p key={file.name}><a href={file.url} download={file.name}>{file.label}</a></p>)}
    </div>}
    {error && <p className="error-banner" role="alert">{error}</p>}
  </section>;
}

export type RestoreKind = "epork" | "phrase";
type RestoreTarget = { kind: "session"; session: AuthSession } | { kind: "login"; accountId: string; password: string };

async function postJson(path: string, body: Record<string, unknown>): Promise<{ status: number; body: Record<string, unknown> }> {
  const response = await fetch(path, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body) });
  return { status: response.status, body: (await response.json().catch(() => ({}))) as Record<string, unknown> };
}

/**
 * 從備份還原：session 目標（VaultGate，已登入但本機資料不見）直接寫入；login 目標（登入時此瀏覽器沒有本機資料）
 * 先解密取得備份的 device_id，再以該設備登入並完成 TOTP 後寫入。失敗一律不改變儲存。
 */
export function RestoreForm({ kind, target, onRestored, onCancel }: { kind: RestoreKind; target: RestoreTarget; onRestored: (session: AuthSession) => void; onCancel: () => void }) {
  const vault = getVault();
  const [epbakFile, setEpbakFile] = useState<File | null>(null);
  const [eporkFile, setEporkFile] = useState<File | null>(null);
  const [phrase, setPhrase] = useState("");
  const [credential, setCredential] = useState("");
  const [confirm, setConfirm] = useState("");
  const [totp, setTotp] = useState("");
  const [attempt, setAttempt] = useState<{ id: string; accountId: string; deviceId: string } | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [pending, setPending] = useState(false);
  const accountId = target.kind === "session" ? target.session.accountId : target.accountId;
  useEffect(() => () => vault.cancelRestore(), [vault]);

  const finish = async (session: AuthSession) => {
    await vault.commitRestore(session);
    onRestored(session);
  };

  const submit = async (event: React.FormEvent) => {
    event.preventDefault();
    const values = { phrase, credential, confirm };
    setPhrase(""); setCredential(""); setConfirm(""); setError(null);
    if (kind === "phrase" && values.credential !== values.confirm) { setError(t("settings.changeMismatch")); return; }
    if (!epbakFile || (kind === "epork" && !eporkFile)) { setError(t("restore.chooseFile")); return; }
    setPending(true);
    try {
      const opened = await vault.openBackup({
        epbak: new Uint8Array(await epbakFile.arrayBuffer()),
        ...(kind === "epork" ? { epork: new Uint8Array(await eporkFile!.arrayBuffer()) } : { phrase: values.phrase }),
        credential: values.credential,
        accountId,
        ...(target.kind === "session" ? { deviceId: target.session.deviceId } : {}),
      });
      if (target.kind === "session") { await finish(target.session); return; }
      const started = await postJson("/ecas/v1/account/login", { account_id: target.accountId, password: target.password, device_id: opened.deviceId });
      if (started.status !== 200) {
        vault.cancelRestore();
        setError(t("restore.deviceGone", { code: typeof started.body.errcode === "string" ? started.body.errcode : started.status }));
        return;
      }
      setAttempt({ id: String(started.body.login_attempt_id), accountId: String(started.body.account_id), deviceId: String(started.body.device_id) });
    } catch (cause) {
      setError(restoreMessage(codeOf(cause)));
    } finally {
      setPending(false);
    }
  };

  const submitTotp = async (event: React.FormEvent) => {
    event.preventDefault();
    if (!attempt || !/^\d{6}$/u.test(totp)) { setError(t("common.totpRequired")); return; }
    setPending(true); setError(null);
    try {
      const issued = await postJson("/ecas/v1/account/totp/final", { login_attempt_id: attempt.id, totp_code: totp });
      if (issued.status !== 200) { setError(t("restore.totpInvalid", { code: typeof issued.body.errcode === "string" ? issued.body.errcode : issued.status })); return; }
      const session = { accountId: attempt.accountId, deviceId: attempt.deviceId, accessToken: String(issued.body.access_token) };
      saveSession(session);
      await finish(session);
    } catch (cause) {
      setError(restoreMessage(codeOf(cause)));
    } finally {
      setPending(false);
    }
  };

  return <section className="auth-form restore-form" data-testid="restore-form" data-restore-mode={kind}>
    {attempt ? <form className="restore-step" onSubmit={(event) => void submitTotp(event)}>
      <p className="auth-summary">{t("restore.verified")}</p>
      <label htmlFor="restore-totp">{t("common.totpLabel")}</label>
      <input id="restore-totp" inputMode="numeric" pattern="[0-9]{6}" maxLength={6} value={totp} onChange={(event) => setTotp(event.target.value.replace(/\D/gu, "").slice(0, 6))} autoFocus required />
      <button className="primary-action" type="submit" disabled={pending}>{pending ? t("restore.restoring") : t("restore.verifyAndRestore")}</button>
    </form> : <form className="restore-step" onSubmit={(event) => void submit(event)}>
      <p className="auth-summary">{t("restore.intro", { intro: kind === "epork" ? t("restore.introEpork") : t("restore.introPhrase") })}</p>
      <label htmlFor="restore-epbak">{t("restore.epbakLabel")}</label>
      <input id="restore-epbak" type="file" accept=".epbak" onChange={(event) => setEpbakFile(event.target.files?.[0] ?? null)} required />
      {kind === "epork" ? <>
        <label htmlFor="restore-epork">{t("restore.eporkLabel")}</label>
        <input id="restore-epork" type="file" accept=".epork" onChange={(event) => setEporkFile(event.target.files?.[0] ?? null)} required />
        <label htmlFor="restore-credential">{t("restore.exportCredentialLabel")}</label>
        <input id="restore-credential" type="password" autoComplete="off" value={credential} onChange={(event) => setCredential(event.target.value)} required />
      </> : <>
        <label htmlFor="restore-phrase">{t("common.phraseInputLabel")}</label>
        <textarea id="restore-phrase" rows={4} value={phrase} onChange={(event) => setPhrase(event.target.value)} autoComplete="off" autoCapitalize="none" autoCorrect="off" spellCheck={false} required />
        <label htmlFor="restore-new-credential">{t("restore.newCredentialLabel")}</label>
        <input id="restore-new-credential" type="password" autoComplete="off" value={credential} onChange={(event) => setCredential(event.target.value)} required />
        <label htmlFor="restore-new-credential-confirm">{t("settings.newCredentialConfirm")}</label>
        <input id="restore-new-credential-confirm" type="password" autoComplete="off" value={confirm} onChange={(event) => setConfirm(event.target.value)} required />
      </>}
      <div className="auth-actions">
        <button type="button" className="secondary-action" onClick={onCancel} disabled={pending}>{t("common.back")}</button>
        <button type="submit" className="primary-action" disabled={pending}>{pending ? t("common.verifying") : t("restore.decryptAndRestore")}</button>
      </div>
    </form>}
    {error && <p className="error-banner" role="alert">{error}</p>}
  </section>;
}

/** R4 的三個明確選項；不提供任何靜默建立新身分的路徑。 */
export function RecoveryOptions({ onChoose }: { onChoose: (choice: RestoreKind | "link") => void }) {
  return <div className="auth-actions recovery-options">
    <button type="button" className="primary-action" onClick={() => onChoose("epork")}>{t("recovery.optionBackup")}</button>
    <button type="button" className="secondary-action" onClick={() => onChoose("phrase")}>{t("recovery.optionPhrase")}</button>
    <button type="button" className="secondary-action" onClick={() => onChoose("link")}>{t("recovery.optionLink")}</button>
  </div>;
}

/** 登入時此瀏覽器沒有該帳號的本機資料：三選項。boundDevice＝此瀏覽器先前是這台設備（本機資料遺失）。 */
export function RecoveryChoiceScreen({ login, boundDevice, onLink, onRestored }: { login: { accountId: string; password: string }; boundDevice: boolean; onLink: () => void; onRestored: (session: AuthSession) => void }) {
  const [kind, setKind] = useState<RestoreKind | null>(null);
  return <main className="auth-shell" aria-labelledby="recovery-title" data-testid="recovery-choice">
    <p className="eyebrow">{t("vault.eyebrow")}</p>
    <h1 id="recovery-title">{t("recovery.title")}</h1>
    <p className="auth-summary">{t("recovery.summary", { lead: boundDevice ? t("recovery.boundSummary") : t("recovery.unboundSummary") })}</p>
    {kind ? <RestoreForm kind={kind} target={{ kind: "login", ...login }} onRestored={onRestored} onCancel={() => setKind(null)} />
      : <RecoveryOptions onChoose={(choice) => (choice === "link" ? onLink() : setKind(choice))} />}
    <p className="auth-switch"><a href="/auth/login">{t("common.backToLogin")}</a></p>
  </main>;
}
