/**
 * PREVIEW UX-1（ALPHA-1-UX-1-20261107）U2：設定頁（P-15／P-27 的最小可用版）。
 * 帳號（設備清單、登出此設備、登出所有設備）、安全（修改解鎖口令、助記詞與備份狀態、持久儲存）、通知、關於與版本。
 * 口令只在輸入欄位的元件狀態，送出後立即清空，經 Worker 處理；不寫入網址、儲存或日誌。
 * 伺服器沒有單一設備登出端點：「登出此設備」只移除本機權杖並如實說明。未簽發；無 secure 宣稱。
 */
import { useCallback, useEffect, useState } from "react";
import type { AuthSession } from "./auth";
import { lastBackupExport } from "./backup-status";
import { APP_VERSION, BUILD_ID } from "./build-info";
import { WatcherConnectivityBanner } from "./connectivity";
import { LOCALES, setLocale, t, useLocale, type MessageKey } from "./i18n";
import { notificationPermission, setSystemNotifications, systemNotificationsEnabled, type NotificationPermissionState } from "./notify";
import { checkForUpdate, useUpdateState, type UpdateState } from "./pwa";
import { classifyAuthorityRefusal } from "./session-authority";
import { endSessionByUser, endSessionForAuthority } from "./session-control";
import { requestPersistentStorage } from "./storage-persistence";
import { setTheme, useTheme, type ThemePreference } from "./theme";
import { getVault, navigate } from "./vault";

type DeviceRow = { device_id: string; state: string; current: boolean; registered_at_ms: number };
const THEME_CHOICES: ReadonlyArray<readonly [ThemePreference, MessageKey]> = [["system", "theme.system"], ["light", "theme.light"], ["dark", "theme.dark"]];
const UPDATE_LABELS: Record<Exclude<UpdateState, "idle">, MessageKey> = { checking: "update.checking", current: "update.current", available: "update.availableShort", unavailable: "update.unavailable" };

function formatTime(ms: number, locale: string): string {
  return new Date(ms).toLocaleString(locale === "en" ? "en" : "zh-TW");
}

export function SettingsScreen({ session }: { session: AuthSession }) {
  const locale = useLocale();
  const theme = useTheme();
  const update = useUpdateState();
  const [devices, setDevices] = useState<DeviceRow[] | null>(null);
  const [devicesError, setDevicesError] = useState<string | null>(null);
  const [confirmAll, setConfirmAll] = useState(false);
  const [logoutError, setLogoutError] = useState<string | null>(null);
  const [current, setCurrent] = useState("");
  const [next, setNext] = useState("");
  const [nextConfirm, setNextConfirm] = useState("");
  const [changeStatus, setChangeStatus] = useState<{ kind: "done" | "error"; text: string } | null>(null);
  const [changing, setChanging] = useState(false);
  const [persisted, setPersisted] = useState<boolean | null>(null);
  const [notifyEnabled, setNotifyEnabled] = useState(() => systemNotificationsEnabled() && notificationPermission() === "granted");
  const [permission, setPermission] = useState<NotificationPermissionState>(() => notificationPermission());
  const backupAt = lastBackupExport(session);

  /** 伺服器即時授權拒絕：工作階段失效即回登入（本機資料保留）。回傳是否已處理。 */
  const refused = useCallback((status: number, body: Record<string, unknown>): boolean => {
    const code = typeof body.errcode === "string" ? body.errcode : "";
    if (classifyAuthorityRefusal(code) === "signed_out") {
      endSessionForAuthority(code);
      return true;
    }
    return status === 401;
  }, []);

  useEffect(() => {
    let active = true;
    void (async () => {
      try {
        const response = await fetch("/ecas/v1/devices", { headers: { authorization: `Bearer ${session.accessToken}` } });
        const body = (await response.json().catch(() => ({}))) as Record<string, unknown>;
        if (!active) return;
        if (response.status !== 200) {
          if (!refused(response.status, body)) setDevicesError(t("settings.devicesFailed", { code: typeof body.errcode === "string" ? body.errcode : `HTTP ${response.status}` }));
          return;
        }
        setDevices(Array.isArray(body.devices) ? (body.devices as DeviceRow[]) : []);
      } catch {
        if (active) setDevicesError(t("settings.devicesOffline"));
      }
    })();
    void requestPersistentStorage().then((granted) => { if (active) setPersisted(granted); });
    return () => { active = false; };
  }, [refused, session.accessToken]);

  const logoutAll = async () => {
    setLogoutError(null);
    try {
      const response = await fetch("/ecas/v1/logout_all", { method: "POST", headers: { "content-type": "application/json", authorization: `Bearer ${session.accessToken}` }, body: "{}" });
      const body = (await response.json().catch(() => ({}))) as Record<string, unknown>;
      if (response.status === 200) { endSessionByUser("all"); return; }
      if (!refused(response.status, body)) setLogoutError(t("settings.logoutAllFailed", { code: typeof body.errcode === "string" ? body.errcode : `HTTP ${response.status}` }));
    } catch {
      setLogoutError(t("settings.devicesOffline"));
    }
  };

  const changeCredential = async (event: React.FormEvent) => {
    event.preventDefault();
    const currentValue = current; const nextValue = next; const confirmValue = nextConfirm;
    setCurrent(""); setNext(""); setNextConfirm(""); setChangeStatus(null);
    if (nextValue !== confirmValue) { setChangeStatus({ kind: "error", text: t("settings.changeMismatch") }); return; }
    setChanging(true);
    const code = await getVault().changeCredential(session, currentValue, nextValue);
    setChanging(false);
    if (code === null) { setChangeStatus({ kind: "done", text: t("settings.changeDone") }); return; }
    setChangeStatus({
      kind: "error",
      text: code === "EC_EPORK_V1_AUTH_FAILED" ? t("settings.changeWrong", { code })
        : code === "EC_EPORK_V1_CREDENTIAL_INVALID" ? t("settings.changeInvalid", { code }) : t("settings.changeFailed", { code }),
    });
  };

  const toggleNotifications = async (enabled: boolean) => {
    const result = await setSystemNotifications(enabled);
    setNotifyEnabled(result);
    setPermission(notificationPermission());
  };

  const notifyText = permission === "unsupported" ? t("settings.notifyUnsupported")
    : permission === "denied" ? t("settings.notifyDenied") : notifyEnabled ? t("settings.notifyOn") : t("settings.notifyOff");

  return (
    <main className="app-shell list-shell settings-shell">
      <header className="room-header">
        <button type="button" className="back-button" aria-label={t("nav.backToList")} title={t("nav.backToList")} onClick={() => navigate("/")}>←</button>
        <div>
          <p className="eyebrow">{t("settings.eyebrow")}</p>
          <h1>{t("settings.title")}</h1>
          <p className="room-meta">{session.accountId}</p>
        </div>
      </header>
      <WatcherConnectivityBanner />

      <section className="settings-section" aria-labelledby="settings-account">
        <h2 id="settings-account">{t("settings.account")}</h2>
        <div className="settings-devices" data-testid="settings-devices">
          <h3>{t("settings.devices")}</h3>
          {devices === null && !devicesError && <p className="settings-note" role="status">{t("settings.devicesLoading")}</p>}
          {devicesError && <p className="error-banner" role="alert">{devicesError}</p>}
          {devices?.map((row) => (
            <p key={row.device_id} className="settings-device">
              <code data-sensitive="device">{row.device_id.slice(0, 8)}</code>
              {" · "}{row.current ? t("settings.deviceCurrent") : row.state === "revoked" ? t("settings.deviceRevoked") : t("settings.deviceActive")}
              {" · "}{formatTime(row.registered_at_ms, locale)}
            </p>
          ))}
          <button type="button" className="secondary-action" onClick={() => navigate("/settings/devices")}>{t("settings.manageDevices")}</button>
        </div>
        <div className="settings-actions">
          <h3>{t("settings.logoutHeading")}</h3>
          <p className="settings-note" data-testid="logout-local-note">{t("settings.logoutLocalNote")}</p>
          <button type="button" className="secondary-action" onClick={() => endSessionByUser("local")}>{t("settings.logoutLocal")}</button>
          <p className="settings-note">{t("settings.logoutAllNote")}</p>
          {confirmAll ? (
            <div className="auth-actions">
              <button type="button" className="primary-action danger-action" onClick={() => void logoutAll()}>{t("settings.logoutAllConfirm")}</button>
              <button type="button" className="secondary-action" onClick={() => setConfirmAll(false)}>{t("settings.cancel")}</button>
            </div>
          ) : (
            <button type="button" className="secondary-action" onClick={() => setConfirmAll(true)}>{t("settings.logoutAll")}</button>
          )}
          {logoutError && <p className="error-banner" role="alert">{logoutError}</p>}
        </div>
      </section>

      <section className="settings-section" aria-labelledby="settings-security">
        <h2 id="settings-security">{t("settings.security")}</h2>
        <form className="auth-form" onSubmit={(event) => void changeCredential(event)}>
          <h3>{t("settings.changeCredential")}</h3>
          <label htmlFor="settings-current-credential">{t("settings.currentCredential")}</label>
          <input id="settings-current-credential" type="password" autoComplete="off" value={current} onChange={(event) => setCurrent(event.target.value)} required />
          <label htmlFor="settings-new-credential">{t("settings.newCredential")}</label>
          <input id="settings-new-credential" type="password" autoComplete="off" value={next} onChange={(event) => setNext(event.target.value)} required />
          <label htmlFor="settings-new-credential-confirm">{t("settings.newCredentialConfirm")}</label>
          <input id="settings-new-credential-confirm" type="password" autoComplete="off" value={nextConfirm} onChange={(event) => setNextConfirm(event.target.value)} required />
          <button className="primary-action" type="submit" disabled={changing}>{changing ? t("settings.changing") : t("settings.changeSubmit")}</button>
          {changeStatus?.kind === "done" && <p className="status-line" role="status" data-testid="credential-change-status">{changeStatus.text}</p>}
          {changeStatus?.kind === "error" && <p className="error-banner" role="alert" data-testid="credential-change-error">{changeStatus.text}</p>}
        </form>
        <h3>{t("settings.phrase")}</h3>
        <p className="settings-note" data-testid="phrase-status">{t("settings.phraseStatus")}</p>
        <h3>{t("settings.backup")}</h3>
        <p className="settings-note" data-testid="backup-status">{backupAt === null ? t("settings.backupNever") : t("settings.backupLast", { time: formatTime(backupAt, locale) })}</p>
        <button type="button" className="secondary-action" onClick={() => navigate("/settings/devices")}>{t("settings.backupGo")}</button>
        {persisted !== null && <p className="settings-note" data-testid="storage-status">{persisted ? t("settings.storagePersisted") : t("settings.storageNotPersisted")}</p>}
      </section>

      <section className="settings-section" aria-labelledby="settings-notifications">
        <h2 id="settings-notifications">{t("settings.notifications")}</h2>
        <label className="settings-toggle">
          <input type="checkbox" checked={notifyEnabled} disabled={permission === "unsupported" || permission === "denied"} onChange={(event) => void toggleNotifications(event.target.checked)} />
          <span>{t("settings.notifyToggle")}</span>
        </label>
        <p className="settings-note" data-testid="notify-status">{notifyText}</p>
      </section>

      <section className="settings-section" aria-labelledby="settings-appearance">
        <h2 id="settings-appearance">{t("settings.appearance")}</h2>
        <fieldset className="settings-choices">
          <legend>{t("settings.language")}</legend>
          {LOCALES.map((option) => (
            <label key={option} className="settings-choice" lang={option}>
              <input type="radio" name="settings-language" value={option} checked={locale === option} onChange={() => setLocale(option)} />
              <span>{t(option === "en" ? "language.en" : "language.zhHant")}</span>
            </label>
          ))}
        </fieldset>
        <fieldset className="settings-choices">
          <legend>{t("settings.theme")}</legend>
          {THEME_CHOICES.map(([option, label]) => (
            <label key={option} className="settings-choice">
              <input type="radio" name="settings-theme" value={option} checked={theme === option} onChange={() => setTheme(option)} />
              <span>{t(label)}</span>
            </label>
          ))}
        </fieldset>
      </section>

      <section className="settings-section" aria-labelledby="settings-about">
        <h2 id="settings-about">{t("settings.about")}</h2>
        <p className="settings-note">{t("settings.aboutApp")}</p>
        <p>{t("settings.version")} <code data-testid="app-version">{APP_VERSION}</code></p>
        <p>{t("settings.build")} <code data-testid="app-build">{BUILD_ID}</code></p>
        <button type="button" className="secondary-action" onClick={() => void checkForUpdate()} disabled={update === "checking"}>{t("update.check")}</button>
        {update !== "idle" && <p className="settings-note" role="status" data-testid="update-status">{t(UPDATE_LABELS[update])}</p>}
      </section>
    </main>
  );
}
