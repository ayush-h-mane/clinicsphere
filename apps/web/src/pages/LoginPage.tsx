import { useState, type FormEvent } from "react";
import { useTranslation } from "react-i18next";
import { useNavigate } from "react-router-dom";

import { ApiProblemError, authApi } from "../lib/apiClient";
import { setAuthSessionState } from "../lib/authMemory";
import { switchAppLocale, type SupportedLocale } from "../lib/i18n";

export function LoginPage() {
  const { t, i18n } = useTranslation();
  const navigate = useNavigate();

  const [mode, setMode] = useState<"login" | "forgot">("login");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [info, setInfo] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  async function handleLogin(e: FormEvent) {
    e.preventDefault();
    setError(null);
    setInfo(null);
    setSubmitting(true);
    try {
      const tokens = await authApi.login(email.trim(), password);
      setAuthSessionState({
        accessToken: tokens.access_token,
        sessionBindingToken: tokens.session_binding_token,
        aal: tokens.aal,
        mfaRequired: tokens.mfa_required,
        activeClinicId: tokens.active_clinic_id,
        activeClinicSessionVersion: tokens.active_clinic_session_version,
      });
      if (tokens.mfa_required) {
        navigate("/auth/mfa", { replace: true });
      } else if (tokens.active_clinic_id) {
        navigate(`/c/${tokens.active_clinic_id}/workspace`, { replace: true });
      } else {
        navigate("/portal/home", { replace: true });
      }
    } catch (err) {
      setError(err instanceof ApiProblemError ? err.detail : "Unable to sign in.");
    } finally {
      setSubmitting(false);
    }
  }

  async function handleForgot(e: FormEvent) {
    e.preventDefault();
    setError(null);
    setInfo(null);
    setSubmitting(true);
    try {
      await authApi.forgotPassword(email.trim());
      setInfo(t("auth.resetSent"));
    } catch (err) {
      setError(err instanceof ApiProblemError ? err.detail : "Unable to request reset.");
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <main className="cs-auth-layout">
      <section className="cs-card cs-auth-card">
        <header className="cs-auth-header">
          <div>
            <span className="cs-badge">{t("app.phaseBadge")}</span>
            <h1>{t("app.name")}</h1>
            <p className="cs-muted">{t("app.subtitle")}</p>
          </div>
          <label className="cs-lang-picker">
            <span>{t("app.languageLabel")}</span>
            <select
              value={i18n.language}
              onChange={(e) => void switchAppLocale(e.target.value as SupportedLocale)}
            >
              <option value="en">English</option>
              <option value="kn">ಕನ್ನಡ (Kannada)</option>
            </select>
          </label>
        </header>

        {mode === "login" ? (
          <form onSubmit={handleLogin} className="cs-form">
            <h2>{t("auth.signInTitle")}</h2>
            <label className="cs-field">
              <span>{t("auth.email")}</span>
              <input
                type="email"
                required
                autoComplete="username"
                value={email}
                onChange={(e) => setEmail(e.target.value)}
              />
            </label>
            <label className="cs-field">
              <span>{t("auth.password")}</span>
              <input
                type="password"
                required
                autoComplete="current-password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
              />
            </label>
            {error && <p className="cs-alert cs-alert-error" role="alert">{error}</p>}
            <button type="submit" className="cs-btn cs-btn-primary" disabled={submitting}>
              {t("auth.signInButton")}
            </button>
            <button
              type="button"
              className="cs-btn cs-btn-link"
              onClick={() => {
                setMode("forgot");
                setError(null);
              }}
            >
              {t("auth.forgotPassword")}
            </button>
          </form>
        ) : (
          <form onSubmit={handleForgot} className="cs-form">
            <h2>{t("auth.forgotPassword")}</h2>
            <label className="cs-field">
              <span>{t("auth.email")}</span>
              <input
                type="email"
                required
                value={email}
                onChange={(e) => setEmail(e.target.value)}
              />
            </label>
            {error && <p className="cs-alert cs-alert-error" role="alert">{error}</p>}
            {info && <p className="cs-alert cs-alert-info">{info}</p>}
            <button type="submit" className="cs-btn cs-btn-primary" disabled={submitting}>
              {t("auth.sendResetLink")}
            </button>
            <button
              type="button"
              className="cs-btn cs-btn-link"
              onClick={() => {
                setMode("login");
                setError(null);
                setInfo(null);
              }}
            >
              {t("auth.backToSignIn")}
            </button>
          </form>
        )}

        <footer className="cs-zero-phi-note">{t("security.zeroPhiNotice")}</footer>
      </section>
    </main>
  );
}
