import { useState, type FormEvent } from "react";
import { useTranslation } from "react-i18next";
import { useNavigate, useSearchParams } from "react-router-dom";

import { ApiProblemError, authApi } from "../lib/apiClient";

export function ResetPasswordPage() {
  const { t } = useTranslation();
  const navigate = useNavigate();
  const [params] = useSearchParams();
  const tokenHash = params.get("token_hash") ?? "";

  const [newPassword, setNewPassword] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [done, setDone] = useState(false);
  const [submitting, setSubmitting] = useState(false);

  async function handleSubmit(e: FormEvent) {
    e.preventDefault();
    setError(null);
    setSubmitting(true);
    try {
      await authApi.resetPassword(tokenHash, newPassword);
      setDone(true);
    } catch (err) {
      setError(err instanceof ApiProblemError ? err.detail : "Password reset failed.");
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <main className="cs-auth-layout">
      <section className="cs-card cs-auth-card">
        <h1>{t("auth.resetTitle")}</h1>
        {done ? (
          <div className="cs-form">
            <p className="cs-alert cs-alert-info">
              Password updated and all prior sessions were revoked.
            </p>
            <button
              type="button"
              className="cs-btn cs-btn-primary"
              onClick={() => navigate("/login", { replace: true })}
            >
              {t("auth.backToSignIn")}
            </button>
          </div>
        ) : (
          <form onSubmit={handleSubmit} className="cs-form">
            <label className="cs-field">
              <span>{t("auth.newPassword")}</span>
              <input
                type="password"
                minLength={12}
                required
                value={newPassword}
                onChange={(e) => setNewPassword(e.target.value)}
              />
            </label>
            {error && <p className="cs-alert cs-alert-error" role="alert">{error}</p>}
            <button
              type="submit"
              className="cs-btn cs-btn-primary"
              disabled={submitting || !tokenHash}
            >
              {t("auth.confirmReset")}
            </button>
          </form>
        )}
      </section>
    </main>
  );
}
