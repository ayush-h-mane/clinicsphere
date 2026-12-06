import { useState, type FormEvent } from "react";
import { useTranslation } from "react-i18next";
import { useNavigate } from "react-router-dom";

import { ApiProblemError, authApi } from "../lib/apiClient";
import { setAuthSessionState } from "../lib/authMemory";

export function MfaChallengePage() {
  const { t } = useTranslation();
  const navigate = useNavigate();

  const [code, setCode] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  async function handleVerify(e: FormEvent) {
    e.preventDefault();
    setError(null);
    setSubmitting(true);
    try {
      const status = await authApi.mfaStatus();
      const verifiedFactor = status.factors.find((f) => f.status === "verified") ?? status.factors[0];
      if (!verifiedFactor) {
        setError("No MFA authenticator factor is enrolled for this account.");
        return;
      }
      const challenge = await authApi.mfaChallenge(verifiedFactor.id);
      const tokens = await authApi.mfaVerify(verifiedFactor.id, challenge.challenge_id, code.trim());
      setAuthSessionState({
        accessToken: tokens.access_token,
        sessionBindingToken: tokens.session_binding_token,
        aal: tokens.aal,
        mfaRequired: tokens.mfa_required,
        activeClinicId: tokens.active_clinic_id,
        activeClinicSessionVersion: tokens.active_clinic_session_version,
      });
      if (tokens.active_clinic_id) {
        navigate(`/c/${tokens.active_clinic_id}/workspace`, { replace: true });
      } else {
        navigate("/portal/home", { replace: true });
      }
    } catch (err) {
      setError(err instanceof ApiProblemError ? err.detail : "MFA verification failed.");
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <main className="cs-auth-layout">
      <section className="cs-card cs-auth-card">
        <h1>{t("auth.mfaTitle")}</h1>
        <p className="cs-muted">{t("auth.mfaHint")}</p>
        <form onSubmit={handleVerify} className="cs-form">
          <label className="cs-field">
            <span>{t("auth.mfaCode")}</span>
            <input
              type="text"
              inputMode="numeric"
              pattern="\d{6,8}"
              required
              value={code}
              onChange={(e) => setCode(e.target.value)}
            />
          </label>
          {error && <p className="cs-alert cs-alert-error" role="alert">{error}</p>}
          <button type="submit" className="cs-btn cs-btn-primary" disabled={submitting}>
            {t("auth.verifyMfa")}
          </button>
        </form>
      </section>
    </main>
  );
}
