import { useQuery } from "@tanstack/react-query";
import { useState, type FormEvent } from "react";
import { useTranslation } from "react-i18next";
import { useNavigate, useParams } from "react-router-dom";

import { ApiProblemError, authApi } from "../lib/apiClient";
import { setAuthSessionState } from "../lib/authMemory";
import { switchAppLocale, type SupportedLocale } from "../lib/i18n";
import { queryKeys } from "../lib/queryKeys";
import type { SecurityChannelController } from "../lib/securityChannel";

interface WorkspaceShellPageProps {
  contour: "clinic" | "portal" | "platform";
  securityChannel: SecurityChannelController;
}

export function WorkspaceShellPage({ contour, securityChannel }: WorkspaceShellPageProps) {
  const { t, i18n } = useTranslation();
  const navigate = useNavigate();
  const { clinicSlug } = useParams();

  const [targetClinicId, setTargetClinicId] = useState("");
  const [actionError, setActionError] = useState<string | null>(null);
  const [actionInfo, setActionInfo] = useState<string | null>(null);

  const healthQuery = useQuery({
    queryKey: queryKeys.health.ready(),
    queryFn: ({ signal }) => authApi.healthReady(signal),
    staleTime: 30_000,
  });

  const meQuery = useQuery({
    queryKey: queryKeys.auth.me(),
    queryFn: ({ signal }) => authApi.me(signal),
  });

  async function handleLogout(allDevices: boolean) {
    setActionError(null);
    try {
      if (allDevices) {
        await authApi.logoutAll();
      } else {
        await authApi.logout();
      }
    } finally {
      const ev = allDevices ? "LOGOUT_ALL" : "LOGOUT";
      securityChannel.broadcast(ev);
      await securityChannel.applyLocalEvent(ev);
      securityChannel.acknowledgeBarrier();
      navigate("/login", { replace: true });
    }
  }

  async function handleClinicSwitch(e: FormEvent) {
    e.preventDefault();
    setActionError(null);
    setActionInfo(null);
    try {
      const res = await authApi.switchActiveClinic(targetClinicId.trim());
      setAuthSessionState({
        accessToken: res.access_token,
        sessionBindingToken: res.session_binding_token,
        aal: res.aal,
        activeClinicId: res.active_clinic_id,
        activeClinicSessionVersion: res.active_clinic_session_version,
      });
      if (res.switched) {
        // Immediately notify other tabs & wipe prior clinic queries locally
        securityChannel.broadcast("CLINIC_SWITCH", res.active_clinic_session_version);
        await securityChannel.applyLocalEvent("CLINIC_SWITCH");
      }
      setActionInfo(
        res.switched
          ? `Active clinic switched to ${res.active_clinic_id}.`
          : `Clinic ${res.active_clinic_id} is already active.`,
      );
      navigate(`/c/${res.active_clinic_id}/workspace`, { replace: true });
    } catch (err) {
      setActionError(err instanceof ApiProblemError ? err.detail : "Clinic switch failed.");
    }
  }

  return (
    <div className="cs-shell">
      <header className="cs-topbar">
        <div className="cs-topbar-brand">
          <strong>{t("app.name")}</strong>
          <span className="cs-badge">{t("app.phaseBadge")}</span>
          <span className="cs-contour-pill">
            {contour === "clinic" ? `/c/${clinicSlug ?? "unknown"}` : `/${contour}`}
          </span>
        </div>
        <div className="cs-topbar-actions">
          <select
            aria-label={t("app.languageLabel")}
            value={i18n.language}
            onChange={(e) => void switchAppLocale(e.target.value as SupportedLocale)}
          >
            <option value="en">EN</option>
            <option value="kn">ಕನ್ನಡ</option>
          </select>
          <button
            type="button"
            className="cs-btn cs-btn-secondary"
            onClick={() => void handleLogout(false)}
          >
            {t("auth.signOut")}
          </button>
          <button
            type="button"
            className="cs-btn cs-btn-danger"
            onClick={() => void handleLogout(true)}
          >
            {t("auth.signOutAll")}
          </button>
        </div>
      </header>

      <main className="cs-main">
        <section className="cs-card">
          <h1>{t("workspace.foundationTitle")}</h1>
          <p className="cs-muted">{t("workspace.foundationDescription")}</p>

          <dl className="cs-meta-grid">
            <div>
              <dt>{t("workspace.healthStatus")}</dt>
              <dd>{healthQuery.data?.status ?? (healthQuery.isError ? "unavailable" : "...")}</dd>
            </div>
            <div>
              <dt>{t("workspace.activeClinicLabel")}</dt>
              <dd>{meQuery.data?.clinic_context.active_clinic_id ?? "None"}</dd>
            </div>
            <div>
              <dt>{t("workspace.sessionVersion")}</dt>
              <dd>{meQuery.data?.clinic_context.active_clinic_session_version ?? 0}</dd>
            </div>
          </dl>
        </section>

        <section className="cs-card">
          <h2>{t("workspace.switchClinicTitle")}</h2>
          <p className="cs-muted">{t("workspace.switchClinicWarning")}</p>
          <form onSubmit={handleClinicSwitch} className="cs-inline-form">
            <input
              type="text"
              required
              placeholder={t("workspace.switchClinicPlaceholder")}
              value={targetClinicId}
              onChange={(e) => setTargetClinicId(e.target.value)}
            />
            <button type="submit" className="cs-btn cs-btn-primary">
              {t("workspace.switchClinicButton")}
            </button>
          </form>
          {actionError && <p className="cs-alert cs-alert-error" role="alert">{actionError}</p>}
          {actionInfo && <p className="cs-alert cs-alert-info">{actionInfo}</p>}
        </section>
      </main>
    </div>
  );
}
