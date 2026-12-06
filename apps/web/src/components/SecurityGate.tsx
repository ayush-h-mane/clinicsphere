import { useEffect, useState, type ReactNode } from "react";
import { useTranslation } from "react-i18next";

import type { SecurityBarrierState, SecurityChannelController } from "../lib/securityChannel";

interface SecurityGateProps {
  controller: SecurityChannelController;
  onReturnToSignIn: () => void;
  children: ReactNode;
}

/**
 * Opaque Pre-Display Security Barrier (PATCH-F1).
 *
 * When a cross-tab security event (LOGOUT, LOGOUT_ALL, CLINIC_SWITCH, SESSION_REVOKED,
 * IDLE_LOCK, MEMBERSHIP_REVOKED) arrives while a tab is visible OR hidden, this gate
 * immediately unmounts all child views so cached clinical data can never flash on screen.
 */
export function SecurityGate({ controller, onReturnToSignIn, children }: SecurityGateProps) {
  const { t } = useTranslation();
  const [barrier, setBarrier] = useState<SecurityBarrierState>(() => controller.getBarrierState());

  useEffect(() => {
    return controller.subscribeBarrier(setBarrier);
  }, [controller]);

  if (barrier.locked) {
    return (
      <main className="cs-gate" role="alertdialog" aria-modal="true" aria-labelledby="cs-gate-title">
        <div className="cs-card cs-gate-card">
          <span className="cs-badge cs-badge-warn">SECURITY BARRIER</span>
          <h1 id="cs-gate-title">{t("security.lockedTitle")}</h1>
          <p>{t("security.lockedBody", { reason: barrier.reason ?? "SECURITY_EVENT" })}</p>
          <button
            type="button"
            className="cs-btn cs-btn-primary"
            onClick={() => {
              controller.acknowledgeBarrier();
              onReturnToSignIn();
            }}
          >
            {t("security.returnToSignIn")}
          </button>
        </div>
      </main>
    );
  }

  return <>{children}</>;
}
