import { QueryClientProvider } from "@tanstack/react-query";
import { useEffect, useMemo } from "react";
import { BrowserRouter, Navigate, Route, Routes, useNavigate } from "react-router-dom";

import { SecurityGate } from "./components/SecurityGate";
import { registerApiSecurityHook } from "./lib/apiClient";
import { createClinicSphereQueryClient } from "./lib/queryClient";
import { queryKeys } from "./lib/queryKeys";
import { createReconnectManager } from "./lib/reconnectManager";
import { createSecurityChannelController } from "./lib/securityChannel";
import { LoginPage } from "./pages/LoginPage";
import { MfaChallengePage } from "./pages/MfaChallengePage";
import { ResetPasswordPage } from "./pages/ResetPasswordPage";
import { WorkspaceShellPage } from "./pages/WorkspaceShellPage";

function AppRoutes() {
  const navigate = useNavigate();

  const queryClient = useMemo(() => createClinicSphereQueryClient(), []);
  const securityChannel = useMemo(
    () => createSecurityChannelController(queryClient),
    [queryClient],
  );

  useEffect(() => {
    registerApiSecurityHook((event) => {
      securityChannel.broadcast(event);
      void securityChannel.applyLocalEvent(event);
    });

    const reconnect = createReconnectManager({
      queryClient,
      getActiveTasks: () => [
        { queryKey: queryKeys.auth.me(), priority: 1 },
        { queryKey: queryKeys.health.ready(), priority: 2 },
      ],
    });
    const detachReconnect = reconnect.attach();

    return () => {
      detachReconnect();
      securityChannel.destroy();
    };
  }, [queryClient, securityChannel]);

  return (
    <QueryClientProvider client={queryClient}>
      <SecurityGate
        controller={securityChannel}
        onReturnToSignIn={() => navigate("/login", { replace: true })}
      >
        <Routes>
          <Route path="/login" element={<LoginPage />} />
          <Route path="/auth/mfa" element={<MfaChallengePage />} />
          <Route path="/auth/reset-callback" element={<ResetPasswordPage />} />
          {/* ADR-09 Path-based multi-clinic routes */}
          <Route
            path="/c/:clinicSlug/*"
            element={<WorkspaceShellPage contour="clinic" securityChannel={securityChannel} />}
          />
          <Route
            path="/portal/*"
            element={<WorkspaceShellPage contour="portal" securityChannel={securityChannel} />}
          />
          <Route
            path="/platform/*"
            element={<WorkspaceShellPage contour="platform" securityChannel={securityChannel} />}
          />
          <Route path="*" element={<Navigate to="/login" replace />} />
        </Routes>
      </SecurityGate>
    </QueryClientProvider>
  );
}

export function App() {
  return (
    <BrowserRouter>
      <AppRoutes />
    </BrowserRouter>
  );
}
