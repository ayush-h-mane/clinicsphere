/**
 * Strict RAM-only Authentication Token Store (ADR-08).
 *
 * Security invariants:
 * - Access JWT lives ONLY in this module-private JavaScript closure.
 * - NEVER persisted to browser storage, NEVER attached to `window`, NEVER logged.
 * - Refresh token lives exclusively in FastAPI's `HttpOnly; Secure; SameSite=Strict` cookie.
 */

export interface AuthSessionState {
  accessToken: string | null;
  sessionBindingToken: string | null;
  aal: "aal1" | "aal2" | null;
  mfaRequired: boolean;
  activeClinicId: string | null;
  activeClinicSessionVersion: number;
}

type Listener = (state: AuthSessionState) => void;

const INITIAL_STATE: AuthSessionState = {
  accessToken: null,
  sessionBindingToken: null,
  aal: null,
  mfaRequired: false,
  activeClinicId: null,
  activeClinicSessionVersion: 0,
};

let currentState: AuthSessionState = { ...INITIAL_STATE };
const listeners = new Set<Listener>();

function emit(): void {
  const snapshot = { ...currentState };
  for (const listener of listeners) {
    listener(snapshot);
  }
}

export function getAccessToken(): string | null {
  return currentState.accessToken;
}

export function getSessionBindingToken(): string | null {
  return currentState.sessionBindingToken;
}

export function getAuthSessionState(): AuthSessionState {
  return { ...currentState };
}

export function setAuthSessionState(next: Partial<AuthSessionState>): void {
  currentState = { ...currentState, ...next };
  emit();
}

export function clearAuthMemory(): void {
  currentState = { ...INITIAL_STATE };
  emit();
}

export function subscribeAuthMemory(listener: Listener): () => void {
  listeners.add(listener);
  return () => {
    listeners.delete(listener);
  };
}
