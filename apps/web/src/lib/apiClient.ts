/**
 * Typed FastAPI HTTP Client (ADR-05 & ADR-08).
 *
 * - Communicates exclusively with FastAPI (`VITE_API_BASE_URL`), NEVER Supabase directly.
 * - Uses `credentials: 'include'` for `HttpOnly; SameSite=Strict` refresh cookies.
 * - Reads Access JWT strictly from RAM (`authMemory`).
 * - Parses RFC 7807 Problem Details and triggers security invalidation on 401/403 revocations.
 */

import { getAccessToken, getSessionBindingToken } from "./authMemory";
import type { SecurityEventType } from "./securityChannel";

export interface ProblemDetails {
  type?: string;
  code: string;
  title: string;
  status: number;
  detail: string;
  instance?: string;
  request_id?: string | null;
}

export class ApiProblemError extends Error {
  readonly status: number;
  readonly code: string;
  readonly title: string;
  readonly detail: string;
  readonly requestId: string | null;

  constructor(problem: ProblemDetails) {
    super(problem.detail || problem.title);
    this.name = "ApiProblemError";
    this.status = problem.status;
    this.code = problem.code;
    this.title = problem.title;
    this.detail = problem.detail;
    this.requestId = problem.request_id ?? null;
  }
}

export interface AuthTokenResponse {
  access_token: string;
  session_binding_token: string;
  token_type: string;
  expires_in: number;
  aal: "aal1" | "aal2";
  mfa_required: boolean;
  active_clinic_id: string | null;
  active_clinic_session_version: number;
}

export interface ActiveClinicSwitchResponse {
  access_token: string;
  session_binding_token: string;
  token_type: string;
  expires_in: number;
  aal: "aal1" | "aal2";
  active_clinic_id: string;
  active_clinic_session_version: number;
  active_clinic_switched_at: string | null;
  switched: boolean;
  other_sessions_revoked: boolean;
}

export interface UserClinicMembership {
  membership_id: string;
  clinic_id: string;
  clinic_slug: string;
  clinic_code: string;
  clinic_name: string;
  clinic_status: string;
  membership_status: string;
  auth_version: number;
  roles: string[];
  permissions: string[];
}

export interface AuthMeResponse {
  user_id: string;
  email: string;
  status: string;
  is_platform_admin: boolean;
  aal: "aal1" | "aal2";
  mfa_enforced_by_role: boolean;
  mfa_required: boolean;
  idle_timeout_minutes: number;
  profile: {
    full_name: string;
    preferred_locale: "en" | "kn";
    timezone: string;
    avatar_storage_path: string | null;
  };
  clinic_context: {
    active_clinic_id: string | null;
    active_clinic_session_version: number;
    active_clinic_switched_at: string | null;
  };
  memberships: UserClinicMembership[];
}

export interface ClinicProfileResponse {
  id: string;
  slug: string;
  clinic_code: string;
  name: string;
  legal_name: string | null;
  city: string;
  state: string;
  timezone: string;
  default_locale: "en" | "kn";
  status: string;
  dpa_accepted_at: string | null;
  dpa_version: string | null;
}

export interface ClinicMemberResponse {
  membership_id: string;
  clinic_id: string;
  user_id: string;
  email: string;
  full_name: string;
  status: "active" | "suspended" | "revoked";
  auth_version: number;
  access_revoked_at: string | null;
  joined_at: string;
  suspended_at: string | null;
  suspension_reason: string | null;
  roles: string[];
}

export interface ClinicMembersListResponse {
  clinic_id: string;
  items: ClinicMemberResponse[];
}

export interface HealthReadyResponse {
  status: string;
  checks: {
    database: string;
    rate_limiter: string;
  };
}

let onSecurityTrigger: ((event: SecurityEventType) => void) | null = null;

export function registerApiSecurityHook(
  handler: (event: SecurityEventType) => void,
): void {
  onSecurityTrigger = handler;
}

export function getApiBaseUrl(): string {
  const configured = import.meta.env.VITE_API_BASE_URL as string | undefined;
  return (configured || "http://localhost:8000").replace(/\/+$/, "");
}

function makeRequestId(): string {
  if (typeof crypto !== "undefined" && typeof crypto.randomUUID === "function") {
    return crypto.randomUUID();
  }
  return "00000000-0000-4000-8000-000000000000";
}

export async function apiRequest<T>(
  path: string,
  options: {
    method?: "GET" | "POST" | "PUT" | "PATCH" | "DELETE";
    body?: unknown;
    signal?: AbortSignal;
    skipAuthHeader?: boolean;
  } = {},
): Promise<T> {
  const { method = "GET", body, signal, skipAuthHeader = false } = options;
  const headers: Record<string, string> = {
    Accept: "application/json, application/problem+json",
    "X-Request-Id": makeRequestId(),
  };

  if (body !== undefined) {
    headers["Content-Type"] = "application/json";
  }

  if (!skipAuthHeader) {
    const token = getAccessToken();
    if (token) {
      headers["Authorization"] = `Bearer ${token}`;
    }
    const binding = getSessionBindingToken();
    if (binding) {
      headers["X-Clinic-Session"] = binding;
    }
  }

  const resp = await fetch(`${getApiBaseUrl()}${path}`, {
    method,
    credentials: "include",
    headers,
    body: body !== undefined ? JSON.stringify(body) : undefined,
    signal,
  });

  if (!resp.ok) {
    let parsed: ProblemDetails = {
      code: `HTTP_${resp.status}`,
      title: "Request failed",
      status: resp.status,
      detail: resp.statusText || "Request could not be completed.",
    };
    try {
      const json = (await resp.json()) as Partial<ProblemDetails>;
      parsed = {
        code: json.code || parsed.code,
        title: json.title || parsed.title,
        status: json.status || resp.status,
        detail: json.detail || parsed.detail,
        request_id: json.request_id ?? resp.headers.get("X-Request-Id"),
      };
    } catch {
      // Non-JSON upstream error fallback
    }

    if (onSecurityTrigger) {
      if (
        parsed.code === "SESSION_REVOKED" ||
        parsed.code === "MISSING_SESSION_BINDING" ||
        parsed.code === "INVALID_SESSION_BINDING" ||
        parsed.code === "SESSION_BINDING_MISMATCH" ||
        parsed.code === "SESSION_BINDING_EXPIRED"
      ) {
        onSecurityTrigger("SESSION_REVOKED");
      } else if (
        parsed.code === "SESSION_SUPERSEDED_BY_CLINIC_SWITCH" ||
        parsed.code === "ACTIVE_CLINIC_MISMATCH" ||
        parsed.code === "CONCURRENT_CLINIC_SWITCH"
      ) {
        onSecurityTrigger("CLINIC_SWITCH");
      } else if (parsed.code === "CLINIC_MEMBERSHIP_REQUIRED") {
        onSecurityTrigger("MEMBERSHIP_REVOKED");
      }
    }

    throw new ApiProblemError(parsed);
  }

  return (await resp.json()) as T;
}

export const authApi = {
  healthReady: (signal?: AbortSignal) =>
    apiRequest<HealthReadyResponse>("/health/ready", { signal, skipAuthHeader: true }),

  login: (email: string, password: string) =>
    apiRequest<AuthTokenResponse>("/api/v1/auth/login", {
      method: "POST",
      body: { email, password },
      skipAuthHeader: true,
    }),

  refresh: () =>
    apiRequest<AuthTokenResponse>("/api/v1/auth/refresh", {
      method: "POST",
      skipAuthHeader: true,
    }),

  forgotPassword: (email: string) =>
    apiRequest<{ status: string; message: string }>("/api/v1/auth/password/forgot", {
      method: "POST",
      body: { email },
      skipAuthHeader: true,
    }),

  resetPassword: (token_hash: string, new_password: string) =>
    apiRequest<{ status: string; message: string }>("/api/v1/auth/password/reset", {
      method: "POST",
      body: { token_hash, new_password },
      skipAuthHeader: true,
    }),

  mfaStatus: (signal?: AbortSignal) =>
    apiRequest<{
      aal: "aal1" | "aal2";
      mfa_enforced_by_role: boolean;
      mfa_required: boolean;
      factors: Array<{ id: string; factor_type: string; status: string; friendly_name?: string }>;
    }>("/api/v1/auth/mfa/status", { signal }),

  mfaChallenge: (factor_id: string) =>
    apiRequest<{ challenge_id: string; expires_at: number }>("/api/v1/auth/mfa/challenge", {
      method: "POST",
      body: { factor_id },
    }),

  mfaVerify: (factor_id: string, challenge_id: string, code: string) =>
    apiRequest<AuthTokenResponse>("/api/v1/auth/mfa/verify", {
      method: "POST",
      body: { factor_id, challenge_id, code },
    }),

  me: (signal?: AbortSignal) => apiRequest<AuthMeResponse>("/api/v1/auth/me", { signal }),

  switchActiveClinic: (clinic_id: string) =>
    apiRequest<ActiveClinicSwitchResponse>("/api/v1/auth/active-clinic", {
      method: "POST",
      body: { clinic_id },
    }),

  logout: () =>
    apiRequest<{ status: string; message: string }>("/api/v1/auth/logout", {
      method: "POST",
    }),

  logoutAll: () =>
    apiRequest<{ status: string; message: string }>("/api/v1/auth/logout-all", {
      method: "POST",
    }),
};

export const clinicApi = {
  getProfile: (clinicId: string, signal?: AbortSignal) =>
    apiRequest<ClinicProfileResponse>(`/api/v1/clinics/${clinicId}/profile`, { signal }),

  listMembers: (clinicId: string, signal?: AbortSignal) =>
    apiRequest<ClinicMembersListResponse>(`/api/v1/clinics/${clinicId}/members`, { signal }),

  updateMember: (
    clinicId: string,
    membershipId: string,
    payload: {
      status?: "active" | "suspended" | "revoked";
      role_codes?: string[];
      suspension_reason?: string;
    },
  ) =>
    apiRequest<ClinicMemberResponse>(
      `/api/v1/clinics/${clinicId}/members/${membershipId}`,
      { method: "PATCH", body: payload },
    ),
};
