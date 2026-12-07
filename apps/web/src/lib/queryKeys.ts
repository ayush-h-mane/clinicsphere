/**
 * Deterministic contour-scoped TanStack Query Key Factory (CS-OPT-001).
 *
 * Grouping clinic-scoped keys under `['clinic', clinicId, ...]` allows immediate,
 * atomic removal of every clinic-scoped query during clinic switching or revocation.
 */

export const queryKeys = {
  health: {
    ready: () => ["health", "ready"] as const,
  },
  auth: {
    me: () => ["auth", "me"] as const,
    mfaStatus: () => ["auth", "mfa", "status"] as const,
  },
  clinic: {
    all: () => ["clinic"] as const,
    scope: (clinicId: string) => ["clinic", clinicId] as const,
    sessionCheck: (clinicId: string) => ["clinic", clinicId, "session-check"] as const,
    profile: (clinicId: string) => ["clinic", clinicId, "profile"] as const,
    members: (clinicId: string) => ["clinic", clinicId, "members"] as const,
  },
  portal: {
    all: () => ["portal"] as const,
  },
  platform: {
    all: () => ["platform"] as const,
  },
} as const;
