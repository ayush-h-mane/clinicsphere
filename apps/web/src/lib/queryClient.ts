/**
 * Zero-PHI In-Memory TanStack Query Client (CS-OPT-001 & PATCH-F1).
 *
 * Security & API-efficiency invariants:
 * - Zero disk/browser storage persistence (RAM only).
 * - `refetchOnWindowFocus: false` (prevents burst API storms on tab switch).
 * - `refetchOnReconnect: false` (delegated strictly to staggered ReconnectManager).
 * - NEVER retries `4xx` or `429` responses (prevents rate-limit amplification).
 */

import { QueryClient } from "@tanstack/react-query";

export interface HttpStatusError {
  status?: number;
}

export function shouldRetryRequest(failureCount: number, error: unknown): boolean {
  const status = (error as HttpStatusError | null)?.status;
  if (typeof status === "number" && (status === 429 || (status >= 400 && status < 500))) {
    return false;
  }
  return failureCount < 1;
}

export function createClinicSphereQueryClient(): QueryClient {
  return new QueryClient({
    defaultOptions: {
      queries: {
        staleTime: 60_000,
        gcTime: 5 * 60_000,
        refetchOnWindowFocus: false,
        refetchOnReconnect: false,
        refetchOnMount: true,
        retry: shouldRetryRequest,
      },
      mutations: {
        retry: false,
      },
    },
  });
}
