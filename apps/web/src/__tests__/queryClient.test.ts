import { describe, expect, it } from "vitest";

import { createClinicSphereQueryClient, shouldRetryRequest } from "../lib/queryClient";

describe("TanStack Query zero-storm & rate-limit retry defaults (CS-OPT-001)", () => {
  it("disables automatic refetch on window focus and raw reconnect", () => {
    const qc = createClinicSphereQueryClient();
    const defaults = qc.getDefaultOptions().queries;
    expect(defaults?.refetchOnWindowFocus).toBe(false);
    expect(defaults?.refetchOnReconnect).toBe(false);
    expect(defaults?.staleTime).toBeGreaterThanOrEqual(60_000);
  });

  it("never retries 429 or 4xx client/security errors, and bounds 5xx retries to 1", () => {
    expect(shouldRetryRequest(0, { status: 429 })).toBe(false);
    expect(shouldRetryRequest(0, { status: 401 })).toBe(false);
    expect(shouldRetryRequest(0, { status: 403 })).toBe(false);
    expect(shouldRetryRequest(0, { status: 422 })).toBe(false);
    expect(shouldRetryRequest(0, { status: 503 })).toBe(true);
    expect(shouldRetryRequest(1, { status: 503 })).toBe(false);
  });
});
