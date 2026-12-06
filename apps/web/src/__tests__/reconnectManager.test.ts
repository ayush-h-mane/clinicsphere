import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { createClinicSphereQueryClient } from "../lib/queryClient";
import { createReconnectManager } from "../lib/reconnectManager";

describe("Staggered Reconnect Manager (OPT-F7 / PATCH-F4)", () => {
  beforeEach(() => {
    vi.useFakeTimers();
  });

  afterEach(() => {
    vi.useRealTimers();
    Object.defineProperty(document, "visibilityState", {
      configurable: true,
      value: "visible",
    });
  });

  it("performs ZERO network requests when tab is hidden on online event", async () => {
    Object.defineProperty(document, "visibilityState", {
      configurable: true,
      value: "hidden",
    });
    const qc = createClinicSphereQueryClient();
    const refetchSpy = vi.spyOn(qc, "refetchQueries").mockResolvedValue();

    const manager = createReconnectManager({
      queryClient: qc,
      getActiveTasks: () => [
        { queryKey: ["auth", "me"], priority: 1 },
        { queryKey: ["health", "ready"], priority: 2 },
      ],
      random: () => 0.5,
    });

    await manager.handleOnline();
    await vi.runAllTimersAsync();
    expect(refetchSpy).not.toHaveBeenCalled();
  });

  it("staggers Priority 1 (0-500ms) ahead of Priority 2 (1500-4000ms) with max concurrency 2", async () => {
    Object.defineProperty(document, "visibilityState", {
      configurable: true,
      value: "visible",
    });
    const qc = createClinicSphereQueryClient();
    const callOrder: Array<{ key: string; atMs: number }> = [];
    const startMs = Date.now();

    let inFlightP2 = 0;
    let maxInFlightP2 = 0;

    vi.spyOn(qc, "refetchQueries").mockImplementation(async (filters) => {
      const key = String(filters?.queryKey?.[0] ?? "unknown");
      callOrder.push({ key, atMs: Date.now() - startMs });
      if (key.startsWith("p2-")) {
        inFlightP2 += 1;
        maxInFlightP2 = Math.max(maxInFlightP2, inFlightP2);
        await new Promise((r) => setTimeout(r, 100));
        inFlightP2 -= 1;
      }
    });

    const manager = createReconnectManager({
      queryClient: qc,
      getActiveTasks: () => [
        { queryKey: ["p1-queue"], priority: 1 },
        { queryKey: ["p2-a"], priority: 2 },
        { queryKey: ["p2-b"], priority: 2 },
        { queryKey: ["p2-c"], priority: 2 },
        { queryKey: ["p2-d"], priority: 2 },
      ],
      random: () => 0.2, // P1 -> 100ms, P2 -> 1500 + 0.2*2500 = 2000ms
      maxPriority2Concurrency: 2,
    });

    const promise = manager.handleOnline();
    await vi.advanceTimersByTimeAsync(500);
    // Priority 1 has fired within 0-500ms; Priority 2 has NOT started yet!
    expect(callOrder.map((c) => c.key)).toEqual(["p1-queue"]);

    await vi.advanceTimersByTimeAsync(10_000);
    await promise;

    expect(callOrder).toHaveLength(5);
    expect(callOrder[0]?.key).toBe("p1-queue");
    expect(callOrder[0]!.atMs).toBeLessThanOrEqual(500);
    for (const p2Call of callOrder.slice(1)) {
      expect(p2Call.atMs).toBeGreaterThanOrEqual(1500);
    }
    expect(maxInFlightP2).toBeLessThanOrEqual(2);
  });
});
