/**
 * Staggered Reconnect Manager (OPT-F7 / PATCH-F4).
 *
 * Prevents clinic-wide thundering-herd reconnect storms when shared clinic Wi-Fi recovers:
 * - Hidden tabs (`document.visibilityState === 'hidden'`): ZERO network calls on `online`.
 * - Priority 1 (active clinical/booking/queue queries): staggered random jitter `0–500 ms`.
 * - Priority 2 (secondary visible background panels): staggered random jitter `1,500–4,000 ms`,
 *   strictly bounded to concurrency `2`.
 */

import type { QueryClient, QueryKey } from "@tanstack/react-query";

export interface ReconnectTask {
  queryKey: QueryKey;
  priority: 1 | 2;
}

export interface ReconnectManagerOptions {
  queryClient: QueryClient;
  getActiveTasks: () => ReconnectTask[];
  random?: () => number;
  maxPriority2Concurrency?: number;
}

export interface ReconnectManager {
  handleOnline: () => Promise<void>;
  cancelPending: () => void;
  attach: () => () => void;
}

export function createReconnectManager(options: ReconnectManagerOptions): ReconnectManager {
  const {
    queryClient,
    getActiveTasks,
    random = Math.random,
    maxPriority2Concurrency = 2,
  } = options;

  let activeTimers: ReturnType<typeof setTimeout>[] = [];
  let cancelled = false;

  function cancelPending(): void {
    cancelled = true;
    for (const timer of activeTimers) {
      clearTimeout(timer);
    }
    activeTimers = [];
  }

  function delay(ms: number): Promise<void> {
    return new Promise((resolve) => {
      const id = setTimeout(resolve, ms);
      activeTimers.push(id);
    });
  }

  function isVisible(): boolean {
    return typeof document === "undefined" || document.visibilityState === "visible";
  }

  async function runWithConcurrency(
    tasks: ReconnectTask[],
    concurrency: number,
    minDelayMs: number,
    maxDelayMs: number,
  ): Promise<void> {
    let idx = 0;

    async function worker(): Promise<void> {
      while (idx < tasks.length) {
        if (cancelled || !isVisible()) return;
        const current = tasks[idx++];
        if (!current) return;
        const jitter = Math.floor(minDelayMs + random() * (maxDelayMs - minDelayMs));
        await delay(jitter);
        if (cancelled || !isVisible()) return;
        await queryClient.refetchQueries({
          queryKey: current.queryKey,
          type: "active",
        });
      }
    }

    const workers = Array.from(
      { length: Math.min(concurrency, tasks.length) },
      () => worker(),
    );
    await Promise.all(workers);
  }

  async function handleOnline(): Promise<void> {
    // Hidden tabs MUST perform zero reconnect refetches
    if (!isVisible()) {
      return;
    }

    cancelPending();
    cancelled = false;

    const tasks = getActiveTasks();
    const p1 = tasks.filter((t) => t.priority === 1);
    const p2 = tasks.filter((t) => t.priority === 2);

    // Priority 1: immediate staggered jitter 0–500 ms
    const p1Promise = Promise.all(
      p1.map(async (task) => {
        const jitter = Math.floor(random() * 500);
        await delay(jitter);
        if (cancelled || !isVisible()) return;
        await queryClient.refetchQueries({
          queryKey: task.queryKey,
          type: "active",
        });
      }),
    );

    // Priority 2: staggered 1,500–4,000 ms, capped concurrency = 2
    const p2Promise = runWithConcurrency(p2, maxPriority2Concurrency, 1500, 4000);

    await Promise.all([p1Promise, p2Promise]);
  }

  function attach(): () => void {
    if (typeof window === "undefined") {
      return () => {};
    }
    const onOnline = () => {
      void handleOnline();
    };
    window.addEventListener("online", onOnline);
    return () => {
      window.removeEventListener("online", onOnline);
      cancelPending();
    };
  }

  return {
    handleOnline,
    cancelPending,
    attach,
  };
}
