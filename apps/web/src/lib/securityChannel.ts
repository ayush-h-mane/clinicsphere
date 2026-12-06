/**
 * Cross-Tab Zero-PHI Cache Invalidation & Hidden-Tab Pre-Display Barrier (PATCH-F1).
 *
 * Invariants:
 * - Uses `BroadcastChannel('clinicsphere:security-events')` with strict Zod `.strict()` schema.
 * - Payload NEVER contains tokens, emails, patient IDs, names, or clinic names!
 * - Any received event IMMEDIATELY cancels in-flight queries and wipes cached memory.
 * - Under Owner-modified ADR-03, `CLINIC_SWITCH` clears clinic-scoped data AND invalidates
 *   the receiving tab's RAM session so two tabs cannot operate on conflicting clinics.
 * - Hidden tabs (`document.visibilityState === 'hidden'`) immediately engage a pre-display
 *   lock barrier BEFORE the user switches back, ensuring cached PHI never flashes on screen.
 */

import type { QueryClient } from "@tanstack/react-query";
import { z } from "zod";

import { clearAuthMemory } from "./authMemory";

export const SECURITY_CHANNEL_NAME = "clinicsphere:security-events";

export const SecurityEventTypeSchema = z.enum([
  "LOGOUT",
  "LOGOUT_ALL",
  "CLINIC_SWITCH",
  "SESSION_REVOKED",
  "IDLE_LOCK",
  "MEMBERSHIP_REVOKED",
]);

export type SecurityEventType = z.infer<typeof SecurityEventTypeSchema>;

/** Strict zero-PHI payload schema — extra properties (e.g. PHI, tokens) are rejected. */
export const SecurityEventPayloadSchema = z
  .object({
    type: SecurityEventTypeSchema,
    issuedAt: z.number().int().positive(),
    senderTabId: z.string().min(4).max(64),
    activeClinicVersion: z.number().int().nonnegative().optional(),
  })
  .strict();

export type SecurityEventPayload = z.infer<typeof SecurityEventPayloadSchema>;

export interface SecurityBarrierState {
  locked: boolean;
  reason: SecurityEventType | null;
  lockedWhileHidden: boolean;
}

type BarrierListener = (state: SecurityBarrierState) => void;

export interface SecurityChannelController {
  readonly tabId: string;
  broadcast: (type: SecurityEventType, activeClinicVersion?: number) => void;
  applyLocalEvent: (type: SecurityEventType) => Promise<void>;
  getBarrierState: () => SecurityBarrierState;
  acknowledgeBarrier: () => void;
  subscribeBarrier: (listener: BarrierListener) => () => void;
  destroy: () => void;
}

function generateTabId(): string {
  if (typeof crypto !== "undefined" && typeof crypto.randomUUID === "function") {
    return crypto.randomUUID();
  }
  return `tab-${Date.now()}-${Math.floor(Math.random() * 1_000_000)}`;
}

export function createSecurityChannelController(
  queryClient: QueryClient,
  channelFactory?: (name: string) => BroadcastChannel | null,
): SecurityChannelController {
  const tabId = generateTabId();
  let barrierState: SecurityBarrierState = {
    locked: false,
    reason: null,
    lockedWhileHidden: false,
  };
  const barrierListeners = new Set<BarrierListener>();

  function emitBarrier(): void {
    const snap = { ...barrierState };
    for (const listener of barrierListeners) {
      listener(snap);
    }
  }

  async function purgeAndBarrier(type: SecurityEventType, engageBarrier: boolean): Promise<void> {
    // 1) Immediately cancel every in-flight request across TanStack Query
    await queryClient.cancelQueries();

    // 2) Clear RAM auth state & cached query memory (zero PHI retained)
    if (type === "CLINIC_SWITCH") {
      // Remove all clinic-scoped cache AND clear superseded RAM token on receiving tabs (ADR-03)
      queryClient.removeQueries({ predicate: (q) => q.queryKey[0] === "clinic" });
      if (engageBarrier) {
        clearAuthMemory();
        queryClient.clear();
      }
    } else {
      clearAuthMemory();
      queryClient.clear();
    }

    // 3) Engage pre-display barrier (especially critical when document.visibilityState === 'hidden')
    if (engageBarrier) {
      const isHidden =
        typeof document !== "undefined" && document.visibilityState === "hidden";
      barrierState = {
        locked: true,
        reason: type,
        lockedWhileHidden: isHidden,
      };
      emitBarrier();
    }
  }

  const channel: BroadcastChannel | null = channelFactory
    ? channelFactory(SECURITY_CHANNEL_NAME)
    : typeof BroadcastChannel !== "undefined"
      ? new BroadcastChannel(SECURITY_CHANNEL_NAME)
      : null;

  if (channel) {
    channel.onmessage = (event: MessageEvent<unknown>) => {
      const parsed = SecurityEventPayloadSchema.safeParse(event.data);
      if (!parsed.success) {
        // Ignore malformed or non-allowlisted payloads safely
        return;
      }
      if (parsed.data.senderTabId === tabId) {
        return;
      }
      void purgeAndBarrier(parsed.data.type, true);
    };
  }

  const onVisibilityChange = () => {
    // When a hidden tab wakes up while locked, keep the pre-display barrier engaged so cached
    // clinical data can NEVER flash before the user explicitly navigates to sign-in.
    if (typeof document !== "undefined" && document.visibilityState === "visible") {
      if (barrierState.locked) {
        emitBarrier();
      }
    }
  };

  if (typeof document !== "undefined") {
    document.addEventListener("visibilitychange", onVisibilityChange);
  }

  return {
    tabId,
    broadcast(type: SecurityEventType, activeClinicVersion?: number): void {
      const payload: SecurityEventPayload = {
        type,
        issuedAt: Date.now(),
        senderTabId: tabId,
        ...(activeClinicVersion !== undefined ? { activeClinicVersion } : {}),
      };
      // Validate outgoing payload strictly to guarantee zero PHI ever crosses BroadcastChannel
      const verified = SecurityEventPayloadSchema.parse(payload);
      channel?.postMessage(verified);
    },
    async applyLocalEvent(type: SecurityEventType): Promise<void> {
      // Local tab initiated logout / lock / clinic switch
      await purgeAndBarrier(type, type !== "CLINIC_SWITCH");
    },
    getBarrierState(): SecurityBarrierState {
      return { ...barrierState };
    },
    acknowledgeBarrier(): void {
      barrierState = { locked: false, reason: null, lockedWhileHidden: false };
      emitBarrier();
    },
    subscribeBarrier(listener: BarrierListener): () => void {
      barrierListeners.add(listener);
      return () => {
        barrierListeners.delete(listener);
      };
    },
    destroy(): void {
      channel?.close();
      if (typeof document !== "undefined") {
        document.removeEventListener("visibilitychange", onVisibilityChange);
      }
    },
  };
}
