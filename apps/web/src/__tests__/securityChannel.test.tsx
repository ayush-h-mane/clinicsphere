import { act, render, screen, waitFor } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";

import { SecurityGate } from "../components/SecurityGate";
import { getAccessToken, setAuthSessionState } from "../lib/authMemory";
import { initI18n } from "../lib/i18n";
import { createClinicSphereQueryClient } from "../lib/queryClient";
import { queryKeys } from "../lib/queryKeys";
import { createSecurityChannelController } from "../lib/securityChannel";

class InMemoryBroadcastBus {
  private readonly peers = new Set<FakeBroadcastChannel>();

  createChannel(name: string): FakeBroadcastChannel {
    const ch = new FakeBroadcastChannel(name, this);
    this.peers.add(ch);
    return ch;
  }

  dispatch(sender: FakeBroadcastChannel, data: unknown): void {
    for (const peer of this.peers) {
      if (peer !== sender && peer.name === sender.name && peer.onmessage) {
        peer.onmessage(new MessageEvent("message", { data }));
      }
    }
  }

  remove(ch: FakeBroadcastChannel): void {
    this.peers.delete(ch);
  }
}

class FakeBroadcastChannel {
  onmessage: ((ev: MessageEvent<unknown>) => void) | null = null;
  constructor(
    public readonly name: string,
    private readonly bus: InMemoryBroadcastBus,
  ) {}
  postMessage(data: unknown): void {
    this.bus.dispatch(this, data);
  }
  close(): void {
    this.bus.remove(this);
  }
}

describe("Cross-tab BroadcastChannel invalidation & hidden-tab pre-display barrier (PATCH-F1)", () => {
  it("immediately wipes cache and engages opaque barrier in a hidden tab on LOGOUT_ALL", async () => {
    initI18n();
    const bus = new InMemoryBroadcastBus();
    const tab1Qc = createClinicSphereQueryClient();
    const tab2Qc = createClinicSphereQueryClient();

    // Seed protected query data & RAM token in Tab 2
    tab2Qc.setQueryData(queryKeys.clinic.sessionCheck("clinic-a"), { sensitive: "cached" });
    setAuthSessionState({ accessToken: "ram-jwt-tab2", aal: "aal2" });

    const tab1Channel = createSecurityChannelController(
      tab1Qc,
      (name) => bus.createChannel(name) as unknown as BroadcastChannel,
    );
    const tab2Channel = createSecurityChannelController(
      tab2Qc,
      (name) => bus.createChannel(name) as unknown as BroadcastChannel,
    );

    // Simulate Tab 2 being hidden in background
    Object.defineProperty(document, "visibilityState", {
      configurable: true,
      value: "hidden",
    });

    const onReturn = vi.fn();
    render(
      <SecurityGate controller={tab2Channel} onReturnToSignIn={onReturn}>
        <div data-testid="protected-clinical-view">Active Clinical Workspace</div>
      </SecurityGate>,
    );

    expect(screen.getByTestId("protected-clinical-view")).toBeInTheDocument();

    // Tab 1 broadcasts LOGOUT_ALL -> Tab 2 must IMMEDIATELY purge cache & mount opaque barrier!
    await act(async () => {
      tab1Channel.broadcast("LOGOUT_ALL");
    });

    await waitFor(() => {
      expect(screen.queryByTestId("protected-clinical-view")).not.toBeInTheDocument();
      expect(screen.getByRole("alertdialog")).toBeInTheDocument();
    });

    expect(tab2Qc.getQueryCache().getAll()).toHaveLength(0);
    expect(getAccessToken()).toBeNull();
    expect(tab2Channel.getBarrierState()).toEqual({
      locked: true,
      reason: "LOGOUT_ALL",
      lockedWhileHidden: true,
    });

    // Even when Tab 2 later becomes visible, protected view stays unmounted (zero PHI flash!)
    Object.defineProperty(document, "visibilityState", {
      configurable: true,
      value: "visible",
    });
    act(() => {
      document.dispatchEvent(new Event("visibilitychange"));
    });
    expect(screen.queryByTestId("protected-clinical-view")).not.toBeInTheDocument();
    expect(screen.getByRole("alertdialog")).toBeInTheDocument();

    tab1Channel.destroy();
    tab2Channel.destroy();
  });

  it("clears clinic-scoped queries and locks sibling tab on CLINIC_SWITCH (ADR-03)", async () => {
    const bus = new InMemoryBroadcastBus();
    const tab1Qc = createClinicSphereQueryClient();
    const tab2Qc = createClinicSphereQueryClient();

    tab2Qc.setQueryData(queryKeys.clinic.sessionCheck("clinic-a"), { clinic: "A" });
    setAuthSessionState({ accessToken: "ram-jwt-clinic-a", activeClinicId: "clinic-a" });

    const tab1Channel = createSecurityChannelController(
      tab1Qc,
      (name) => bus.createChannel(name) as unknown as BroadcastChannel,
    );
    const tab2Channel = createSecurityChannelController(
      tab2Qc,
      (name) => bus.createChannel(name) as unknown as BroadcastChannel,
    );

    tab1Channel.broadcast("CLINIC_SWITCH", 2);

    await waitFor(() => {
      expect(tab2Channel.getBarrierState().locked).toBe(true);
    });

    expect(tab2Channel.getBarrierState().reason).toBe("CLINIC_SWITCH");
    expect(tab2Qc.getQueryData(queryKeys.clinic.sessionCheck("clinic-a"))).toBeUndefined();
    expect(getAccessToken()).toBeNull();

    tab1Channel.destroy();
    tab2Channel.destroy();
  });
});
