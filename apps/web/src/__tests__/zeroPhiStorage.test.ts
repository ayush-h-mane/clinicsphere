import { describe, expect, it, vi } from "vitest";

import {
  clearAuthMemory,
  getAccessToken,
  getSessionBindingToken,
  setAuthSessionState,
} from "../lib/authMemory";
import { initI18n, switchAppLocale } from "../lib/i18n";
import { SecurityEventPayloadSchema } from "../lib/securityChannel";

describe("Zero-PHI browser memory & strict schema invariants (ADR-08 / PATCH-F1)", () => {
  it("stores Access JWT strictly in RAM with zero writes to browser storage", () => {
    const setItemSpy = vi.fn();
    const fakeStorage = {
      setItem: setItemSpy,
      getItem: vi.fn(),
      removeItem: vi.fn(),
      clear: vi.fn(),
      length: 0,
      key: vi.fn(),
    };
    Object.defineProperty(window, "localStorage", { configurable: true, value: fakeStorage });
    Object.defineProperty(window, "sessionStorage", { configurable: true, value: fakeStorage });

    setAuthSessionState({
      accessToken: "eyJ.synthetic.ram-only-token",
      sessionBindingToken: "csb1.synthetic.binding",
      aal: "aal2",
      mfaRequired: false,
      activeClinicId: "01944f66-aaaa-7bbb-8ccc-111111111111",
    });

    expect(getAccessToken()).toBe("eyJ.synthetic.ram-only-token");
    expect(getSessionBindingToken()).toBe("csb1.synthetic.binding");
    expect(setItemSpy).not.toHaveBeenCalled();
    expect((window as unknown as Record<string, unknown>).accessToken).toBeUndefined();

    clearAuthMemory();
    expect(getAccessToken()).toBeNull();
    expect(getSessionBindingToken()).toBeNull();
  });

  it("rejects any BroadcastChannel payload containing PHI or unapproved fields", () => {
    const valid = SecurityEventPayloadSchema.safeParse({
      type: "LOGOUT_ALL",
      issuedAt: Date.now(),
      senderTabId: "tab-1234",
    });
    expect(valid.success).toBe(true);

    const phiAttempt = SecurityEventPayloadSchema.safeParse({
      type: "CLINIC_SWITCH",
      issuedAt: Date.now(),
      senderTabId: "tab-1234",
      patientName: "Synthetic Patient",
    });
    expect(phiAttempt.success).toBe(false);

    const unknownEvent = SecurityEventPayloadSchema.safeParse({
      type: "ARBITRARY_EVENT",
      issuedAt: Date.now(),
      senderTabId: "tab-1234",
    });
    expect(unknownEvent.success).toBe(false);
  });

  it("supports bilingual English (en) and Kannada (kn) locale switching", async () => {
    const i18n = initI18n();
    await switchAppLocale("kn");
    expect(i18n.language).toBe("kn");
    expect(document.documentElement.lang).toBe("kn");
    expect(i18n.t("app.phaseBadge")).toContain("ಹಂತ 1");

    await switchAppLocale("en");
    expect(i18n.language).toBe("en");
    expect(document.documentElement.lang).toBe("en");
    expect(i18n.t("app.phaseBadge")).toBe("Phase 1 Foundation");
  });
});
