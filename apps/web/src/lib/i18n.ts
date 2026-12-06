import i18n from "i18next";
import { initReactI18next } from "react-i18next";

import enCommon from "../locales/en.json";
import knCommon from "../locales/kn.json";

export type SupportedLocale = "en" | "kn";

export function initI18n(): typeof i18n {
  if (!i18n.isInitialized) {
    void i18n.use(initReactI18next).init({
      resources: {
        en: { common: enCommon },
        kn: { common: knCommon },
      },
      lng: "en",
      fallbackLng: "en",
      defaultNS: "common",
      interpolation: {
        escapeValue: false,
      },
    });
  }
  return i18n;
}

export async function switchAppLocale(locale: SupportedLocale): Promise<void> {
  await i18n.changeLanguage(locale);
  if (typeof document !== "undefined") {
    document.documentElement.lang = locale;
  }
}
