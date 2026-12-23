// The UI's languages (#330). English is the source and is bundled; the other
// catalogs are separate chunks loaded when picked (precached by the service
// worker like every other chunk, so they work offline too).
//
// Which language: the account's setting when it has one (mirrored in
// localStorage so the first paint is already right), else the browser's
// first supported language, else English. A key missing from a catalog
// falls back to English.

import i18n from "i18next";
import { initReactI18next } from "react-i18next";

import { en, NAMESPACES } from "./resources";

// `pt` is Brazilian Portuguese (#330): any `pt-*` browser lands on it, and
// `Intl` already formats a bare `pt` the Brazilian way.
export const LANGUAGES = ["en", "it", "de", "fr", "es", "pt", "zh"] as const; // = models.UI_LANGUAGES
export type Language = (typeof LANGUAGES)[number];
/** Each language named in itself — the picker shows these, never translated. */
export const LANGUAGE_NAMES: Record<Language, string> = {
  en: "English",
  it: "Italiano",
  de: "Deutsch",
  fr: "Français",
  es: "Español",
  pt: "Português (Brasil)",
  zh: "简体中文",
};

const STORAGE_KEY = "ipmaze.language";
// English is bundled through resources.ts; only the others are chunks.
const CATALOGS = import.meta.glob<{ default: Record<string, unknown> }>(["./locales/*/*.json", "!./locales/en/*.json"]);

const isLanguage = (v: unknown): v is Language => LANGUAGES.includes(v as Language);

function browserLanguage(): Language {
  for (const tag of navigator.languages ?? [navigator.language]) {
    const base = tag?.toLowerCase().split("-")[0];
    if (isLanguage(base)) return base;
  }
  return "en";
}

function storedLanguage(): Language | null {
  try {
    const v = localStorage.getItem(STORAGE_KEY);
    return isLanguage(v) ? v : null;
  } catch {
    return null;
  }
}

async function load(lng: Language) {
  if (lng === "en" || i18n.hasResourceBundle(lng, "common")) return;
  await Promise.all(
    NAMESPACES.map(async (ns) => {
      const file = CATALOGS[`./locales/${lng}/${ns}.json`];
      if (!file) return; // not translated yet: English fallback
      i18n.addResourceBundle(lng, ns, (await file()).default, true, true);
    }),
  );
}

async function apply(lng: Language) {
  await load(lng);
  await i18n.changeLanguage(lng);
  document.documentElement.lang = lng;
}

/** Before the first render: English loaded, the right language applied. */
export async function initI18n() {
  await i18n.use(initReactI18next).init({
    resources: { en },
    lng: "en",
    fallbackLng: "en",
    ns: NAMESPACES,
    defaultNS: "common",
    interpolation: { escapeValue: false }, // React escapes
    returnNull: false,
  });
  await apply(storedLanguage() ?? browserLanguage()).catch(() => apply("en"));
}

/** The account's setting (null = the browser's), applied and mirrored. */
export async function applyAccountLanguage(lng: string | null | undefined) {
  try {
    if (isLanguage(lng)) localStorage.setItem(STORAGE_KEY, lng);
    else localStorage.removeItem(STORAGE_KEY);
  } catch {
    /* storage unavailable: the account still holds it */
  }
  const next = isLanguage(lng) ? lng : browserLanguage();
  if (next !== i18n.language) await apply(next);
}

/** The active language as a BCP 47 tag, for `Intl` / `toLocale*`. */
export const locale = (): Language => (isLanguage(i18n.language) ? i18n.language : "en");

export default i18n;
