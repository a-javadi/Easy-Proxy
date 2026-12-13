import i18n from 'i18next';
import { initReactI18next } from 'react-i18next';
import en from './en.json';
import fa from './fa.json';

export function resolveEffectiveLanguage(setting: string): 'fa' | 'en' {
  if (setting === 'fa' || setting === 'en') return setting;
  const nav = typeof navigator !== 'undefined' ? navigator.language.toLowerCase() : 'en';
  return nav.startsWith('fa') ? 'fa' : 'en';
}

export function applyDocumentLanguage(lang: 'fa' | 'en'): void {
  const html = document.documentElement;
  html.lang = lang;
  html.dir = lang === 'fa' ? 'rtl' : 'ltr';
}

export function applyDocumentTheme(themeSetting: string): void {
  const prefersDark =
    typeof window !== 'undefined' && window.matchMedia('(prefers-color-scheme: dark)').matches;
  const dark = themeSetting === 'dark' || (themeSetting === 'system' && prefersDark);
  document.documentElement.classList.toggle('dark', dark);
}

void i18n.use(initReactI18next).init({
  resources: {
    en: { translation: en },
    fa: { translation: fa },
  },
  lng: resolveEffectiveLanguage('system'),
  fallbackLng: 'en',
  interpolation: {
    escapeValue: false,
  },
});

export default i18n;
