import { createContext, useCallback, useContext, useEffect, useState, type ReactNode } from 'react';
import { en, type LocaleDict } from '../locales/en';
import { zh } from '../locales/zh';

export type Lang = 'en' | 'zh';

const LANG_KEY = 'relayx_lang';
const LEGACY_LANG_KEY = 'rust_emqx_lang';

const DICTS: Record<Lang, LocaleDict> = { en, zh };

interface I18nContextValue {
  lang: Lang;
  setLang: (lang: Lang) => void;
  toggleLang: () => void;
  t: LocaleDict;
}

const I18nContext = createContext<I18nContextValue>({
  lang: 'en',
  setLang: () => {},
  toggleLang: () => {},
  t: en,
});

function readInitialLang(): Lang {
  try {
    const saved = localStorage.getItem(LANG_KEY) || localStorage.getItem(LEGACY_LANG_KEY);
    if (saved === 'zh' || saved === 'en') return saved;
  } catch {
    // Ignore storage read failures
  }
  return 'en';
}

export function I18nProvider({ children }: { children: ReactNode }) {
  const [lang, setLangState] = useState<Lang>(readInitialLang);

  useEffect(() => {
    document.documentElement.lang = lang === 'zh' ? 'zh-CN' : 'en';
    try {
      localStorage.setItem(LANG_KEY, lang);
    } catch {
      // Ignore storage write failures
    }
  }, [lang]);

  const setLang = useCallback((next: Lang) => setLangState(next), []);
  const toggleLang = useCallback(() => setLangState((cur) => (cur === 'en' ? 'zh' : 'en')), []);

  return (
    <I18nContext.Provider value={{ lang, setLang, toggleLang, t: DICTS[lang] }}>
      {children}
    </I18nContext.Provider>
  );
}

export function useI18n(): I18nContextValue {
  return useContext(I18nContext);
}
