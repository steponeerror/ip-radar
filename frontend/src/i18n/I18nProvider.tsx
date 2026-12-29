import { useCallback, useEffect, useMemo, useState, type ReactNode } from "react";
import type { Locale } from "./translate";
import { detectLocale, persistLocale } from "./detect";
import { ensureOpenCC } from "./opencc";
import { I18nContext, type TFn } from "./index";
import { translate } from "./translate";

export function I18nProvider({ children, defaultLocale }: { children: ReactNode; defaultLocale?: Locale }) {
  const [locale, setLocaleState] = useState<Locale>(() => defaultLocale ?? detectLocale());
  const [openccReady, setOpenccReady] = useState(false);

  useEffect(() => {
    if (locale !== "zh-TW") return;
    let cancelled = false;
    ensureOpenCC().then(() => { if (!cancelled) setOpenccReady(true); });
    return () => { cancelled = true; };
  }, [locale]);

  const setLocale = useCallback((l: Locale) => {
    setLocaleState(l);
    persistLocale(l);
    document.documentElement.lang = l;
  }, []);

  const t = useCallback<TFn>(
    (key, vars) => translate(locale, key, vars),
    // openccReady is read indirectly via translate()/toTraditional when locale === "zh-TW";
    // including it forces consumers to re-render once the converter is loaded.
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [locale, openccReady],
  );

  // #2195 P1 行记忆化原型(主会话裁决 2026-12-29 23:44,授权面追加本文件):
  // value 每次渲染新建对象会让任何一次 provider 重渲染都打穿全部消费者的
  // memo(量具探针实证);locale/setLocale/t 都是稳定引用,context value 只
  // 在真正变化时才换。
  const ctx = useMemo(() => ({ locale, setLocale, t }), [locale, setLocale, t]);
  return (
    <I18nContext.Provider value={ctx}>
      {children}
    </I18nContext.Provider>
  );
}
