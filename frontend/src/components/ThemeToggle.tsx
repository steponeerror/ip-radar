import { useEffect, useState } from "react";
import { useI18n } from "../i18n";
import { THEME_KEY, LIGHT_QUERY, hasManualThemeChoice } from "../theme";

export function ThemeToggle() {
  const { t } = useI18n();
  // applyInitialTheme 在首帧渲染前已把 .light 设好(手选或系统),这里读真值即可
  const [light, setLight] = useState(
    () => document.documentElement.classList.contains("light")
  );
  // 没手选过 → 跟系统;点过开关写入 localStorage 后视为手选,此后不再跟(#837)
  const [manual, setManual] = useState(hasManualThemeChoice);

  useEffect(() => {
    // matchMedia 不存在的环境不跟系统(守卫,#837 评审 P2-3),保持首帧判定
    if (manual || typeof window.matchMedia !== "function") return;
    const mq = window.matchMedia(LIGHT_QUERY);
    const onChange = (e: MediaQueryListEvent) => {
      setLight(e.matches);
      document.documentElement.classList.toggle("light", e.matches);
    };
    mq.addEventListener("change", onChange);
    return () => mq.removeEventListener("change", onChange);
  }, [manual]);

  const toggle = () => {
    const next = !light;
    setLight(next);
    setManual(true);
    document.documentElement.classList.toggle("light", next);
    localStorage.setItem(THEME_KEY, next ? "light" : "dark");
  };

  // 三态文案:跟系统时读 layout.theme.system;手选时读动作文案(点一下会变成什么)
  const label = manual
    ? light
      ? t("layout.theme.dark")
      : t("layout.theme.light")
    : t("layout.theme.system");

  return (
    <div role="group" aria-label="theme" className="flex rounded-lg bg-zinc-900 p-1">
      <button
        type="button"
        aria-pressed={light}
        title={label}
        aria-label={label}
        onClick={toggle}
        className="rounded-md px-2.5 py-1 text-xs font-medium text-muted-foreground transition-colors hover:text-zinc-300"
      >
        {light ? "☾" : "☀"}
      </button>
    </div>
  );
}
