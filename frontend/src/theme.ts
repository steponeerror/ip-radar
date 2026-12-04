// 主题首帧与系统跟随(#837;规范 G-01:深色是默认,浅色靠 .light 变量重映射,
// 组件零改动)。优先级 = 手选(localStorage)> 系统 prefers-color-scheme > 默认深色。
// main.tsx / admin-main.tsx 两入口在渲染前各调一次 applyInitialTheme(),避免闪色。

export const THEME_KEY = "ipradar-theme";

// 系统浅色媒体查询:ThemeToggle 运行时监听复用同一查询串,两处必须一致
export const LIGHT_QUERY = "(prefers-color-scheme: light)";

// 手选过的合法值(历史只写过这两个;其它值一律视为没手选,回退跟系统)
type SavedTheme = "light" | "dark";

function savedTheme(): SavedTheme | null {
  const v = localStorage.getItem(THEME_KEY);
  return v === "light" || v === "dark" ? v : null;
}

// 首帧脚本:存过选择按存的;没存过按系统浅色判定(没有 matchMedia 的环境
// matches=false,自然落到默认深色)。
export function applyInitialTheme(): void {
  const saved = savedTheme();
  if (saved) {
    document.documentElement.classList.toggle("light", saved === "light");
    return;
  }
  document.documentElement.classList.toggle(
    "light",
    window.matchMedia(LIGHT_QUERY).matches
  );
}

// 是否手选过(ThemeToggle 据此决定要不要跟系统变化)
export function hasManualThemeChoice(): boolean {
  return savedTheme() !== null;
}
