import { describe, it, expect, beforeEach, afterEach, vi } from "vitest";
import { screen, fireEvent } from "@testing-library/react";
import { renderWithI18n } from "../test/i18nTestUtils";
import { ThemeToggle } from "../components/ThemeToggle";
import { applyInitialTheme } from "../theme";

// jsdom 的 matchMedia 不会求值也不会派发 change,#837 面全靠它——这里用可控
// 假件替身:lightMatches 是「系统是否浅色」,setSystemLight 同步改值并派发
// change(与真实 MediaQueryList 行为一致)。
type ChangeListener = (e: { matches: boolean }) => void;
let lightMatches = false;
const listeners = new Set<ChangeListener>();

function stubMatchMedia(): void {
  vi.stubGlobal(
    "matchMedia",
    vi.fn().mockImplementation((query: string) => ({
      matches: query === "(prefers-color-scheme: light)" ? lightMatches : false,
      addEventListener: (_: string, l: ChangeListener) => listeners.add(l),
      removeEventListener: (_: string, l: ChangeListener) => listeners.delete(l),
    }))
  );
}

// 模拟系统在浅/深之间切换(带监听时同步派发 change)
function setSystemLight(v: boolean): void {
  lightMatches = v;
  for (const l of listeners) l({ matches: v });
}

beforeEach(() => {
  localStorage.clear();
  listeners.clear();
  lightMatches = false;
  stubMatchMedia();
  document.documentElement.classList.remove("light");
});

afterEach(() => {
  vi.unstubAllGlobals();
});

describe("applyInitialTheme(首帧脚本,#837)", () => {
  it("没存过选择 + 系统浅 → 加 .light", () => {
    lightMatches = true;
    applyInitialTheme();
    expect(document.documentElement.classList.contains("light")).toBe(true);
  });

  it("没存过选择 + 系统深 → 不加 .light(默认深色)", () => {
    lightMatches = false;
    applyInitialTheme();
    expect(document.documentElement.classList.contains("light")).toBe(false);
  });

  it("存过 light/dark → 按存的,不看系统", () => {
    lightMatches = false;
    localStorage.setItem("ipradar-theme", "light");
    applyInitialTheme();
    expect(document.documentElement.classList.contains("light")).toBe(true);

    lightMatches = true;
    localStorage.setItem("ipradar-theme", "dark");
    document.documentElement.classList.remove("light");
    applyInitialTheme();
    expect(document.documentElement.classList.contains("light")).toBe(false);
  });

  it("存了非法值 → 视为没手选,按系统", () => {
    lightMatches = true;
    localStorage.setItem("ipradar-theme", "bogus");
    applyInitialTheme();
    expect(document.documentElement.classList.contains("light")).toBe(true);
  });
});

describe("ThemeToggle(运行时跟系统,#837)", () => {
  function renderToggle(): void {
    applyInitialTheme();
    renderWithI18n(<ThemeToggle />);
  }

  it("未手选 + 系统浅 → 浅;系统变化跟着切", () => {
    lightMatches = true;
    renderToggle();
    expect(document.documentElement.classList.contains("light")).toBe(true);

    setSystemLight(false);
    expect(document.documentElement.classList.contains("light")).toBe(false);
    setSystemLight(true);
    expect(document.documentElement.classList.contains("light")).toBe(true);
  });

  it("手选深 + 系统浅 → 深;系统变化不影响", () => {
    lightMatches = true;
    localStorage.setItem("ipradar-theme", "dark");
    renderToggle();
    expect(document.documentElement.classList.contains("light")).toBe(false);

    setSystemLight(false);
    setSystemLight(true);
    expect(document.documentElement.classList.contains("light")).toBe(false);
  });

  it("跟系统时点开关 → 写入 localStorage,此后不再跟系统变化", () => {
    lightMatches = true;
    renderToggle();
    expect(localStorage.getItem("ipradar-theme")).toBeNull();

    // 系统浅(当前浅)点一下 → 变深并落盘
    fireEvent.click(screen.getByRole("button", { name: "Follow system theme" }));
    expect(document.documentElement.classList.contains("light")).toBe(false);
    expect(localStorage.getItem("ipradar-theme")).toBe("dark");

    // 此后系统怎么变都不跟
    setSystemLight(true);
    setSystemLight(false);
    expect(document.documentElement.classList.contains("light")).toBe(false);

    // 再点回浅,落盘 light
    fireEvent.click(screen.getByRole("button", { name: "Switch to light mode" }));
    expect(document.documentElement.classList.contains("light")).toBe(true);
    expect(localStorage.getItem("ipradar-theme")).toBe("light");
  });

  it("跟系统态的文案是「Follow system theme」,手选后是动作文案", () => {
    lightMatches = false;
    renderToggle();
    expect(screen.getByRole("button", { name: "Follow system theme" })).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: "Follow system theme" }));
    // 点后变浅,下一手的动作 = 切回深
    expect(screen.getByRole("button", { name: "Switch to dark mode" })).toBeInTheDocument();
  });
});
