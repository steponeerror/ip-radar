import "@testing-library/jest-dom/vitest";
import { cleanup } from "@testing-library/react";
import { afterEach } from "vitest";

afterEach(() => {
  cleanup();
});

// jsdom 不实现 window.matchMedia(#837 起 ThemeToggle 首帧脚本/系统跟随都要它)。
// 缺省桩成「系统恒深色」(matches=false)= 本票之前所有用例看到的深色默认行为,
// 语义零漂移;要控制系统浅/深或派发 change 的用例(theme.test.tsx)在自己文件里
// vi.stubGlobal 覆盖本桩。
if (typeof window !== "undefined" && typeof window.matchMedia !== "function") {
  window.matchMedia = ((query: string) => ({
    matches: false,
    media: query,
    onchange: null,
    addListener: () => {},
    removeListener: () => {},
    addEventListener: () => {},
    removeEventListener: () => {},
    dispatchEvent: () => false,
  })) as unknown as typeof window.matchMedia;
}

// jsdom 不实现 EventSource(#1327 起 DbStatusBar 挂载即订阅任务 SSE 流,
// 渲染它的既有组件测试会撞 ReferenceError)。缺省桩成哑流(不派发任何
// 事件)= 本票之前所有用例看到的「无事件到达」行为,语义零漂移;要驱动
// SSE 事件的用例(DbStatusBar.refresh.test.tsx)在自己文件里 mock
// subscribeTasks 覆盖本桩。
if (typeof globalThis.EventSource !== "function") {
  globalThis.EventSource = class {
    onmessage: unknown = null;
    onopen: unknown = null;
    onerror: unknown = null;
    close(): void { /* 哑流无连接可关 */ }
  } as unknown as typeof EventSource;
}
