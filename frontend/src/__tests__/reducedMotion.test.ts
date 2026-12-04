import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, it, expect } from "vitest";

// #846 M7:减弱动效 — prefers-reduced-motion 下停用旋转/脉冲/入场动画,
// 并一处管全地停用 hover 缩放(主按钮 hover:scale-[1.02] ×14 处)。
// 钉 CSS 规则存在(读 index.css 文本断言),防将来改样式时悄悄丢掉。

const css = readFileSync(resolve(process.cwd(), "src/index.css"), "utf8");

function reduceBlock(): string {
  const start = css.indexOf("@media (prefers-reduced-motion: reduce)");
  expect(start).toBeGreaterThanOrEqual(0);
  // 块内无嵌套 @media,取到下一个顶层 @ 或文件尾
  const rest = css.slice(start);
  const end = rest.indexOf("\n@", 1);
  return end === -1 ? rest : rest.slice(0, end);
}

describe("#846 prefers-reduced-motion", () => {
  it("reduce 块存在且停用 spin/pulse/fade 动画", () => {
    const block = reduceBlock();
    expect(block).toContain(".animate-spin");
    expect(block).toContain(".animate-pulse");
    expect(block).toContain(".fade-in");
  });

  it("reduce 下 hover 缩放停用([class*=\"hover:scale\"] 一处管全)", () => {
    const block = reduceBlock();
    expect(block).toContain("hover:scale");
    expect(block).toContain("transform: none");
  });
});
