import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, it, expect } from "vitest";

// #846 M7:减弱动效 — prefers-reduced-motion 下停用旋转/脉冲/扩散/入场动画,
// 并一处管全地停用 hover 缩放(主按钮 hover:scale-[1.02] ×14 处)。
// 钉 CSS 规则存在(读 index.css 文本断言),防将来改样式时悄悄丢掉。
// #852 评审修批:整条规则字面断言(注释单独满足不生效,P2-5);
// 路径用 import.meta.dirname 同款写法(P2-5,process.cwd() 从仓根起跑会 ENOENT)。

const css = readFileSync(join(import.meta.dirname, "../index.css"), "utf8");

function reduceBlock(): string {
  const start = css.indexOf("@media (prefers-reduced-motion: reduce)");
  expect(start).toBeGreaterThanOrEqual(0);
  // 块内无嵌套 @media,取到下一个顶层 @ 或文件尾
  const rest = css.slice(start);
  const end = rest.indexOf("\n@", 1);
  return end === -1 ? rest : rest.slice(0, end);
}

describe("#846 prefers-reduced-motion", () => {
  it("reduce 块存在且停用 spin/pulse/ping/fade/shimmer 动画", () => {
    const block = reduceBlock();
    // #852 评审 P2-4:补 animate-ping(DbStatus 红点)与 shimmer(FileUpload/IpInput)
    expect(block).toContain(".animate-spin, .animate-pulse, .animate-ping { animation: none; }");
    expect(block).toContain('[class*="animate-[shimmer"] { animation: none; }');
    expect(block).toContain(".fade-in");
  });

  // #852 评审 P1-1:Tailwind 4.3 的 scale-* 编译成独立 scale 属性,transform: none
  // 碰不到它(实测修前 getComputedStyle(btn).scale = 1.02)——必须钉 scale: none 整条规则
  it("reduce 下 hover 缩放停用([class*=\"hover:scale\"] 置 scale: none)", () => {
    const block = reduceBlock();
    expect(block).toContain('[class*="hover:scale"]:hover { scale: none; }');
    expect(block).not.toContain("transform: none; }");
  });
});
