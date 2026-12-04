// #846 M7:减弱动效 — prefers-reduced-motion 下停用旋转/脉冲/扩散/入场动画。
// 钉 CSS 规则存在(读 index.css 文本断言),防将来改样式时悄悄丢掉。
// #852 评审修批:整条规则字面断言(注释单独满足不生效,P2-5);
// 路径用 import.meta.dirname 同款写法(P2-5,process.cwd() 从仓根起跑会 ENOENT)。
// #854:hover:scale-[1.02] ×14 处退役(主按钮 hover 只换背景色),index.css 的
// [class*="hover:scale"] 规则随之删除;改钉源码巡检 —— 同 font_floor.test.ts
// (G-11)同款:扫 src 下非测试源文件,命中数 0。

import { readFileSync, readdirSync } from "node:fs";
import { join, relative } from "node:path";
import { describe, it, expect } from "vitest";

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

  // #854:hover:scale 已退役 —— 源码巡检钉 0(font_floor.test.ts 同款:
  // TESTISH 排除测试文件,扫描面下限钉住防静默空集;变异核过:塞回一处
  // hover:scale-[1.02] 本条即红)。index.css 里对应 reduce 规则已随失效目标
  // 一并删除(残源即巡检对象,不再钉 CSS 规则)。
  // #854 评审修批 P2-4:子串从 hover:scale-[ 放宽到 hover:scale(具名档位
  // hover:scale-105 / hover:scale-x-* 这类写法也挡住);active:scale-[0.98]
  // 不含该子串,不受影响。局限:只扫 .ts/.tsx,index.css 里写
  // `:hover { scale: … }` 查不到(同 font_floor 的扫描面,接受)。
  it("主按钮 hover 缩放已退役:hover:scale 源码命中数 0", () => {
    const SRC = join(import.meta.dirname, "..");
    const TESTISH = /(^|[\\/])(__tests__|test)([\\/])|\.test\.[cm]?[jt]sx?$/;
    const files: string[] = [];
    const walk = (dir: string): void => {
      for (const ent of readdirSync(dir, { withFileTypes: true })) {
        const p = join(dir, ent.name);
        if (ent.isDirectory()) {
          walk(p);
        } else if (/\.[cm]?[jt]sx?$/.test(ent.name) && !TESTISH.test(relative(SRC, p))) {
          files.push(p);
        }
      }
    };
    walk(SRC);
    expect(files.length, "扫描结果异常少:排除面过宽,巡检失效").toBeGreaterThanOrEqual(50);
    expect(files.map((f) => relative(SRC, f)), "巡检未覆盖 Layout.tsx:排除面误伤了已知源文件")
      .toContain("Layout.tsx");
    const offenders = files.filter((f) => readFileSync(f, "utf8").includes("hover:scale"));
    expect(offenders.map((f) => relative(SRC, f)), "主按钮 hover 缩放已退役(#854;修批 P2-4 子串放宽到 hover:scale,改 hover:bg-*):").toEqual([]);
  });
});
