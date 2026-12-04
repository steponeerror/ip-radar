import { describe, it, expect } from "vitest";
import { readFileSync, readdirSync } from "node:fs";
import { join, relative } from "node:path";

// 视觉门 G-11(规范 §四 原则 10「字号地板 12px」,#836 落地;来源:Apple HIG
// typography 桌面最小 10pt + Geist 小字 12px):挡粗心的守卫——源码里不许再写
// text-[9px] / text-[10px] / text-[11px],最小字号一律 text-xs(12px)。
// 做法 = i18n_literal_keys.test.ts(#818)的源码文本巡检同款:扫 src 下所有
// .ts/.tsx,正则抓任意位置的 text-[9|10|11]px 类名,命中数必须为 0。
// 与 i18n_literal_keys 不同,本测试有意不剥 // 注释(评审修批 S-1):偏严
// 不偏松,注释里的字面类名也会被拦——写示意例子请用不存在的假类名。
// __tests__、i18n locales 与 .css 不扫:测试夹具/词典无视觉;css 不走
// Tailwind 类名。测试名与报错都写命中「文件:行」,直接可修。
const SRC = join(import.meta.dirname, ".."); // src/__tests__ → 上一级 src/

// 测试文件与 test infra 不巡检(同 i18n_literal_keys.test.ts 的 TESTISH)。
// 匹配用相对 src 的路径(rel,评审修批 P2-1):绝对路径上任意名为 test 的
// 段都会命中——检出目录落在 test/ 下时全部文件被排除,空扫即绿。
const TESTISH = /(^|[\\/])(__tests__|test)([\\/])|\.test\.[cm]?[jt]sx?$/;

function walk(dir: string, out: string[] = []): string[] {
  for (const ent of readdirSync(dir, { withFileTypes: true })) {
    const p = join(dir, ent.name);
    if (ent.isDirectory()) walk(p, out);
    else if (/\.[cm]?[jt]sx?$/.test(ent.name) && !TESTISH.test(relative(SRC, p))) out.push(p);
  }
  return out;
}

// 任意位置的字面类名(字符串里、模板串里、多类串中段都算);模式以 `text-[`
// 开头整段匹配,text-[110px] 这类不含 `text-[10px]` 子串,不会误伤。捕获组 1 = px 数值。
const FONT_UNDER_FLOOR = /text-\[(9|10|11)px\]/g;

function lineOf(text: string, index: number): number {
  let line = 1;
  for (let i = 0; i < index; i++) if (text[i] === "\n") line++;
  return line;
}

describe("视觉门 G-11: 字号地板 12px——源码里 text-[9px|10px|11px] 必须为 0(#836)", () => {
  it("源码扫描命中数 = 0;违例列出 类名 @ 文件:行", () => {
    const files = walk(SRC);
    // 阳性对照(评审修批 P2-1):排除面失控把扫描掏空时先在这里红,不许空集静默绿。
    // 地板 50:修批时实测全扫八十余个源文件(任务书面「≥100」与实际规模不符,
    // 按实测规模留一倍余量定地板);ResultTable 钉名防目录改名静默缩水。
    expect(files.length, "扫描结果异常少:排除面过宽,巡检失效").toBeGreaterThanOrEqual(50);
    expect(
      files.map((f) => relative(SRC, f)),
      "巡检未覆盖 components/ResultTable.tsx:排除面误伤了已知源文件",
    ).toContain(join("components", "ResultTable.tsx"));
    const hits: string[] = [];
    for (const f of files) {
      const rel = relative(SRC, f);
      if (rel.startsWith(join("i18n", "locales"))) continue; // 词典无视觉
      const src = readFileSync(f, "utf8");
      for (const m of src.matchAll(FONT_UNDER_FLOOR)) {
        hits.push(`text-[${m[1]}px] @ ${rel}:${lineOf(src, m.index!)}`);
      }
    }
    expect(hits, `低于 12px 字号地板的类名(规范 §四 G-11,改 text-xs):\n${hits.join("\n")}`).toEqual([]);
  });
});
