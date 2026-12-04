import { describe, it, expect } from "vitest";
import { readFileSync, readdirSync } from "node:fs";
import { join, relative } from "node:path";

// 视觉门(#842 修批 P1-1,评审 S 系同 G-11 源码巡检同款):正文色不再出现
// text-zinc-500/600/700——全部走语义令牌 text-muted-foreground(浅色过
// WCAG 4.5:1)。对比度扫描门(scripts/contrast_scan.py)只见到上屏页面,
// 首屏/等待/报错等不上屏状态扫不到,这里从源码面钉住命中数 = 0,堵「清扫
// 没扫完」的回潮。做法 = font_floor.test.ts(#836)同款:扫 src 下所有
// .ts/.tsx,正则抓任意位置的 text-zinc-500|600|700 类名,命中数必须为 0。
// 有意不剥 // 注释(同 font_floor):偏严不偏松,注释里的字面类名也会被
// 拦——写示意例子请用不存在的假类名。
// 排除面:测试/测试基建(__tests__、test/)、ui/ 原语(components/ui/,
// 深色轨原语自有色阶)、i18n 词典(无视觉)。测试名与报错都写「文件:行」。
const SRC = join(import.meta.dirname, ".."); // src/__tests__ → 上一级 src/

// 测试文件与 test infra 不巡检(同 font_floor.test.ts 的 TESTISH)。
// 匹配用相对 src 的路径(rel):绝对路径上任意名为 test 的段都会命中——
// 检出目录落在 test/ 下时全部文件被排除,空扫即绿。
const TESTISH = /(^|[\\/])(__tests__|test)([\\/])|\.test\.[cm]?[jt]sx?$/;

function walk(dir: string, out: string[] = []): string[] {
  for (const ent of readdirSync(dir, { withFileTypes: true })) {
    const p = join(dir, ent.name);
    if (ent.isDirectory()) walk(p, out);
    else if (/\.[cm]?[jt]sx?$/.test(ent.name) && !TESTISH.test(relative(SRC, p))) out.push(p);
  }
  return out;
}

// 任意位置的字面类名(字符串里、模板串里、多类串中段都算);精确到色阶数字,
// text-zinc-300/400(zinc-400 深色轨合法保留)与 placeholder: 变体以外的
// text-zinc-800/900 等结构色不在本门范围。
const ZINC_BODY_TEXT = /text-zinc-(500|600|700)/g;

function lineOf(text: string, index: number): number {
  let line = 1;
  for (let i = 0; i < index; i++) if (text[i] === "\n") line++;
  return line;
}

describe("视觉门:正文色 text-zinc-500/600/700 命中数必须为 0(#842 修批 P1-1)", () => {
  it("源码扫描命中数 = 0;违例列出 类名 @ 文件:行", () => {
    // 阳性对照一:正则本身活着(对着已知违例串必须命中,防正则写坏静默零命中)
    expect(ZINC_BODY_TEXT.test('className="text-sm text-zinc-600"')).toBe(true);
    ZINC_BODY_TEXT.lastIndex = 0;

    const files = walk(SRC);
    // 阳性对照二:排除面失控把扫描掏空时先在这里红,不许空集静默绿。
    // 地板 50:修批时实测全扫八十余个源文件(同 font_floor 地板口径);
    // 钉两个已知纯源文件防目录改名静默缩水。
    expect(files.length, "扫描结果异常少:排除面过宽,巡检失效").toBeGreaterThanOrEqual(50);
    expect(
      files.map((f) => relative(SRC, f)),
      "巡检未覆盖 components/ResultTable.tsx:排除面误伤了已知源文件",
    ).toContain(join("components", "ResultTable.tsx"));
    expect(
      files.map((f) => relative(SRC, f)),
      "巡检未覆盖 pages/AdminPage.tsx:排除面误伤了已知源文件",
    ).toContain(join("pages", "AdminPage.tsx"));

    const hits: string[] = [];
    for (const f of files) {
      const rel = relative(SRC, f);
      if (rel.startsWith(join("components", "ui"))) continue; // ui/ 原语不扫(见上)
      if (rel.startsWith(join("i18n", "locales"))) continue; // 词典无视觉
      const src = readFileSync(f, "utf8");
      for (const m of src.matchAll(ZINC_BODY_TEXT)) {
        hits.push(`text-zinc-${m[1]} @ ${rel}:${lineOf(src, m.index!)}`);
      }
    }
    expect(hits, `正文色 zinc-500/600/700 残留(规范:正文走 text-muted-foreground,改后跑对比度门复验):\n${hits.join("\n")}`).toEqual([]);
  });
});
