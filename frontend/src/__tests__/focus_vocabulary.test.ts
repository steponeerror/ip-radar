import { describe, it, expect } from "vitest";
import { readFileSync, readdirSync } from "node:fs";
import { join, relative } from "node:path";

// 焦点词汇巡检门(#843,规范 §四 D-13 统一裁决):全仓焦点态只许一种写法——
//   focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring
// 滚动容器内(overflow-auto 贴边会被裁)用 #817 评审 S-8 的内画轮廓
//   focus-visible:outline-2 focus-visible:-outline-offset-2 focus-visible:outline-ring
// 禁止:旧「只换边框色」焦点(focus:border-*)、focus:ring-*(非 focus-visible)、
// ring-ring/50 半透明环(shadcn 件统一改全不透明 ring-ring)、色板色焦点
// (outline-emerald-*)、以及不带配对环的裸 outline-none。
// 做法 = font_floor.test.ts(#836)同款源码文本巡检:扫 src 下 .ts/.tsx,
// 命中数必须为 0,报错带「文件:行」直接可修。有意不剥 // 注释(偏严不偏松,
// 同 font_floor 评审修批 S-1);注释里的示意类名会被拦,写例子请用假类名。
const SRC = join(import.meta.dirname, ".."); // src/__tests__ → 上一级 src/

// 测试文件与 test infra 不巡检(同 i18n_literal_keys.test.ts 的 TESTISH)。
const TESTISH = /(^|[\\/])(__tests__|test)([\\/])|\.test\.[cm]?[jt]sx?$/;

function walk(dir: string, out: string[] = []): string[] {
  for (const ent of readdirSync(dir, { withFileTypes: true })) {
    const p = join(dir, ent.name);
    if (ent.isDirectory()) walk(p, out);
    else if (/\.[cm]?[jt]sx?$/.test(ent.name) && !TESTISH.test(relative(SRC, p))) out.push(p);
  }
  return out;
}

// 任意位置的字面类名(字符串里、模板串里、多类串中段都算)。
const BARE_PATTERNS: Array<[RegExp, string]> = [
  [/focus:ring-/g, "focus:ring-(焦点态必须走 focus-visible:)"],
  [/focus:border-/g, "focus:border-(旧「只换边框色」焦点,统一改 ring-2 ring-ring)"],
  [/ring-ring\//g, "ring-ring/(半透明焦点环,统一改全不透明 ring-ring)"],
  [/outline-emerald/g, "outline-emerald(焦点色板色,统一改语义令牌 outline-ring)"],
];

// 裸 outline-none:同行必须有配对环(focus-visible 形态的 ring-2,含
// has-[...:focus-visible]:ring-2 变体)——去掉旧焦点态后不许留下「看不见焦点」。
const PAIRED_RING = /focus-visible.{0,3}ring-2/;

// 白名单(只豁免 outline-none 配对规则,其余四模式在白名单文件里照拦):
// 键值 = 相对 src 路径;值 = 豁免原因(评审可核)。
const OUTLINE_NONE_WAIVERS: Record<string, string> = {
  // DialogPrimitive.Popup 弹层容器本身不落 Tab 焦点(base-ui 焦点陷阱把焦点
  // 交给内部首个可聚焦控件),容器 outline-none 是防容器自带外圈,非焦点词汇违例
  "components/Modal.tsx": "Dialog 弹层容器不接收 Tab 焦点,焦点环由内部控件承担",
  "components/ui/dialog.tsx": "同 Modal.tsx:shadcn DialogContent 容器,不接收 Tab 焦点",
  // Combobox 内层 input 的焦点环由外层 wrapper 的 focus-within:ring-2 承担,
  // 内层 outline-none 是防 UA 默认外圈与 wrapper 环叠成双环
  "components/ui/combobox.tsx": "内层 input 焦点环由 wrapper focus-within:ring-2 承担",
};

function lineOf(text: string, index: number): number {
  let line = 1;
  for (let i = 0; i < index; i++) if (text[i] === "\n") line++;
  return line;
}

describe("焦点词汇巡检门(#843):D-13 统一焦点写法——违例必须为 0", () => {
  it("正则与配对检测本身有效(阳性对照:喂已知违例样串必须命中)", () => {
    const bad = "border border-zinc-700 focus:border-emerald-600 focus:outline-none focus:ring-2 focus:ring-emerald-500/20 focus-visible:ring-ring/50 outline-emerald-500";
    for (const [re] of BARE_PATTERNS) expect(bad.match(re), `模式 ${re} 没抓到违例样串`).not.toBeNull();
    expect(PAIRED_RING.test("focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring")).toBe(true);
    expect(PAIRED_RING.test("focus-visible:outline-none")).toBe(false);
    // 探针失效(空集静默绿)比抓漏更危险——先在这里红
  });

  it("源码扫描命中数 = 0;违例列出 模式 @ 文件:行", () => {
    const files = walk(SRC);
    // 阳性对照(同 font_floor):排除面失控把扫描掏空时先在这里红。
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
      for (const [re, why] of BARE_PATTERNS) {
        for (const m of src.matchAll(re)) {
          hits.push(`${why} @ ${rel}:${lineOf(src, m.index!)}`);
        }
      }
      const lines = src.split("\n");
      lines.forEach((ln, i) => {
        if (!ln.includes("outline-none")) return;
        if (PAIRED_RING.test(ln)) return;
        if (OUTLINE_NONE_WAIVERS[rel]) return; // 白名单(原因见表内注释)
        hits.push(`outline-none 无配对 focus-visible ring-2 @ ${rel}:${i + 1}`);
      });
    }
    expect(hits, `焦点词汇违例(#843/D-13,统一 focus-visible:ring-2 ring-ring):\n${hits.join("\n")}`).toEqual([]);
  });
});
