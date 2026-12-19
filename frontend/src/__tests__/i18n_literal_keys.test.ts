import { describe, it, expect } from "vitest";
import { readFileSync, readdirSync } from "node:fs";
import { join, relative } from "node:path";

// 挡粗心的守卫(#818,来源 #817 评审 P1-1:OpsPage.tsx 用了 t("ops.subnav.label")
// 但两份 locale 都没这个键,parity 测试(只比两份键集相等)查不出,页面显示裸键名)。
// 做法 = conventions.test.ts 的源码文本巡检同款:扫 src 下所有 .ts/.tsx,抓
// t("…") / t('…') / tx("…") 第一个参数是纯字符串字面量的调用(用正则,不上
// AST——挡粗心够用;tx 现无调用点,一并扫是防将来漏网),断言每个键在
// en.json 和 zh-CN.json 里都存在。
// 模板字符串键(t(`ops.cfg.${…}`))与变量键(t(labelKey))跳过:ConfigSection
// 等处靠动态键渲染成组条目,文本巡检管不了,靠 parity 测试 + 手测兜底。
const SRC = join(import.meta.dirname, ".."); // src/__tests__ → 上一级 src/

// 测试文件与 test infra(setup/i18nTestUtils 等)不巡检,同 conventions.test.ts。
const TESTISH = /(^|[\\/])(__tests__|test)([\\/])|\.test\.[cm]?[jt]sx?$/;

function walk(dir: string, out: string[] = []): string[] {
  for (const ent of readdirSync(dir, { withFileTypes: true })) {
    const p = join(dir, ent.name);
    if (ent.isDirectory()) walk(p, out);
    else if (/\.[cm]?[jt]sx?$/.test(ent.name) && !TESTISH.test(p)) out.push(p);
  }
  return out;
}

// 只认「第一个参数是纯引号字面量」:先去 // 行注释再扫(同 conventions S3,过度
// 去除只会漏报不会误报);lookbehind 排除 requestText( 这类 t 结尾的标识符和
// .t( 的成员调用。捕获组 1 = 键原文(含引号),由调用方剥壳。
const LITERAL_KEY = /(?<![\w$.])(?:t|tx)\s*\(\s*("([^"\\]|\\.)*"|'([^'\\]|\\.)*')\s*[,)]/g;

function lineOf(text: string, index: number): number {
  let line = 1;
  for (let i = 0; i < index; i++) if (text[i] === "\n") line++;
  return line;
}

describe("i18n: 源码里 t(\"字面量\") 的键都在两份 locale 里(#818)", () => {
  it("#1447 属性通道新键在两个语种都在", () => {
    const en = JSON.parse(readFileSync(join(SRC, "i18n/locales/en.json"), "utf8")) as Record<string, string>;
    const zhCN = JSON.parse(readFileSync(join(SRC, "i18n/locales/zh-CN.json"), "utf8")) as Record<string, string>;
    const keys = [
      "asset.domain_reg_date",
      "result.observable.domainAttrsTitle",
      "result.observable.domainAttrsNote",
    ];
    for (const key of keys) {
      expect(en[key], `en.json 缺 ${key}`).toBeTruthy();
      expect(zhCN[key], `zh-CN.json 缺 ${key}`).toBeTruthy();
    }
  });

  it("每个字面量键在 en.json 和 zh-CN.json 都存在;缺的列出 键名 @ 文件:行", () => {
    const en = JSON.parse(readFileSync(join(SRC, "i18n/locales/en.json"), "utf8")) as Record<string, string>;
    const zhCN = JSON.parse(readFileSync(join(SRC, "i18n/locales/zh-CN.json"), "utf8")) as Record<string, string>;
    const missingEn: string[] = [];
    const missingZh: string[] = [];
    for (const f of walk(SRC)) {
      const rel = relative(SRC, f);
      if (rel === join("i18n", "translate.ts")) continue; // 缺键返回键本身的本体,非调用方
      if (rel.startsWith(join("i18n", "locales"))) continue; // 词典本身
      const src = readFileSync(f, "utf8").replace(/\/\/.*$/gm, "");
      for (const m of src.matchAll(LITERAL_KEY)) {
        const key = m[1].slice(1, -1);
        const loc = `${key} @ ${rel}:${lineOf(src, m.index!)}`;
        if (!(key in en)) missingEn.push(loc);
        if (!(key in zhCN)) missingZh.push(loc);
      }
    }
    expect(missingEn, `源码用了但 en.json 没有的 i18n 键:\n${missingEn.join("\n")}`).toEqual([]);
    expect(missingZh, `源码用了但 zh-CN.json 没有的 i18n 键:\n${missingZh.join("\n")}`).toEqual([]);
  });
});
