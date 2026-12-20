import { describe, it, expect } from "vitest";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import en from "../i18n/locales/en.json";
import zhCN from "../i18n/locales/zh-CN.json";

// 档案页第 2 步·历史执行 T3:错误码与断路器词表名单一致性(设计稿
// docs/reports/2026-12-07-day-batch/ops-archive-redesign/ledger-design.md §2.4;
// 裁决 #5:措辞按 §2.4 表,「以后加错误码不同步就红」)。
// 名单真源不用 import(ops 侧是 ESM,前端 vitest 不跨包引运行代码):用正则
// 读数组字面量,与 i18n_literal_keys.test.ts 的「文本巡检挡粗心」同款思路。
// 断言:两份 locale 的 ops.note.code.* 键集相等,且 = ERROR_CODES(16 词闭集,
// ops/pipeline-core/error-codes.mjs 单源)∪ {"faulted"}(台账外词面,
// ops/agent-v2/tasks/add-round.mjs writeFaultedMirror);长句 codeHint.* 键集
// 与短句相等;断路器通道键集 = BREAKER_CHANNELS(恰五员)。#1650:ops.note.breaker.*
// 四死键(记数码三码 + ok,运行时零消费方,所有者裁「不做渲染」)连同记数码断言
// 一起删,现以「键集为空」防回流。
const REPO_ROOT = join(import.meta.dirname, "..", "..", "..");

// 从源码文本抓 `export const NAME = ["a", "b", …]` 的字符串成员(数组可能跨行)。
function exportedStringArray(src: string, name: string): string[] {
  const m = src.match(new RegExp(`export const ${name} = \\[([^\\]]*)\\]`));
  expect(m, `源码里找不到 export const ${name} = […]`).toBeTruthy();
  return [...m![1].matchAll(/"([a-z_]+)"/g)].map((s) => s[1]);
}

const errorCodesSrc = readFileSync(join(REPO_ROOT, "ops/pipeline-core/error-codes.mjs"), "utf8");
const breakerSrc = readFileSync(join(REPO_ROOT, "ops/pipeline-core/tools/breaker.mjs"), "utf8");
const addRoundSrc = readFileSync(join(REPO_ROOT, "ops/agent-v2/tasks/add-round.mjs"), "utf8");

const ERROR_CODES = exportedStringArray(errorCodesSrc, "ERROR_CODES");
const BREAKER_CHANNELS = exportedStringArray(breakerSrc, "BREAKER_CHANNELS");
// faulted 不在 ERROR_CODES 信封闭集里(是运行框架对整轮的判死,add-round.mjs:632
// writeFaultedMirror),台账行可带,词表必须收——正则钉住该写口仍在,写口改名时此测
// 先红,提醒同步本名单。
expect(addRoundSrc.includes('errorCode: "faulted"'), "add-round.mjs 的 faulted 写口消失了,词表来源要同步").toBe(true);
const LEDGER_CODES = [...ERROR_CODES, "faulted"].sort();

const keysWithPrefix = (dict: Record<string, string>, prefix: string) =>
  Object.keys(dict).filter((k) => k.startsWith(prefix)).map((k) => k.slice(prefix.length)).sort();

describe("错误码与断路器词表名单一致性(T3,设计 §2.4)", () => {
  it("ops.note.code.* 键集:两 locale 相等,且 = ERROR_CODES ∪ {faulted}", () => {
    const zh = keysWithPrefix(zhCN, "ops.note.code.");
    const enKeys = keysWithPrefix(en, "ops.note.code.");
    expect(zh).toEqual(enKeys);
    expect(zh).toEqual(LEDGER_CODES);
  });

  it("ops.note.codeHint.* 长句键集与短句相等(两 locale)", () => {
    expect(keysWithPrefix(zhCN, "ops.note.codeHint.")).toEqual(keysWithPrefix(zhCN, "ops.note.code."));
    expect(keysWithPrefix(en, "ops.note.codeHint.")).toEqual(keysWithPrefix(en, "ops.note.code."));
  });

  it("断路器通道键集 = BREAKER_CHANNELS(恰五员);记数码键已删(#1650),键集为空", () => {
    expect(keysWithPrefix(zhCN, "ops.note.channel.")).toEqual([...BREAKER_CHANNELS].sort());
    expect(keysWithPrefix(en, "ops.note.channel.")).toEqual([...BREAKER_CHANNELS].sort());
    // #1650:ops.note.breaker.* 四死键已删,键集为空(防回流钉子)。
    expect(keysWithPrefix(zhCN, "ops.note.breaker.")).toEqual([]);
    expect(keysWithPrefix(en, "ops.note.breaker.")).toEqual([]);
  });

  it("每个词条非空字符串(parity 测试已兜底,这里只钉新加的三个前缀不踩空值)", () => {
    for (const dict of [zhCN, en]) {
      for (const [k, v] of Object.entries(dict)) {
        if (k.startsWith("ops.note.code.") || k.startsWith("ops.note.codeHint.") ||
            k.startsWith("ops.note.channel.")) {
          expect(v, `${k}`).not.toBe("");
        }
      }
    }
  });
});
