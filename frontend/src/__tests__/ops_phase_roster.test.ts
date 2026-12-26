// ops_phase_roster.test.ts — 相位名的 locale 词条对拍(架构评审卡 8;设计 =
// docs/reports/2026-12-26-batch-night/design-card8-phase-names.md §5.2)。
// 前端不再手抄相位名单:词条键 = `ops.phase.<相位名>` 按规则拼(opsReport.ts 的 phaseKey)。
// 这条测试拿 ops 侧的 failure-names.json 当桥——它是「报告里可见的相位名单」,ops 的
// agent-v2/tests/phase-roster.test.mjs 已经把它和定义表对拍过——再比两包 locale 的词条键集。
// 读文件走文本 + JSON.parse,不跨包引运行代码(规矩出处:ops_vocab.test.ts 头注)。
import { describe, expect, it } from "vitest";
import { readFileSync, readdirSync, statSync } from "node:fs";
import { join } from "node:path";
import en from "../i18n/locales/en.json";
import zhCN from "../i18n/locales/zh-CN.json";
import { phaseHuman } from "../pages/opsReport";

const REPO_ROOT = join(import.meta.dirname, "..", "..", "..");
const FAILURE_NAMES = JSON.parse(readFileSync(join(REPO_ROOT, "ops/pipeline-core/pipeline/failure-names.json"), "utf8")) as {
  phases: Record<string, string>;
};
const PHASES = Object.keys(FAILURE_NAMES.phases).sort();
const PREFIX = "ops.phase.";
const phaseNames = (dict: Record<string, unknown>) =>
  Object.keys(dict).filter((k) => k.startsWith(PREFIX)).map((k) => k.slice(PREFIX.length)).sort();

// 译不出回键本身——和 translate.ts 缺键返回键的规矩一致
const makeT = (dict: Record<string, unknown>) => (key: string) => (key in dict ? String(dict[key]) : key);

describe("相位名 locale 词条对拍(卡 8)", () => {
  it("F1 zh-CN 的 ops.phase.* 键集 = failure-names.json 的 phases 键集(双向)", () => {
    expect(phaseNames(zhCN), "zh-CN.json").toEqual(PHASES);
  });

  it("F2 en 的 ops.phase.* 键集 = failure-names.json 的 phases 键集(双向)", () => {
    expect(phaseNames(en), "en.json").toEqual(PHASES);
  });

  it("F3 每个相位名在 zh-CN、en 下都译得出人话;名单外的名字(FAILED、乱写的)回原码", () => {
    for (const dict of [zhCN, en]) {
      const t = makeT(dict);
      for (const name of PHASES) {
        expect(`${PREFIX}${name}` in dict, `${name} 缺词条`).toBe(true);
        expect(t(`${PREFIX}${name}`)).not.toBe(`${PREFIX}${name}`);
        expect(phaseHuman(t, name)).toBe(t(`${PREFIX}${name}`));
      }
      expect(phaseHuman(t, "FAILED")).toBe("FAILED");
      expect(phaseHuman(t, "NOPE_NOT_A_PHASE")).toBe("NOPE_NOT_A_PHASE");
    }
  });

  it("F4 前端源码里不再有按相位名做键的手抄表(≥3 个相位名后跟冒号的文件数 = 0)", () => {
    const srcRoot = join(REPO_ROOT, "frontend/src");
    const files: string[] = [];
    const walk = (dir: string) => {
      for (const ent of readdirSync(dir)) {
        const p = join(dir, ent);
        if (statSync(p).isDirectory()) walk(p);
        else if (/\.(ts|tsx)$/.test(ent) && !/\.test\.|__tests__/.test(p)) files.push(p);
      }
    };
    walk(srcRoot);
    const re = new RegExp(`\\b(${PHASES.join("|")})\\s*:`, "g");
    const flagged = files
      .map((p) => [p, new Set((readFileSync(p, "utf8").match(re) ?? []).map((m) => m.replace(/\s*:/, "")))] as const)
      .filter(([, names]) => names.size >= 3)
      .map(([p]) => p);
    expect(flagged, "这些文件又手抄了相位名单").toEqual([]);
  });
});
