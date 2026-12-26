// phase-roster.test.mjs — 相位名名单对拍(架构评审卡 8;设计 =
// docs/reports/2026-12-26-batch-night/design-card8-phase-names.md)。
// 相位名的唯一来源 = definitions.mjs 的两张定义表。本文件把 ops 侧每一张按相位名做键的
// 手抄表和定义表双向对拍:多一个键红,少一个键也红。以后新写一张按相位名做键的表,
// 在这里登记一条对拍。
// 读源码文本而不 import 这些表:它们都是模块私有(先例 report-gate-roster.test.mjs 的 tableKeys)。
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { PIPELINES } from "../../pipeline-core/pipeline/definitions.mjs";
import { phaseBlurb, detailOf } from "../../pipeline-core/pipeline/phase-log.mjs";
import { AUTO_EMIT_PSEUDO_PHASE } from "../../pipeline-core/pipeline/round-report.mjs";
import { DISCOVER_PHASES } from "../tasks/discover-round.mjs";

const HERE = import.meta.dirname;
const read = (rel) => fs.readFileSync(path.join(HERE, rel), "utf8");
const names = (ds) => ds.map((d) => d.name);

// ── 期望名单:全部从定义表算,这里不出现任何手写的相位名 ──
const ALL = [...PIPELINES.health, ...PIPELINES.discover];
const NON_TERMINAL = [...new Set(names(ALL.filter((d) => d.kind !== "terminal")))]; // FAILED 是终态,从不进阶段记录
const REPORT_VISIBLE = [...NON_TERMINAL, AUTO_EMIT_PSEUDO_PHASE]; // 报告「没做的检查」里可见的名字
const SCRIPTED = [...new Set(names(ALL.filter((d) => d.kind === "script")))]; // CLOSE 另算:bookend 也走 SCRIPT 分派表
const MODELED = [...new Set(names(ALL.filter((d) => d.kind === "model")))];

// ── 读源码文本的小工具 ──
// 从 startMark 起到其后第一个 endMark 为止切片。找不到起点/终点、切片为空或超过 6000 字符都直接判红:
// 排版一变宁可红,不许悄悄回一个空集合让对拍空过。
function slice(src, startMark, endMark) {
  const a = src.indexOf(startMark);
  assert.ok(a >= 0, `源码里找不到 ${startMark}`);
  const b = src.indexOf(endMark, a + startMark.length);
  assert.ok(b >= 0, `${startMark} 之后找不到 ${endMark}`);
  const body = src.slice(a, b + endMark.length);
  assert.ok(body.length > 0 && body.length < 6000, `切片长度异常:${body.length}`);
  return body;
}
const keysBy = (body, re) => [...body.matchAll(re)].map((m) => m[1]);
// 双向:排序后整体相等,多一个少一个都红
const sameSet = (actual, expected, what) => {
  const a = [...new Set(actual)].sort();
  const e = [...new Set(expected)].sort();
  assert.deepEqual(a, e, `${what}:键集和期望不同(实际 ${a.length} 个 / 期望 ${e.length} 个)`);
};

const phaseLogSrc = read("../../pipeline-core/pipeline/phase-log.mjs");
const stepsSrc = read("../../pipeline-core/pipeline/steps.mjs");
const reportSrc = read("../../pipeline-core/pipeline/round-report.mjs");
const FAILURE_NAMES = JSON.parse(read("../../pipeline-core/pipeline/failure-names.json"));

test("K1 BLURB 键集 = 非终态相位(FAILED 是终态,不打进入行,不在表里)", () => {
  sameSet(keysBy(slice(phaseLogSrc, "const BLURB = {", "\n};"), /^\s*([A-Z_]+):/gm), NON_TERMINAL, "BLURB");
});

test("K2 detailOf 的 case 集合 = 非终态相位 − {SYNTH(走 logSynthDone),CLOSE(没有工件)}", () => {
  const body = slice(phaseLogSrc, "export function detailOf(", "\nexport ");
  const expected = NON_TERMINAL.filter((n) => n !== "SYNTH" && n !== "CLOSE");
  sameSet(keysBy(body, /^\s*case "([A-Z_]+)":/gm), expected, "detailOf");
});

test("K3 SCRIPT 分派表键集 = script 种类的相位 ∪ {CLOSE}", () => {
  const body = slice(stepsSrc, "const SCRIPT = {", "};");
  const keys = body.slice(body.indexOf("{") + 1, body.lastIndexOf("}")).split(",").map((s) => s.trim()).filter(Boolean);
  sameSet(keys, [...SCRIPTED, "CLOSE"], "SCRIPT");
});

test("K4 MODEL_IO 分派表键集 = model 种类的相位", () => {
  sameSet(keysBy(slice(stepsSrc, "const MODEL_IO = {", "};"), /^\s*([A-Z_]+):\s*\{/gm), MODELED, "MODEL_IO");
});

test("K5 failure-names.json 的 phases 键集 = 非终态相位 ∪ 报告行伪相位 AUTO_EMIT", () => {
  sameSet(Object.keys(FAILURE_NAMES.phases), REPORT_VISIBLE, "failure-names.phases");
});

// 已知缺口(临时,卡 8 的 U3 补行后删除):ANCHOR_SWEEP 可降级,但表里还没有。
// 补上之后下面最后一条断言会红,提醒把这一行删掉——缺口留不成永久豁免。
const KNOWN_GAPS = new Set(["ANCHOR_SWEEP"]);
const NOT_DONE_EXPECTED = [...ALL.filter((d) => d.fail?.degrade && d.name !== "RETRO").map((d) => d.name), "SYNTH"];
// RETRO 不在表里:降级时 retro 文件根本没写,原因只在 gates.json。
// SYNTH 在表里:摘要超行的标记件,不是失败后的降级,定义表的 fail.degrade 不管这件事。

test("K6 STAGE_NOT_DONE_SOURCE 键集 = 可降级相位 − RETRO + SYNTH(ANCHOR_SWEEP 是已知缺口,等 U3 补)", () => {
  const actual = keysBy(slice(reportSrc, "const STAGE_NOT_DONE_SOURCE = {", "};"), /\b([A-Z_]+):\s/g);
  sameSet([...actual, ...KNOWN_GAPS], NOT_DONE_EXPECTED, "STAGE_NOT_DONE_SOURCE");
  for (const g of KNOWN_GAPS) assert.ok(!actual.includes(g), `${g} 已经补进表了:把 KNOWN_GAPS 里的这一项删掉`);
});

test("K7 NOT_DONE_HUMAN 的键都在 STAGE_NOT_DONE_SOURCE 里", () => {
  const sources = keysBy(slice(reportSrc, "const STAGE_NOT_DONE_SOURCE = {", "};"), /\b([A-Z_]+):\s/g);
  const humans = keysBy(slice(reportSrc, "const NOT_DONE_HUMAN = {", "};"), /^\s{2}([A-Z_]+):\s*\(/gm);
  assert.ok(humans.length > 0, "NOT_DONE_HUMAN 切片没读到键");
  for (const k of humans) assert.ok(sources.includes(k), `NOT_DONE_HUMAN 有 ${k},STAGE_NOT_DONE_SOURCE 里没有`);
});

test("K8 DISCOVER_PHASES = 发现轮非终态相位的小写名,保序", () => {
  const expected = names(PIPELINES.discover.filter((d) => d.kind !== "terminal")).map((n) => n.toLowerCase());
  assert.deepEqual([...DISCOVER_PHASES], expected);
});

test("K9 三处名单是按定义表算出来的(防止以后改回手抄)", () => {
  const healthSrc = read("../tasks/health-round.mjs");
  const discoverSrc = read("../tasks/discover-round.mjs");
  assert.match(healthSrc, /MODEL_PHASES = new Set\(\s*HEALTH_PIPELINE\.filter\(/);
  assert.match(discoverSrc, /DISCOVER_PHASES = Object\.freeze\(\s*DISCOVER_PIPELINE\.filter\(/);
  assert.match(discoverSrc, /STAGE_OF_PHASE = Object\.freeze\(\s*Object\.fromEntries\(DISCOVER_PHASES\.map\(/);
});

test("B1 每个非终态相位都有一句话文案;FAILED 和乱写的名字返回空串", () => {
  for (const n of NON_TERMINAL) assert.notEqual(phaseBlurb(n), "", `BLURB 缺 ${n}`);
  assert.equal(phaseBlurb("FAILED"), "");
  assert.equal(phaseBlurb("NOPE_NOT_A_PHASE"), "");
});

test("B2 每个非终态相位(除 SYNTH、CLOSE)在空目录下都报「工件缺席或读败」;SYNTH、CLOSE、FAILED 返回 null", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "phase-roster-"));
  try {
    for (const n of NON_TERMINAL) {
      if (n === "SYNTH" || n === "CLOSE") assert.equal(detailOf(n, dir), null, `${n} 不该有 detailOf 分支`);
      else assert.match(String(detailOf(n, dir)), /^工件缺席或读败:/, `${n} 的 detailOf 在空目录下应报工件缺席,实际:${detailOf(n, dir)}`);
    }
    assert.equal(detailOf("FAILED", dir), null);
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});
