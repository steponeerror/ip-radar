// report-gate-roster.test.mjs — 报告门名单三处一致(#961 评审 P2-8d):
// 门代码(gates.mjs GATES / definitions.mjs DISCOVER_PIPELINE)= 前端说明表 =
// 前端格式化函数表。ops 门加门/删门时前端两张表不跟上会红(gates.mjs 新增门时
// 两边都不会红的缺口补上)。前端侧无 import 面(ops 不能引 TS),按文本键集读:
// 文件读取 + 正则抽 `键名: G(` 行(键集正则,不锁文案)。
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";

const HERE = import.meta.dirname;
const { GATES } = await import(path.join(HERE, "../../pipeline-core/pipeline/gates.mjs"));
const { HEALTH_PIPELINE, DISCOVER_PIPELINE } = await import(path.join(HERE, "../../pipeline-core/pipeline/definitions.mjs"));

const OPS_REPORT_TS = path.join(HERE, "../../../frontend/src/pages/opsReport.ts");
// 键集抽取:`G_XXX: G(` / `G_XXX: (r, lc)` / `G_XXX: () => null`(表体段落内)
const tableKeys = (text, section) => {
  // S-2:锚整声明「export const X」,不锚裸名字——前一张表的注释提到后表名时不会切错段
  const start = text.indexOf(`export const ${section}`);
  assert.ok(start >= 0, `opsReport.ts 缺段 ${section}`);
  const nextDecl = text.indexOf("\nexport ", start + 1);
  const body = text.slice(start, nextDecl === -1 ? text.length : nextDecl);
  return [...body.matchAll(/^\s*(G_[A-Z_]+):/gm)].map((m) => m[1]);
};

test("#961 P2-8d:健康 11 / 发现 6 门名单三处一致(门代码 = 说明表 = 格式化函数表)", () => {
  const discover = DISCOVER_PIPELINE.map((s) => s.gate).filter(Boolean);
  const health = HEALTH_PIPELINE.map((s) => s.gate).filter(Boolean);
  assert.ok(health.every((g) => g in GATES), "健康门全部在 GATES 注册表内");
  assert.equal(health.length, 11, `健康门 11 道,实得 ${health.length}:${health.join(",")}`);
  assert.equal(discover.length, 6, `发现门 6 道,实得 ${discover.length}:${discover.join(",")}`);

  const ts = fs.readFileSync(OPS_REPORT_TS, "utf8");
  const healthExpl = tableKeys(ts, "HEALTH_GATE_EXPLAINERS");
  const discoverExpl = tableKeys(ts, "DISCOVER_GATE_EXPLAINERS");
  const healthHuman = tableKeys(ts, "HEALTH_GATE_HUMAN");
  const discoverHuman = tableKeys(ts, "DISCOVER_GATE_HUMAN");
  assert.deepEqual([...healthExpl].sort(), [...health].sort(), "健康说明表键集 = 门代码");
  assert.deepEqual([...discoverExpl].sort(), [...discover].sort(), "发现说明表键集 = 门代码");
  assert.deepEqual([...healthHuman].sort(), [...health].sort(), "健康格式化函数表键集 = 门代码");
  assert.deepEqual([...discoverHuman].sort(), [...discover].sort(), "发现格式化函数表键集 = 门代码");
});
