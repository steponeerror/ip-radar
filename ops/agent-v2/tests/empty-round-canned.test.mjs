// empty-round-canned.test.mjs — #1631 空轮短路(票面:canned 工件,非 skip 状态):
// 零幸存信号的健康轮,TRIAGE/SYNTH 不再放模型子任务——直落 canned 工件
// (03-triage-hypotheses.json hypotheses=[] + digest「本轮零筛后信号」+ 转录标记件;
// 07-synth-report.md 三节 + 计数契约同款 + 转录标记件),G_TRIAGE/G_SYNTH 门照评照过,
// DEEP 金轨迹保活回路不动(#162 裁定①),ledger 行形状不变(canned 不进台账行;review-1645 P1:
// 行尾尾注会被 daily-digest parseLedgerRows 与后端 _ops_read 判 unknown——空轮行形与非空轮逐字同)。
// 非空轮不变 = health-e2e.test.mjs 首测全量钉(信封相位表/工件/transcript 逐字面)。
import "./.e2e-env.mjs"; // 首位:env 先行件(EVAL_PY=shared.mjs 加载期常量,晚设无效)
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { Harness } from "@earendil-works/pi-durable";
import { BACKGROUND_CONTEXT } from "@earendil-works/chord/context";
import { openNodeSqliteStorage } from "@earendil-works/pi-durable/storage/sqlite/node";
import { createModels } from "@earendil-works/pi-ai";
import { OPS_HEALTH_ROUND } from "../tasks/health-round.mjs";
import { fauxBundle } from "../run-discover.mjs";
import { buildRegistry } from "../registry.mjs";

const AGENT = path.resolve(import.meta.dirname, "..", "..", "pipeline-core");
const FIXTURES = path.join(AGENT, "fixtures", "pipeline");
const BDEF = "https://www.binarydefense.com/banlist.txt";

// 空轮世界:1 条 dshield 冻结旗标被 R1 抑制(suppressed=1),幸存集=[]。
function seedWorldEmpty(roundId) {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "v2-empty-round-"));
  const docs = path.join(tmp, "docs");
  const ops = path.join(docs, "ops");
  const roundDir = path.join(ops, "rounds", roundId);
  fs.mkdirSync(path.join(ops, "precedents"), { recursive: true });
  fs.mkdirSync(path.join(ops, "rules"), { recursive: true });
  fs.mkdirSync(path.join(ops, "items"), { recursive: true });
  fs.mkdirSync(roundDir, { recursive: true });
  fs.writeFileSync(path.join(ops, "precedents", "_schema.md"), "schema 说明(注入排除面)。\n");
  fs.writeFileSync(path.join(ops, "rules", "suppressions.json"), JSON.stringify({ version: 1, rules: [
    { id: "R1", adopted: "2026-10-24", adopted_via: "item-fixture", match: { bucket: "frozen", url_shape: "*dshield.org*" },
      action: "suppress", note: "fixture:dshield 冻结读数为已知探测伪迹", review_at: "2027-01-24" } ] }, null, 2) + "\n");
  fs.writeFileSync(path.join(roundDir, "01-probe-summary.json"), JSON.stringify({ ok: true, round_id: roundId, urls_n: 1, attempted_n: 1,
    buckets: { fresh: 0, frozen: 1, unreachable: 0, token_required: 0, no_lm: 0 },
    flags: [
      { signal_id: "https://lists.dshield.org/block.txt", url: "https://lists.dshield.org/block.txt", bucket: "frozen", source: "dshield", age_days: 200, last_modified: "canned-200d" },
    ], matrix: { ok: true, exit_code: 0, violation_n: 0 } }, null, 2) + "\n");
  fs.writeFileSync(path.join(roundDir, "02-verify-survivors.json"), JSON.stringify({ survivors: [],
    known_noise_digest: [{ id: "R1", action: "suppress", match: { bucket: "frozen", url_shape: "*dshield.org*" }, note: "fixture", review_at: "2027-01-24" }], rules_version: 1, in_flight_n: 0 }, null, 2) + "\n");
  fs.writeFileSync(path.join(roundDir, "02-verify-suppressed.json"), JSON.stringify({ suppressed: [
    { signal_id: "https://lists.dshield.org/block.txt", source: "dshield", bucket: "frozen", age_days: 200, url: "https://lists.dshield.org/block.txt", rule_id: "R1" },
  ], rules_version: 1 }, null, 2) + "\n");
  const prev = { ...process.env };
  process.env.DOCS_ROOT = docs;
  process.env.PRECEDENTS_DIR = path.join(ops, "precedents");
  process.env.LEDGER_FILE = path.join(ops, "ledger.md");
  process.env.OPS_SWEEP_DRY_RUN = "1";
  process.env.IP_RADAR_EVAL_DIR = path.join(tmp, "eval-empty"); // #352:变异自检提醒面钉确定性
  return { tmp, docs, ops, roundDir, restore: () => {
    for (const k of ["DOCS_ROOT", "PRECEDENTS_DIR", "LEDGER_FILE", "OPS_SWEEP_DRY_RUN", "IP_RADAR_EVAL_DIR"])
      if (k in prev) process.env[k] = prev[k]; else delete process.env[k];
  } };
}

const jsonOf = (p) => JSON.parse(fs.readFileSync(p, "utf8"));

test("空轮短路 E2E:零幸存信号轮 TRIAGE/SYNTH canned 直落,零模型调用(DEEP 保活保留),门照过,台账行形不变(#1631)", async () => {
  const roundId = "2026-12-20-1900-health";
  const w = seedWorldEmpty(roundId);
  const storage = await openNodeSqliteStorage(path.join(w.tmp, "t.sqlite"));
  const context = BACKGROUND_CONTEXT;
  const adm = { ok: true, projected: 0.06, month: "2026-12", spend: 0.01, counted: 1, skipped: 0, est: 0.05, cap: 30 };
  try {
    const harness = await Harness.open(storage, { models: createModels(), registry: buildRegistry() }, context);
    try {
      harness.resume();
      const root = await harness.root(context);
      const taskId = await root.commit((tx) => tx.createTask(OPS_HEALTH_ROUND, {
        roundId, fromPhase: "TRIAGE", modelFace: "faux", fixturesDir: FIXTURES, monthlyAdmission: adm,
      }, { ownership: { kind: "conversation" } }), context);
      const settled = await harness.waitForTask(taskId, context);
      const outcome = settled.state.outcome;
      assert.equal(outcome.status, "completed", `空轮未完成:${JSON.stringify(outcome)}`);
      const env = outcome.result.envelope;
      assert.equal(env.ok, true);
      const stage = (n) => env.pipeline.stages.find((s) => s.name === n);
      // —— 相位表:TRIAGE/SYNTH=done+canned(不是 skipped,下游不判失败不判跑过模型);
      // DISPATCH=skipped(既有 no_need_deep);DEEP=done(金轨迹保活,#162 裁定①)——
      assert.deepEqual(env.pipeline.stages.map((s) => s.name),
        ["TRIAGE", "DISPATCH", "DEEP", "ITEMIZE", "SYNTH", "ANCHOR_SWEEP", "RETRO", "SAME_START_AUDIT", "CLOSE"]);
      assert.equal(stage("TRIAGE").status, "done");
      assert.equal(stage("TRIAGE").canned, "empty_round");
      assert.equal(stage("TRIAGE").usage, null, "TRIAGE canned 零 usage(不计模型钱)");
      assert.equal(stage("SYNTH").status, "done");
      assert.equal(stage("SYNTH").canned, "empty_round");
      assert.equal(stage("SYNTH").usage, null, "SYNTH canned 零 usage");
      assert.equal(stage("DISPATCH").status, "skipped", "既有 no_need_deep 跳过面不变");
      assert.equal(stage("DEEP").status, "done", "DEEP 保活回路不动(#162 裁定①)");
      // 零模型调用面(TRIAGE/SYNTH canned):唯一模型调用=DEEP 保活一次,直接钉 09-budget.json 读数(review-1645 P2)
      const budget = jsonOf(path.join(w.roundDir, "09-budget.json"));
      assert.equal(budget.readings.model_calls, 1, `空轮模型调用数=1(DEEP 保活;票面口径):${JSON.stringify(budget.readings)}`);
      // usage 求和律:唯一模型花费=DEEP 保活一次调用
      assert.equal(env.usage.totalTokens > 0, true, `DEEP faux usage 在:${JSON.stringify(env.usage)}`);
      const sumUsage = env.pipeline.stages.filter((s) => s.usage).reduce((a, s) => a + s.usage.totalTokens, 0);
      assert.equal(sumUsage, env.usage.totalTokens, "各步求和==信封 usage(P0-⑤)");
      // —— canned 工件:03 hypotheses=[] + digest + canned 标记;转录标记件在 ——
      const h3 = jsonOf(path.join(w.roundDir, "03-triage-hypotheses.json"));
      assert.deepEqual(h3.hypotheses, []);
      assert.equal(h3.digest, "本轮零筛后信号");
      assert.equal(h3.canned, "empty_round");
      const tt = fs.readFileSync(path.join(w.roundDir, "03-triage-transcript.jsonl"), "utf8").split("\n").filter(Boolean).map((l) => JSON.parse(l));
      assert.ok(tt.some((l) => l.type === "input" && l.canned), "TRIAGE 转录含 canned 标记行(审计痕迹不丢)");
      // —— canned 07:三节 + 计数契约同款 ——
      const rep = fs.readFileSync(path.join(w.roundDir, "07-synth-report.md"), "utf8");
      for (const sec of ["## 注入判例", "## 异常清单", "## 摘要"]) assert.ok(rep.includes(sec), `三节缺:${sec}`);
      assert.match(rep, /created=0 reopened=0 deduped=0 suppressed=1/);
      assert.match(rep, /confirmed=0 refuted=0 unresolved=0/);
      assert.ok(rep.includes("无判例"), "canned 注入判例节=无判例(闭合校验合法面)");
      const st = fs.readFileSync(path.join(w.roundDir, "07-synth-transcript.jsonl"), "utf8").split("\n").filter(Boolean).map((l) => JSON.parse(l));
      assert.ok(st.some((l) => l.type === "input" && Array.isArray(l.meta?.injected)), "SYNTH 转录含 input 行(injected 闭集供 G_SYNTH 读)");
      // —— 门照评照过(gates.json 留痕)——
      const gates = jsonOf(path.join(w.roundDir, "gates.json"));
      for (const g of ["G_TRIAGE", "G_DEEP", "G_SYNTH", "G_ITEMIZE"]) {
        const rec = gates.records.filter((r) => r.name === g).at(-1);
        assert.ok(rec?.pass, `${g} 在 canned 路径过:${JSON.stringify(rec)}`);
      }
      assert.ok(!gates.records.some((r) => !r.pass), `无门败:${JSON.stringify(gates.records)}`);
      // —— 台账:行形状与非空轮逐字同(轮 id 后紧跟 |,无尾注;review-1645 P1 钉行形)——
      const ledger = fs.readFileSync(w.ops + "/ledger.md", "utf8");
      assert.match(ledger, new RegExp(`pipeline:${roundId} \\|`), `台账行形状不变(空轮=非空轮同形):\n${ledger}`);
      assert.ok(!ledger.includes("canned="), `台账行无 canned 尾注:\n${ledger}`);
      // —— 06 manifest:零行(ITEMIZE 空转照跑,round_health_tick 挂点不变)——
      const m = jsonOf(path.join(w.roundDir, "06-itemize-manifest.json"));
      assert.deepEqual(m.rows, []);
      assert.equal(m.suppressed, 1);
      // —— 轮报告:结论档「不用管」文案照旧 + 空轮短路显形 ——
      const reportPath = path.join(w.ops, "packages", `${roundId}.md`);
      const report = fs.readFileSync(reportPath, "utf8");
      assert.match(report, /\*\*结论:不用管。\*\* 这轮没有需要你看的新事;1 条信号都是老问题,已按规则降权留痕。/);
      assert.ok(report.includes("空轮短路"), "轮报告显形空轮短路");
      assert.ok(report.includes("幸存信号:0"), "分型读数幸存 0");
      // —— state.json 终态镜像:done + canned 字段在 ——
      const state = jsonOf(path.join(w.roundDir, "state.json"));
      assert.equal(state.status, "done");
      assert.equal(state.stages.find((s) => s.name === "TRIAGE")?.canned, "empty_round");
    } finally { await harness.close(context); }
  } finally { w.restore(); fs.rmSync(w.tmp, { recursive: true, force: true }); }
});

test("空轮谓词工件缺席=非空口径:emptyRoundSurvivors/synthCannedEligible 都不判真(review-1645 P2 对称)", async () => {
  const { emptyRoundSurvivors, synthCannedEligible } = await import("../tasks/health-round.mjs").then(() => import("../../pipeline-core/pipeline/steps.mjs"));
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "v2-empty-pred-"));
  try {
    const ctx = { dir: tmp }; // 空目录:02/03/06 工件全缺席
    assert.equal(emptyRoundSurvivors(ctx), false, "02 缺席 → 不判空轮");
    assert.equal(synthCannedEligible(ctx), false, "03/06 缺席 → 不判 eligible");
    // 坏 JSON(读回 null)同口径
    fs.writeFileSync(path.join(tmp, "02-verify-survivors.json"), "{broken");
    fs.writeFileSync(path.join(tmp, "03-triage-hypotheses.json"), "{broken");
    fs.writeFileSync(path.join(tmp, "06-itemize-manifest.json"), "{broken");
    assert.equal(emptyRoundSurvivors(ctx), false, "02 坏件 → 不判空轮");
    assert.equal(synthCannedEligible(ctx), false, "03/06 坏件 → 不判 eligible");
  } finally { fs.rmSync(tmp, { recursive: true, force: true }); }
});
