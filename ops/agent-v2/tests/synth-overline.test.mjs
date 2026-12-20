// synth-overline.test.mjs — #1563 SYNTH 摘要超行「带约束重试一次→仍超行降级裁剪」专用 E2E。
// 两条桩模型轮(faux 罐装,零网络):
//   测 1:第一次回 11 行摘要(G_SYNTH 行数门拦)→ 带约束+上一稿重试 → 第二次回 8 行 →
//        轮完成、无裁剪标记(transcript input 行 meta.overline_retry=机读留痕);
//   测 2:两次都回 11 行 → 重试尽 → 降级裁到前 10 行(07-synth-trim.json 标记+
//        envelope 相位记录 degraded+synth_trimmed+轮报告人读面「摘要被裁」),轮不失败。
// 世界装配/罐装回合同 health-e2e.test.mjs(seedWorld 同法:01/02 前置工件+判例/规则库+env 全 tmp)。
import "./.e2e-env.mjs"; // 首位:env 先行件(OPS_EVAL_PY=shared.mjs 加载期常量,晚设无效)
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
import { buildRegistry } from "../registry.mjs";
import { SYNTH_TRIM } from "../../pipeline-core/artifacts.mjs";

const AGENT = path.resolve(import.meta.dirname, "..", "..", "pipeline-core");
const FIXTURES = path.join(AGENT, "fixtures", "pipeline");
const PREC = "2026-06-01-golden-aggregator.md";
const CINS = "https://cinsscore.com/list/ci-badguys.txt";
const BDEF = "https://binarydefense.com/banlist.txt";
const CINS_SLUG = "https-cinsscore.com-list-ci-badguys.txt";
const BDEF_SLUG = "https-binarydefense.com-banlist.txt";

const PREC_BODY = `---\nid: 2026-06-01-golden-aggregator\ndate: 2026-06-01\nsubject: fixture — 聚合器候选必须实测排他率\ncontext: >\n  聚合器形状候选,上游映射推断重叠不可信。\nhuman_ruling: >\n  实测排他率 50.0%,推翻 REJECT,立项。\nreward:\n  hard_gates:\n    exclusive_rate: "50.0%"\n  ruling_agreement: overruled\n---\n\n正文检索词:聚合器 排他率 回声 冻结 违例。\n`;

// 罐装 SYNTH 报告(三节;摘要行数=入参;计数行居首与提示词契约同形)。
const synthReport = (nLines) => {
  const counts = [
    "- 计数: created=2 reopened=0 deduped=0 suppressed=1",
    "- 深验: confirmed=1 refuted=1 unresolved=0;探测桶 frozen=3",
    "- P4 轮:DEEP 真开启(evidence=A 一律选择对,宿主回填;条目经 ops-items 桥落四键面)。",
  ];
  const filler = Array.from({ length: Math.max(0, nLines - counts.length) }, (_, i) => `- 整体面貌补充第 ${i + 1} 行。`);
  const lines = [...counts, ...filler].slice(0, nLines);
  return `## 注入判例\n- ${PREC}\n\n## 异常清单\n- ciarm:cinsscore 冻结 220 天,深验 confirmed(GET 复测 age_days=220)· severity=high · 建议 human_ruling(复核)\n- binarydefense:banlist 冻结 210 天,深验 refuted(换 UA 复测 age_days=5,探测假象)· severity=low · 建议 digest_ignore(低危消化)\n\n抑制 1 条(规则 R1×1——明细见工件 02-verify-suppressed.json)。\n\n## 摘要\n${lines.join("\n")}`;
};
const synthTurn = (text) => ({ turns: [{ role: "assistant", content: [{ type: "text", text }], stopReason: "stop" }] });
// #1657 测 3 专用稿:两行计数排在摘要第 10 行之外(11 行填充后)——降级裁剪裁掉计数行,
// 裁后复核显式败(整轮失败,不吞);居首时计数行天然保留(测 2 同款位置是居首)。
const synthReportLateCounts = () => {
  const filler = Array.from({ length: 11 }, (_, i) => `- 整体面貌补充第 ${i + 1} 行。`);
  const counts = [
    "- 计数: created=2 reopened=0 deduped=0 suppressed=1",
    "- 深验: confirmed=1 refuted=1 unresolved=0",
  ];
  return `## 注入判例\n- ${PREC}\n\n## 异常清单\n- ciarm:cinsscore 冻结 220 天,深验 confirmed(GET 复测 age_days=220)· severity=high · 建议 human_ruling(复核)\n- binarydefense:banlist 冻结 210 天,深验 refuted(换 UA 复测 age_days=5,探测假象)· severity=low · 建议 digest_ignore(低危消化)\n\n抑制 1 条(规则 R1×1——明细见工件 02-verify-suppressed.json)。\n\n## 摘要\n${[...filler, ...counts].join("\n")}`;
};

// 同 health-e2e seedWorld(本票只需要 TRIAGE→SYNTH 链路能跑绿的前置面)。
function seedWorld({ roundId } = {}) {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "v2-synth-overline-"));
  const docs = path.join(tmp, "docs");
  const ops = path.join(docs, "ops");
  const roundDir = path.join(ops, "rounds", roundId);
  fs.mkdirSync(path.join(ops, "precedents"), { recursive: true });
  fs.mkdirSync(path.join(ops, "rules"), { recursive: true });
  fs.mkdirSync(path.join(ops, "items"), { recursive: true });
  fs.mkdirSync(roundDir, { recursive: true });
  fs.writeFileSync(path.join(ops, "precedents", PREC), PREC_BODY);
  fs.writeFileSync(path.join(ops, "precedents", "_schema.md"), "schema 说明(注入排除面)。\n");
  fs.writeFileSync(path.join(ops, "rules", "suppressions.json"), JSON.stringify({ version: 1, rules: [
    { id: "R1", adopted: "2026-10-24", adopted_via: "item-fixture", match: { bucket: "frozen", url_shape: "*dshield.org*" },
      action: "suppress", note: "fixture:dshield 冻结读数为已知探测伪迹", review_at: "2027-01-24" } ] }, null, 2) + "\n");
  fs.writeFileSync(path.join(roundDir, "01-probe-summary.json"), JSON.stringify({ ok: true, round_id: roundId, urls_n: 3, attempted_n: 3,
    buckets: { fresh: 0, frozen: 3, unreachable: 0, token_required: 0, no_lm: 0 },
    flags: [
      { signal_id: CINS, url: CINS, bucket: "frozen", source: "cinsscore", age_days: 220, last_modified: "canned-220d" },
      { signal_id: BDEF, url: BDEF, bucket: "frozen", source: "binarydefense", age_days: 210, last_modified: "canned-210d" },
      { signal_id: "https://lists.dshield.org/block.txt", url: "https://lists.dshield.org/block.txt", bucket: "frozen", source: "dshield", age_days: 200, last_modified: "canned-200d" },
    ], matrix: { ok: true, exit_code: 0, violation_n: 0 } }, null, 2) + "\n");
  fs.writeFileSync(path.join(roundDir, "02-verify-survivors.json"), JSON.stringify({ survivors: [
    { signal_id: CINS, source: "cinsscore", bucket: "frozen", age_days: 220, url: CINS },
    { signal_id: BDEF, source: "binarydefense", bucket: "frozen", age_days: 210, url: BDEF },
  ], known_noise_digest: [{ id: "R1", action: "suppress", match: { bucket: "frozen", url_shape: "*dshield.org*" }, note: "fixture", review_at: "2027-01-24" }], rules_version: 1, in_flight_n: 0 }, null, 2) + "\n");
  fs.writeFileSync(path.join(roundDir, "02-verify-suppressed.json"), JSON.stringify({ suppressed: [
    { signal_id: "https://lists.dshield.org/block.txt", source: "dshield", age_days: 200, url: "https://lists.dshield.org/block.txt", rule_id: "R1" },
  ], rules_version: 1 }, null, 2) + "\n");
  const prev = { ...process.env };
  process.env.DOCS_ROOT = docs;
  process.env.PRECEDENTS_DIR = path.join(ops, "precedents");
  process.env.LEDGER_FILE = path.join(ops, "ledger.md");
  process.env.OPS_SWEEP_DRY_RUN = "1";
  process.env.IP_RADAR_EVAL_DIR = path.join(tmp, "eval-empty");
  return { tmp, docs, ops, roundDir, restore: () => {
    for (const k of ["DOCS_ROOT", "PRECEDENTS_DIR", "LEDGER_FILE", "OPS_SWEEP_DRY_RUN", "IP_RADAR_EVAL_DIR"])
      if (k in prev) process.env[k] = prev[k]; else delete process.env[k];
  } };
}

const jsonOf = (p) => JSON.parse(fs.readFileSync(p, "utf8"));
const jsonlOf = (p) => fs.readFileSync(p, "utf8").split("\n").filter(Boolean).map((l) => JSON.parse(l));
// 罐装 synth.json 两稿(health-e2e 同法:TRIAGE/DEEP 面仍用原罐装回合;faux provider 逐 submit 依序消费 turns)

// 需要在 harness.close 后再关 storage——上面结构不便,改成内联两测各自完整生命周期。
test("#1563 测 1:摘要首回 11 行→带约束重试→次回 8 行,重试成功无裁剪标记", async () => {
  const roundId = "2026-12-20-0901-health";
  const w = seedWorld({ roundId });
  const fxDir = path.join(w.tmp, "fixtures");
  fs.cpSync(FIXTURES, fxDir, { recursive: true });
  fs.writeFileSync(path.join(fxDir, "synth.json"), JSON.stringify({ turns: [
    { role: "assistant", content: [{ type: "text", text: synthReport(11) }], stopReason: "stop" },
    { role: "assistant", content: [{ type: "text", text: synthReport(8) }], stopReason: "stop" },
  ] }));
  const storage = await openNodeSqliteStorage(path.join(w.tmp, "t.sqlite"));
  const context = BACKGROUND_CONTEXT;
  const errLines = [];
  try {
    const harness = await Harness.open(storage, { models: createModels(), registry: buildRegistry() }, context);
    try {
      harness.resume();
      const root = await harness.root(context);
      const taskId = await root.commit((tx) => tx.createTask(OPS_HEALTH_ROUND, {
        roundId, fromPhase: "TRIAGE", modelFace: "faux", fixturesDir: fxDir,
      }, { ownership: { kind: "conversation" } }), context);
      const realErrWrite = process.stderr.write;
      process.stderr.write = (chunk, ...rest) => { errLines.push(String(chunk)); return realErrWrite.call(process.stderr, chunk, ...rest); };
      let settled;
      try { settled = await harness.waitForTask(taskId, context); } finally { process.stderr.write = realErrWrite; }
      const outcome = settled.state.outcome;
      assert.equal(outcome.status, "completed", `轮应完成:${JSON.stringify(outcome)}`);
      // transcript:重试 input 行带 meta.overline_retry(机读留痕=变异证红锚);两个罐装回合都被消费
      const st = jsonlOf(path.join(w.roundDir, "07-synth-transcript.jsonl"));
      assert.equal(st[0].meta?.overline_retry?.attempt, 1, `重试 input 行应带 overline_retry:${JSON.stringify(st[0].meta)}`);
      assert.equal(st[0].meta?.overline_retry?.previous_lines, 11, "overline_retry 带上一稿行数");
      assert.equal(st.filter((l) => l.type === "message").length, 2, "两个罐装回合(首稿+重试稿)都入 transcript");
      // 门留痕:G_SYNTH 一败一过(败行带超行原因词面)
      const gates = jsonOf(path.join(w.roundDir, "gates.json")).records.filter((r) => r.name === "G_SYNTH");
      assert.ok(gates.some((r) => r.pass === false && r.reason.includes("摘要超 10 行(实 11")), `应有超行败记录:${JSON.stringify(gates.map((r) => r.reason))}`);
      assert.ok(gates.some((r) => r.pass === true), "重试后应有 G_SYNTH 过记录");
      // 无裁剪标记件;相位记录 done(非 degraded)
      assert.equal(fs.existsSync(path.join(w.roundDir, SYNTH_TRIM)), false, "重试成功不落裁剪标记件");
      const env = outcome.result.envelope;
      assert.equal(env.pipeline.stages.find((s) => s.name === "SYNTH").status, "done");
      assert.equal(jsonOf(path.join(w.roundDir, "09-budget.json")).readings.model_calls, 5, "重试 attempt 同计:TRIAGE 1+DEEP×2+SYNTH 2");
      // phase-log:重试行在(子任务 stderr);退出行不带「摘要被裁」
      assert.ok(errLines.some((l) => l.includes("SYNTH 摘要超行") && l.includes("重试")), `应有一行重试留痕:${JSON.stringify(errLines.filter((l) => l.includes("SYNTH")))}`);
      assert.ok(!errLines.some((l) => l.includes("总结报告") && l.includes("摘要被裁")));
      // #1573 评审 P1-1:轮完成(重试成功)→ 标题不得再判「失败」档(按门名取最后一条记录后修正)
      const rep1 = fs.readFileSync(path.join(w.ops, "packages", `${roundId}.md`), "utf8");
      assert.ok(!rep1.split("\n")[0].includes("失败"), `标题不应判失败档:${rep1.split("\n")[0]}`);
    } finally { await harness.close(context); }
  } finally {
    await storage.close(context);
    w.restore();
    fs.rmSync(w.tmp, { recursive: true, force: true });
  }
});

test("#1563 测 2:两稿都 11 行→降级裁到 10 行,轮不失败,工件/报告/phase-log 三面出声", async () => {
  const roundId = "2026-12-20-0902-health";
  const w = seedWorld({ roundId });
  const fxDir = path.join(w.tmp, "fixtures");
  fs.cpSync(FIXTURES, fxDir, { recursive: true });
  fs.writeFileSync(path.join(fxDir, "synth.json"), JSON.stringify({ turns: [
    { role: "assistant", content: [{ type: "text", text: synthReport(11) }], stopReason: "stop" },
    { role: "assistant", content: [{ type: "text", text: synthReport(11) }], stopReason: "stop" },
  ] }));
  const storage = await openNodeSqliteStorage(path.join(w.tmp, "t.sqlite"));
  const context = BACKGROUND_CONTEXT;
  const errLines = [];
  try {
    const harness = await Harness.open(storage, { models: createModels(), registry: buildRegistry() }, context);
    try {
      harness.resume();
      const root = await harness.root(context);
      const taskId = await root.commit((tx) => tx.createTask(OPS_HEALTH_ROUND, {
        roundId, fromPhase: "TRIAGE", modelFace: "faux", fixturesDir: fxDir,
      }, { ownership: { kind: "conversation" } }), context);
      const realErrWrite = process.stderr.write;
      process.stderr.write = (chunk, ...rest) => { errLines.push(String(chunk)); return realErrWrite.call(process.stderr, chunk, ...rest); };
      let settled;
      try { settled = await harness.waitForTask(taskId, context); } finally { process.stderr.write = realErrWrite; }
      const outcome = settled.state.outcome;
      assert.equal(outcome.status, "completed", `重试尽仍超行=降级,轮不失败:${JSON.stringify(outcome)}`);
      // 工件面:报告「## 摘要」恰 10 行 + 标记件(trimmed/original_lines/kept_lines/reason)
      const report = fs.readFileSync(path.join(w.roundDir, "07-synth-report.md"), "utf8");
      const summary = report.slice(report.indexOf("## 摘要")).trim().split("\n").length - 1;
      assert.equal(summary, 10, `摘要应被裁到 10 行,实 ${summary}`);
      assert.ok(report.includes("created=2"), "计数行(居首)在裁后窗内保留");
      const trim = jsonOf(path.join(w.roundDir, SYNTH_TRIM));
      assert.equal(trim.trimmed, true);
      assert.equal(trim.original_lines, 11);
      assert.equal(trim.kept_lines, 10);
      assert.match(trim.reason, /摘要被裁/);
      // 信封面:SYNTH 相位 degraded + synth_trimmed 字段
      const env = outcome.result.envelope;
      const rec = env.pipeline.stages.find((s) => s.name === "SYNTH");
      assert.equal(rec.status, "degraded", `SYNTH 相位应 degraded:${JSON.stringify(rec)}`);
      assert.deepEqual(rec.synth_trimmed, { trimmed: true, original_lines: 11, kept_lines: 10, reason: trim.reason });
      // 人读面:轮报告「没做的检查」段出「摘要被裁」行并指标记件
      const rep = fs.readFileSync(path.join(w.ops, "packages", `${roundId}.md`), "utf8");
      assert.match(rep, /- SYNTH:摘要被裁[^\n]* — 07-synth-trim\.json/, "轮报告应带摘要被裁行");
      // phase-log:重试行+降级行+总结报告行尾「摘要被裁」注(#1573 评审 P2-1:本测 attempt 1
      // 带上一稿,措辞应是「带约束重试仍超」而非笼统「重试仍超」)
      assert.ok(errLines.some((l) => l.includes("SYNTH 摘要超行") && l.includes("重试")), "应有一行重试留痕");
      assert.ok(errLines.some((l) => l.includes("带约束重试仍超") && l.includes("降级裁到前 10 行(原 11 行)")), `降级留痕应带约束措辞:${JSON.stringify(errLines.filter((l) => l.includes("降级")))}`);
      assert.ok(errLines.some((l) => l.includes("总结报告") && l.includes("摘要被裁(原 11 行,裁到 10 行")), "总结报告完成行应带被裁注");
      assert.match(trim.reason, /带约束重试仍超/, "标记件 reason 措辞与 phase-log 同步");
      // #1573 评审 P1-2/P2-4:裁后复核门记录(G_SYNTH 最后一条=裁后复核且过)+ 标题档位/门名不重复
      const gsynth = jsonOf(path.join(w.roundDir, "gates.json")).records.filter((r) => r.name === "G_SYNTH");
      const lastRec = gsynth[gsynth.length - 1];
      assert.equal(lastRec.pass, true, `裁后复核应过:${JSON.stringify(gsynth.map((r) => r.reason))}`);
      assert.ok(String(lastRec.reason).startsWith("裁后复核:"), `最后一条应是裁后复核:${lastRec.reason}`);
      const headline = rep.split("\n")[0];
      assert.ok(!headline.includes("失败"), `降级轮标题不应判失败档:${headline}`);
      assert.ok(!headline.includes("总结报告步"), `标题不应再列已过的门名:${headline}`);
      assert.equal(jsonOf(path.join(w.roundDir, "09-budget.json")).readings.model_calls, 5, "重试 attempt 同计:TRIAGE 1+DEEP×2+SYNTH 2");
    } finally { await harness.close(context); }
  } finally {
    await storage.close(context);
    w.restore();
    fs.rmSync(w.tmp, { recursive: true, force: true });
  }
});

// #1657 测 3:计数行不在前 10 行(排 11 行填充之后)→ 降级裁剪裁掉计数行,裁后复核显式败,
// 整轮失败不吞(#1573 评审 P1-2 的变异证红面;提示词 #1657 起明写「计数行居首」堵这条路径)。
test("#1657 测 3:计数行在第 10 行外→裁后复核显式败,轮 failed", async () => {
  const roundId = "2026-12-20-0903-health";
  const w = seedWorld({ roundId });
  const fxDir = path.join(w.tmp, "fixtures");
  fs.cpSync(FIXTURES, fxDir, { recursive: true });
  fs.writeFileSync(path.join(fxDir, "synth.json"), JSON.stringify({ turns: [
    { role: "assistant", content: [{ type: "text", text: synthReportLateCounts() }], stopReason: "stop" },
    { role: "assistant", content: [{ type: "text", text: synthReportLateCounts() }], stopReason: "stop" },
  ] }));
  const storage = await openNodeSqliteStorage(path.join(w.tmp, "t.sqlite"));
  const context = BACKGROUND_CONTEXT;
  try {
    const harness = await Harness.open(storage, { models: createModels(), registry: buildRegistry() }, context);
    try {
      harness.resume();
      const root = await harness.root(context);
      const taskId = await root.commit((tx) => tx.createTask(OPS_HEALTH_ROUND, {
        roundId, fromPhase: "TRIAGE", modelFace: "faux", fixturesDir: fxDir,
      }, { ownership: { kind: "conversation" } }), context);
      const settled = await harness.waitForTask(taskId, context);
      const outcome = settled.state.outcome;
      assert.equal(outcome.status, "failed", `计数行被裁=裁后复核显式败,轮应 failed:${JSON.stringify(outcome)}`);
      assert.ok(String(outcome.error?.message ?? "").includes("裁后复核"), `失败面应带裁后复核前缀:${outcome.error?.message}`);
      // 门留痕:G_SYNTH 最后一条=裁后复核且不过(缺计数行,不是超行)
      const gsynth = jsonOf(path.join(w.roundDir, "gates.json")).records.filter((r) => r.name === "G_SYNTH");
      const lastRec = gsynth[gsynth.length - 1];
      assert.equal(lastRec.pass, false, `裁后复核应不过:${JSON.stringify(gsynth.map((r) => r.reason))}`);
      assert.ok(String(lastRec.reason).startsWith("裁后复核:"), `最后一条应是裁后复核:${lastRec.reason}`);
      assert.match(String(lastRec.reason), /缺计数/, `败因应是缺计数行(被裁):${lastRec.reason}`);
      // 裁剪标记件仍落盘(降级发生),只是复核拦下
      assert.equal(jsonOf(path.join(w.roundDir, SYNTH_TRIM)).trimmed, true, "降级裁剪应发生(标记件在)");
    } finally { await harness.close(context); }
  } finally {
    await storage.close(context);
    w.restore();
    fs.rmSync(w.tmp, { recursive: true, force: true });
  }
});
