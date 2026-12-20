// gate-contract.test.mjs — 门契约单测(#607 票 A;设计稿 §2.2:gates.mjs 十四门注册表/
// 派生面/门↔管线双射/工件名闭包此前只靠 selftest-pipeline 编排面顺带覆盖)。四面:
// ①派生面(GATE_SEQUENCE=注册键序禁手抄、GATE_COUNT 派生、GATE_NAMES 前缀剥离派生);
// ②双射不变式(GATES 注册键序 ↔ HEALTH_PIPELINE/DISCOVER_PIPELINE 的 def.gate 执行序;
//   selftest-pipeline 的注册键序↔执行序不变式测试在此独立落地——任一侧单改即红);
// ③工件名闭包(步 out 清单 ∈ ARTIFACTS 值集+序号前缀固定步序;DEEP 参数族正则);
// ④ctxShape 键集冻结(#204 C3 形状单源,mkCtx/runResume 共用,加字段=契约变更须过审)。
// 红线注:门名/工件名/ctx 键全是跨语言/跨文件契约面,本测钉的是「派生正确」而非「清单值」
// ——值漂移由各自单源定义文件的变更纪律(重放/位等价门)拦,不在本测复抄。
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

const HERE = import.meta.dirname;
const CORE = path.join(HERE, "../../pipeline-core");
const { GATES, GATE_SEQUENCE, GATE_COUNT, GATE_NAMES, evalStageGate, appendGate, appendGateBypass } =
  await import(path.join(CORE, "pipeline/gates.mjs"));
const { ARTIFACTS, ARTIFACT_NAMES, HEALTH_ARTIFACT_NAMES, discoverArtifactNames,
  DEEP_ARTIFACT_RE, DEEP_TRANSCRIPT_RE, deepArtifactName, deepTranscriptName } =
  await import(path.join(CORE, "artifacts.mjs"));
const { HEALTH_PIPELINE, DISCOVER_PIPELINE, PIPELINES, ctxShape, typeOfRoundId } =
  await import(path.join(CORE, "pipeline/definitions.mjs")); // #559 票 C:定义表第 6 个 import 点迁 definitions.mjs

// ① 派生面
test("GATE_SEQUENCE/GATE_COUNT/GATE_NAMES:全部从 GATES 注册表派生,零手抄", () => {
  assert.deepEqual([...GATE_SEQUENCE], Object.keys(GATES), "GATE_SEQUENCE=Object.keys(GATES)(禁手抄)");
  assert.equal(GATE_COUNT, GATE_SEQUENCE.length, "GATE_COUNT 派生(禁手写数字)");
  assert.equal(GATE_COUNT, 15, "现值:健康十一门(#479 乙 +G_SAME_START_AUDIT)+发现四门(值漂移走单源定义文件纪律,此处只钉派生面)");
  assert.deepEqual(GATE_NAMES, Object.fromEntries(GATE_SEQUENCE.map((g) => [g.replace(/^G_/, ""), g])));
  assert.equal(GATE_NAMES.PROBE, "G_PROBE");
  assert.equal(GATE_NAMES.ANCHOR_SWEEP, "G_ANCHOR_SWEEP");
  assert.ok(Object.isFrozen(GATE_NAMES));
});

// ② 双射不变式(门序=执行序)
test("双射:GATES 注册键序 ↔ 两管线 def.gate 执行序(任一侧单改即红)", () => {
  // 双射不变式(selftest-pipeline 同款,#194 C3/#207 T1 per-type):GATE_SEQUENCE =
  // 双管线执行序并集去重(health 先 discover 后)。任一侧单改顺序/加删门即红。
  const seqOf = (defs) => defs.filter((d) => d.gate).map((d) => d.gate);
  const healthOrder = seqOf(HEALTH_PIPELINE);
  const discoverOrder = seqOf(DISCOVER_PIPELINE);
  assert.deepEqual(GATE_SEQUENCE, [...new Set([...healthOrder, ...discoverOrder])],
    "注册键序=双管线执行序并集(health 先 discover 后)");
  // 并集=全集(无未接线门/无幽灵门——deepEqual 上面已钉;这里再钉名字面并集零差)
  const union = new Set([...healthOrder, ...discoverOrder]);
  assert.deepEqual([...union].sort(), [...GATE_SEQUENCE].sort(), "两管线门并集=GATES 全集(无未接线门/无幽灵门)");
  assert.deepEqual(seqOf(HEALTH_PIPELINE),
    ["G_PROBE", "G_VERIFY", "G_TRIAGE", "G_DISPATCH", "G_DEEP", "G_ITEMIZE", "G_SYNTH", "G_ANCHOR_SWEEP", "G_RETRO", "G_SAME_START_AUDIT", "G_CLOSE"]); // #479 乙:审计门 RETRO 后 CLOSE 前
  assert.deepEqual(seqOf(DISCOVER_PIPELINE), ["G_SCAN", "G_SHORTLIST", "G_MEASURE", "G_ENQUEUE", "G_RETRO", "G_CLOSE"]);
  assert.equal(PIPELINES.health.length, 12, "健康轮 12 态(C稿 §2.2:跑步态集+CLOSE+FAILED;#479 乙 +SAME_START_AUDIT)");
  assert.equal(PIPELINES.discover.length, 7, "发现轮 7 态(ADR 0010 六步骨架+CLOSE+FAILED)");
  assert.equal(PIPELINES.health.find((d) => d.name === "DISPATCH").skipWhen, "no_need_deep");
  // #1631 空轮短路:TRIAGE/SYNTH 的 skipWhen 谓词面(DEEP 无 skipWhen=金轨迹保活不动,#162 裁定①)
  assert.equal(PIPELINES.health.find((d) => d.name === "TRIAGE").skipWhen, "no_survivors");
  assert.equal(PIPELINES.health.find((d) => d.name === "SYNTH").skipWhen, "no_survivors");
  assert.equal(PIPELINES.health.find((d) => d.name === "DEEP").skipWhen, undefined);
});

// ③ 工件名闭包
test("工件名闭包:步 out ∈ ARTIFACTS 值集;健康 20 固定名/发现 7 固定名/全量 26;序号前缀=步序;DEEP 参数族正则", () => {
  const valueSet = new Set(ARTIFACT_NAMES);
  assert.equal(ARTIFACT_NAMES.length, 26, "全量 26 名(固定表+发现四名+#563 候选清单件两形+#479 乙审计两件)");
  assert.equal(HEALTH_ARTIFACT_NAMES.length, 20); // #479 乙:18+审计两件
  assert.deepEqual(discoverArtifactNames(), ["d1-scan.json", "d2-shortlist.json", "d3-measure.json", "d4-enqueue.json", "09-budget.json", "gates.json", "state.json"]);
  for (const [type, defs] of Object.entries(PIPELINES))
    for (const def of defs)
      for (const out of def.out) {
        if (out.startsWith("../")) continue; // RETRO 工件在 ops/retro/(opsRoot 级,不入轮内名表)
        if (out === "d2-shortlist-transcript.jsonl") continue; // transcript 步侧产物,单独单源(DISCOVER_SHORTLIST_TRANSCRIPT,不入固定表)
        assert.ok(valueSet.has(out), `${type}/${def.name} 步 out «${out}» 必须入 ARTIFACTS 名表(禁手抄磁盘名)`);
      }
  // 序号前缀=固定步序(C稿 §4.1):步序号前缀 01→08 单调
  const numbered = HEALTH_PIPELINE.filter((d) => /^\d/.test(d.out[0] ?? "")).map((d) => d.out[0].slice(0, 3));
  assert.deepEqual(numbered, ["01-", "02-", "03-", "04-", "05-", "06-", "07-", "08-", "08b"], "健康轮步序号前缀单调(#479 乙 08b=08 族尾,09 归 CLOSE)");
  // DEEP 参数族:逐假设 slug 名由正则收;逐字对照 deepArtifactName/deepTranscriptName
  assert.ok(DEEP_ARTIFACT_RE.test(deepArtifactName("tor_exit_ip")), "05-deep-<slug>.json 入正则");
  assert.ok(DEEP_ARTIFACT_RE.test("05-deep-a_b-c.json"));
  assert.ok(DEEP_TRANSCRIPT_RE.test(deepTranscriptName("tor_exit_ip")), "transcript 同族");
  // DEEP_ARTIFACT_RE 实钉(2026-11-29 评审建议改 1 去恒真 `|| true`):固定名
  // 05-deep-verdicts.json 也命中参数族正则(artifacts.mjs:63 注记同面)——消费方必须固定表
  // 先行扣除,否则固定名会被当参数名吃掉;此处钉的是这个已知重叠面本身。
  assert.equal(DEEP_ARTIFACT_RE.test(ARTIFACTS.DEEP_VERDICTS), true,
    "固定名 05-deep-verdicts.json 命中 DEEP 参数族正则(消费方须固定表先行扣除,重叠面非空)");
});

// ④ ctxShape 键集冻结
test("ctxShape:键集冻结(#204 C3 形状单源);dir/rulesFile/itemsDir/retroFile 派生路径;轮型推断 typeOfRoundId", () => {
  const ctx = ctxShape({ type: "health", roundId: "2026-06-01-0400-health", opsRoot: "/tmp/opsroot",
    env: {}, log: () => {}, fixturesDir: "/fx", modelFace: "faux", budgetCny: 0.05,
    budgetKnobs: {}, breakerKnobs: {}, state: { schema: 1 } });
  assert.deepEqual(Object.keys(ctx).sort(), [
    "breakerKnobs", "budgetCny", "budgetKnobs", "dir", "discoverHost", "dupRegistry", "envelope", "env", "fixturesDir",
    "itemsDir", "ledgerFile", "log", "modelCalls", "modelFace", "opsRoot", "pkg", "retroAuditKey", "retroFile", "roundId",
    "rulesFile", "state", "type", "usage", "verify",
  ].sort());
  assert.equal(ctx.dir, path.join("/tmp/opsroot", "rounds", "2026-06-01-0400-health"));
  assert.equal(ctx.rulesFile, path.join("/tmp/opsroot", "rules", "suppressions.json"));
  assert.equal(ctx.itemsDir, path.join("/tmp/opsroot", "items"));
  assert.equal(ctx.retroFile, path.join("/tmp/opsroot", "retro", "2026-06-01-0400-health.json"));
  assert.equal(ctx.retroAuditKey, "2026-06-01-0400-health");
  assert.equal(ctx.modelCalls, 0);
  assert.deepEqual(ctx.usage, { input: 0, output: 0, totalTokens: 0, cost: 0 });
  assert.equal(ctx.discoverHost, null, "health 轮宿主位恒 null");
  assert.ok(ctx.dupRegistry instanceof Map);
  // 轮型推断(后缀集=轮型集)
  assert.equal(typeOfRoundId("2026-06-01-0900-discover"), "discover");
  assert.equal(typeOfRoundId("2026-06-01-0900-discover-r3"), "discover");
  assert.equal(typeOfRoundId("2026-06-01-0400-health"), "health");
  assert.equal(typeOfRoundId("2026-06-01-0400"), "health", "无后缀=health(缺省轮型)");
});

// ⑤ 门求值+留痕三面
test("evalStageGate/appendGate/appendGateBypass:未知门=门败留痕;appendGate round_id+records;旁路=pass 带 degrade 语义", (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "v2-gate-contract-"));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const rec = evalStageGate({ name: "PROBE", gate: "NO_SUCH_GATE" }, { dir });
  assert.equal(rec.pass, false, "未知门=定义表漂移,门败(不静默过)");
  assert.match(rec.reason, /未知门/);
  assert.equal(typeof rec.dur_ms, "number");
  assert.deepEqual(rec.inputs, []);
  const missing = evalStageGate({ name: "PROBE", gate: "G_PROBE" }, { dir: dir, budgetCny: 1 }); // 门函数接受 ctx 形状;空目录=工件缺席
  assert.equal(missing.pass, false, "G_PROBE 真判定:工件缺席=门败(fail-closed,非恒过;2026-11-29 评审建议改 1)");
  assert.match(missing.reason, /不可解析/);
  // 健康工件面:G_PROBE 真过(urls_n≥30 ∧ attempted/urls≥0.9 ∧ tsv 行数=attempted_n,gates.mjs:34 同面)
  const dirOk = fs.mkdtempSync(path.join(os.tmpdir(), "v2-gate-contract-ok-"));
  t.after(() => fs.rmSync(dirOk, { recursive: true, force: true }));
  fs.writeFileSync(path.join(dirOk, ARTIFACTS.PROBE_SUMMARY), JSON.stringify({ urls_n: 120, attempted_n: 120, flags: [] }));
  fs.writeFileSync(path.join(dirOk, ARTIFACTS.PROBE_FRESHNESS_TSV), `${Array.from({ length: 120 }, (_, i) => `u${i}\tNO-LM\t0\t-`).join("\n")}\n`);
  const healthy = evalStageGate({ name: "PROBE", gate: "G_PROBE" }, { dir: dirOk, budgetCny: 1 });
  assert.equal(healthy.pass, true, `G_PROBE 真判定:健康工件=门过(实得:${healthy.reason})`);
  appendGate(dir, "2026-06-01-0400-health", rec);
  appendGate(dir, "2026-06-01-0400-health", missing);
  const gates = JSON.parse(fs.readFileSync(path.join(dir, "gates.json"), "utf8"));
  assert.equal(gates.round_id, "2026-06-01-0400-health");
  assert.equal(gates.records.length, 2);
  assert.equal(fs.existsSync(path.join(dir, "gates.json.tmp")), false, "两次 appendGate 后无 .tmp 残留(#1352 收编 writeJsonAtomic:tmp 已 rename 成正件)");
  appendGateBypass(dir, "2026-06-01-0400-health", { name: "RETRO", gate: "G_RETRO" }, "skip_retro");
  const gates2 = JSON.parse(fs.readFileSync(path.join(dir, "gates.json"), "utf8"));
  assert.equal(gates2.records[2].pass, true);
  assert.match(gates2.records[2].reason, /stage degraded\(skip_retro\):门旁路/);
  assert.equal(gates2.records[2].dur_ms, 0);
});

// ⑤b #1352 返工 P3-1:appendGate 遇在场但坏的 gates.json 时走 #1341 坏件改名保留语义
// (证据永不灭失:撕口件先改名 .corrupt.<UTC> 再整文件重写,不静默覆盖;CHANGELOG #1352 条承诺的新语义在调用点钉住)。
test("appendGate:在场 gates.json 但坏 → 改名保留 .corrupt.<UTC> 字节同原撕口件 + 新件只含本条记录 + stderr 一行「工件在场但坏」", (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "v2-gate-corrupt-"));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const bad = '{"round_id":"old","records":[{"stage":"OLD"}'; // 缺右括号=撕口件
  const p = path.join(dir, "gates.json");
  fs.writeFileSync(p, bad);
  const errChunks = [];
  const origWrite = process.stderr.write.bind(process.stderr);
  process.stderr.write = (chunk, ...rest) => { errChunks.push(String(chunk)); return origWrite(chunk, ...rest); }; // appendGate 走 writeJsonAtomic 缺省 stderr=process.stderr
  try {
    appendGate(dir, "2026-06-01-0400-health", { stage: "PROBE", name: "G_PROBE", pass: true, reason: "ok", dur_ms: 0, inputs: [] });
  } finally { process.stderr.write = origWrite; }
  const corrupts = fs.readdirSync(dir).filter((n) => n.startsWith("gates.json.corrupt."));
  assert.equal(corrupts.length, 1, "恰一个 .corrupt.<UTC> 保留件");
  assert.equal(fs.readFileSync(path.join(dir, corrupts[0]), "utf8"), bad, "保留件字节与原坏件相同");
  const gates = JSON.parse(fs.readFileSync(p, "utf8"));
  assert.equal(gates.round_id, "2026-06-01-0400-health");
  assert.equal(gates.records.length, 1, "新 gates.json 只含本条追加记录(旧撕口内容不带入)");
  assert.equal(fs.existsSync(path.join(dir, "gates.json.tmp")), false, "无 .tmp 残留");
  const badLines = errChunks.join("").split("\n").filter((l) => l.includes("工件在场但坏"));
  assert.equal(badLines.length, 1, "stderr 恰一行「工件在场但坏」");
  assert.match(badLines[0], /gates\.json\.corrupt\./, "该行指向保留件路径");
});
