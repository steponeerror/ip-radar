// search-admission.test.mjs — 发现轮搜索全败短路面契约(ops/agent-v2/tasks/search-admission.mjs + shortlistPhase 接线,#1632;评审 P1-1 修后两路:breaker block 加速路径 + 本轮探活相位结果)。
// 钉票面验收:①全败轮(breaker block,或冷却到点但本轮探活全败)不产生 SHORTLIST 模型调用——相位级 faux 全链
// 轮证:usage 零、d2-shortlist 降级空清单、d2-search-health.json 标记件、gates.json 旁路行、
// 账本 NO-SEARCH 族行、轮照常 done;②三态分类各有测试(all_failed/partial/zero_result,零结果
// 不触发短路语义归 ok 面);③half_open 探活过期有出口(#1632 评审 P2);④部分失败/闭路轮行为不变( breaker 缺席=全链 faux 照旧,既有
// discover-round 全链测试同覆盖,此处钉 verdict 面)。
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { classifySearchHealth, searchSkipVerdict, SEARCH_PROBE_QUERY } from "../tasks/search-admission.mjs";
import { runDiscoverRound } from "../run-discover-cli.mjs";
import { roundHosts, roundDupRegistries } from "../tools/discovery-tools.mjs";
import { DISCOVER_SEARCH_HEALTH } from "../../pipeline-core/artifacts.mjs";

const HERE = path.resolve(import.meta.dirname, "..");
const FIXTURES = path.resolve(HERE, "..", "pipeline-core", "fixtures", "pipeline");
const ROUND = "2026-06-01-0400-discover";

const openBreaker = (file, { openedAt = Date.now(), state = "open", probeAt = null } = {}) => {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, JSON.stringify({ version: 1, channels: { web_search: { state, consec: 3, opened_at: openedAt, last_code: "quota", ...(Number.isFinite(probeAt) ? { probe_at: probeAt } : {}) } }, events: [] }));
};

// 夹具拷贝面:共享 fixtures 逐字冻结面不动;探活 query 罐装进拷贝件的 measure.json(web_searches 表按 query)

// —— 三态分类(纯函数)——
test("#1632 classifySearchHealth:all_failed/partial/zero_result/ok/no_calls 四态一空", () => {
  assert.deepEqual(classifySearchHealth([{ ok: false, code: "quota" }, { ok: false, code: "channel_auth" }]), { state: "all_failed", executed: 2, ok: 0 });
  assert.deepEqual(classifySearchHealth([{ ok: true, n: 5 }, { ok: false, code: "quota" }]), { state: "partial", executed: 2, ok: 1 });
  assert.deepEqual(classifySearchHealth([{ ok: true, n: 0 }, { ok: true, n: 0 }]), { state: "zero_result", executed: 2, ok: 2 }); // 零结果=有效结论,非全败
  assert.deepEqual(classifySearchHealth([{ ok: true, n: 3 }]), { state: "ok", executed: 1, ok: 1 });
  assert.deepEqual(classifySearchHealth([]), { state: "no_calls", executed: 0, ok: 0 });
  assert.deepEqual(classifySearchHealth([{ ok: "yes" }]), { state: "no_calls", executed: 0, ok: 0 }); // 非布尔 ok=未执行不计
});

test("#1632 searchSkipVerdict:block(skip)/probe(放行,探活判)/closed(放行)/half_open 在飞 skip/过期放行/坏件(闭路放行)", () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "v2-search-adm-"));
  try {
    const file = path.join(tmp, "breaker.json");
    const knobs = { threshold: 3, cooldownS: 21600 };
    openBreaker(file); // open 在冷却窗内
    let v = searchSkipVerdict({ breakerFile: file, knobs });
    assert.equal(v.skip, true);
    assert.equal(v.action, "block");
    assert.equal(v.breaker.last_code, "quota");
    assert.equal(v.breaker.consec, 3);
    openBreaker(file, { openedAt: Date.now() - 7 * 3600 * 1000 }); // 冷却(6h)已过
    v = searchSkipVerdict({ breakerFile: file, knobs });
    assert.equal(v.skip, false);
    assert.equal(v.action, "probe"); // 不盲放:调用方先做确定性探活再按本轮结果判(#1632 评审 P1-1)
    openBreaker(file, { state: "half_open" }); // 探活在飞
    v = searchSkipVerdict({ breakerFile: file, knobs });
    assert.equal(v.skip, true);
    const staleKnobs = { threshold: 3, cooldownS: 21600, probeTimeoutS: 600 };
    openBreaker(file, { state: "half_open", probeAt: Date.now() - 1200_000 }); // 探活过期(进程死在探活调用中间的滞留态)
    v = searchSkipVerdict({ breakerFile: file, knobs: staleKnobs });
    assert.equal(v.skip, false); // #1632 评审 P2:过期重授探活,不永久 block
    assert.equal(v.action, "probe");
    openBreaker(file, { state: "half_open" }); // probe_at 缺席=无证据,维持 block
    v = searchSkipVerdict({ breakerFile: file, knobs: staleKnobs });
    assert.equal(v.skip, true);
    fs.rmSync(file); // 缺席=闭路
    assert.equal(searchSkipVerdict({ breakerFile: file, knobs }).skip, false);
    fs.writeFileSync(file, "{corrupt"); // 坏件=闭路放行(fail-closed 判例:证据坏=无证据)
    v = searchSkipVerdict({ breakerFile: file, knobs });
    assert.equal(v.skip, false);
  } finally { fs.rmSync(tmp, { recursive: true, force: true }); }
});

// —— 相位级接线(全链 faux 轮;breaker 种子在沙箱 opsRoot)——
async function runRoundWithBreaker(breakerSeed, fixturesDir = FIXTURES) {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "v2-search-adm-e2e-"));
  const tree = { tmp, docsRoot: path.join(tmp, "docs"), opsRoot: path.join(tmp, "docs", "ops") };
  if (breakerSeed) openBreaker(path.join(tree.opsRoot, "breaker.json"), breakerSeed);
  roundHosts.clear(); roundDupRegistries.clear();
  const savedEnv = ["DOCS_ROOT", "LEDGER_FILE"].map((k) => [k, process.env[k]]);
  process.env.DOCS_ROOT = tree.docsRoot;
  process.env.LEDGER_FILE = path.join(tree.opsRoot, "ledger.md");
  try {
    const r = await runDiscoverRound({
      roundId: ROUND, fixturesDir,
      dbPath: path.join(tmp, "v2.sqlite"),
      env: { ...process.env }, stderr: { write: () => true },
    });
    return { r, tree };
  } finally {
    for (const [k, v] of savedEnv) { if (v === undefined) delete process.env[k]; else process.env[k] = v; }
  }
}

test("#1632 全败轮(breaker web_search open):零 SHORTLIST 模型调用 + search_unavailable 留痕三件 + 轮照常 done", async () => {
  const { r, tree } = await runRoundWithBreaker({});
  try {
    assert.equal(r.status, "completed", JSON.stringify(r));
    const env = r.envelope;
    assert.equal(env.ok, true);
    assert.equal(env.usage.totalTokens, 0, "SHORTLIST 模型调用被短路,整轮零 token");
    const stages = Object.fromEntries(env.pipeline.stages.map((s) => [s.name, s]));
    assert.equal(stages.SHORTLIST.status, "degraded");
    assert.match(stages.SHORTLIST.reason, /search_unavailable/);
    assert.equal(stages.SHORTLIST.usage, null);
    const dir = path.join(tree.opsRoot, "rounds", ROUND);
    const health = JSON.parse(fs.readFileSync(path.join(dir, DISCOVER_SEARCH_HEALTH), "utf8"));
    assert.equal(health.state, "all_failed");
    assert.equal(health.source, "breaker");
    assert.equal(health.skipped_model_call, true);
    assert.equal(health.breaker.last_code, "quota");
    const sh = JSON.parse(fs.readFileSync(path.join(dir, "d2-shortlist.json"), "utf8"));
    assert.deepEqual(sh.candidates, []);
    assert.match(sh.degraded, /^search_unavailable:/);
    const gates = JSON.parse(fs.readFileSync(path.join(dir, "gates.json"), "utf8"));
    const rec = gates.records.find((x) => x.stage === "SHORTLIST");
    assert.equal(rec.pass, true);
    assert.match(rec.reason, /stage degraded\(search_unavailable/);
    const ledger = JSON.parse(fs.readFileSync(path.join(tree.opsRoot, "gate-fail-ledger.json"), "utf8"));
    assert.ok(ledger.rows.some((x) => x.round_id === ROUND && x.family === "search_unavailable"), "账本 NO-SEARCH 族行");
    const mirror = JSON.parse(fs.readFileSync(path.join(dir, "state.json"), "utf8"));
    assert.equal(mirror.status, "done");
  } finally { fs.rmSync(tree.tmp, { recursive: true, force: true }); }
});

test("#1632 评审 P1-1:probe(冷却已过)+ 本轮探活全败 = 短路,零 SHORTLIST 模型调用(source=round_probe)", async () => {
  // faux 未罐装探活 query = io_error 执行且败 = all_failed → 修前此场景照常提交 SHORTLIST(白烧),
  // 修后相位头短路。生产节拍(每日一跑,6h 冷却必然到点)下票面验收靠本路径成立。
  const { r, tree } = await runRoundWithBreaker({ openedAt: Date.now() - 7 * 3600 * 1000 });
  try {
    assert.equal(r.status, "completed", JSON.stringify(r));
    const env = r.envelope;
    assert.equal(env.ok, true);
    assert.equal(env.usage.totalTokens, 0, "探活全败→SHORTLIST 短路,整轮零 token");
    const stages = Object.fromEntries(env.pipeline.stages.map((s) => [s.name, s]));
    assert.equal(stages.SHORTLIST.status, "degraded");
    assert.match(stages.SHORTLIST.reason, /本轮探活 web_search 全败/);
    assert.equal(stages.SHORTLIST.usage, null);
    const dir = path.join(tree.opsRoot, "rounds", ROUND);
    const health = JSON.parse(fs.readFileSync(path.join(dir, DISCOVER_SEARCH_HEALTH), "utf8"));
    assert.equal(health.source, "round_probe");
    assert.equal(health.state, "all_failed");
    assert.equal(health.search_health.state, "all_failed"); // 本轮探活相位读数(io_error)
    assert.equal(health.skipped_model_call, true);
    const ledger = JSON.parse(fs.readFileSync(path.join(tree.opsRoot, "gate-fail-ledger.json"), "utf8"));
    assert.ok(ledger.rows.some((x) => x.round_id === ROUND && x.family === "search_unavailable"), "账本 NO-SEARCH 族行");
  } finally { fs.rmSync(tree.tmp, { recursive: true, force: true }); }
});

test("#1632 评审 P2:half_open 探活过期 = 出口(不永久 block)——重授探活,探活败 → 本轮 skip", async () => {
  // 进程死在探活调用中间的滞留态(probe_at 超 OPS_BREAKER_PROBE_TIMEOUT_S 缺省 600s):
  // 修前 verdictFor 恒 block → 每轮永久短路无升级出口;修后过期重授探活,自愈或按本轮证据 skip。
  const { r, tree } = await runRoundWithBreaker({ state: "half_open", probeAt: Date.now() - 1200_000 });
  try {
    assert.equal(r.status, "completed", JSON.stringify(r));
    assert.equal(r.envelope.usage.totalTokens, 0);
    const stages = Object.fromEntries(r.envelope.pipeline.stages.map((s) => [s.name, s]));
    assert.equal(stages.SHORTLIST.status, "degraded"); // faux 探活未罐装=io_error=all_failed→skip
    const health = JSON.parse(fs.readFileSync(path.join(tree.opsRoot, "rounds", ROUND, DISCOVER_SEARCH_HEALTH), "utf8"));
    assert.equal(health.source, "round_probe");
  } finally { fs.rmSync(tree.tmp, { recursive: true, force: true }); }
});

test("#1632 probe + 本轮探活有成 = 不短路,SHORTLIST 照常跑(faux 全链,行为不变面)", async () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "v2-search-adm-fx-"));
  const dir = path.join(tmp, "fixtures");
  fs.cpSync(FIXTURES, dir, { recursive: true }); // 共享 fixtures 冻结面不动;拷贝件罐装探活 query
  const m = JSON.parse(fs.readFileSync(path.join(dir, "measure.json"), "utf8"));
  m.web_searches = [...(m.web_searches ?? []), { query: SEARCH_PROBE_QUERY, results: [{ url: "https://probe.example.org/x", title: "probe ok", snippet: "s" }] }];
  fs.writeFileSync(path.join(dir, "measure.json"), JSON.stringify(m));
  try {
    const { r, tree } = await runRoundWithBreaker({ openedAt: Date.now() - 7 * 3600 * 1000 }, dir);
    const healthPath = path.join(tree.opsRoot, "rounds", ROUND, DISCOVER_SEARCH_HEALTH);
    if (fs.existsSync(healthPath)) console.error("DBG health:", fs.readFileSync(healthPath, "utf8"));
    assert.equal(r.status, "completed", JSON.stringify(r));
    const stages = Object.fromEntries(r.envelope.pipeline.stages.map((s) => [s.name, s]));
    assert.equal(stages.SHORTLIST.status, "done", JSON.stringify(stages.SHORTLIST)); // 正常模型步(非 degraded;探活有成=自愈面)
    assert.ok(!fs.existsSync(path.join(tree.opsRoot, "rounds", ROUND, DISCOVER_SEARCH_HEALTH)));
  } finally { fs.rmSync(tmp, { recursive: true, force: true }); }
});
