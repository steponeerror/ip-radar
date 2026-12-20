// search-admission.test.mjs — 发现轮搜索全败短路面契约(ops/agent-v2/tasks/search-admission.mjs + shortlistPhase 接线,#1632)。
// 钉票面验收:①全败轮(breaker web_search block)不产生 SHORTLIST 模型调用——相位级 faux 全链
// 轮证:usage 零、d2-shortlist 降级空清单、d2-search-health.json 标记件、gates.json 旁路行、
// 账本 NO-SEARCH 族行、轮照常 done;②三态分类各有测试(all_failed/partial/zero_result,零结果
// 不触发短路语义归 ok 面);③部分失败/闭路轮行为不变( breaker 缺席=全链 faux 照旧,既有
// discover-round 全链测试同覆盖,此处钉 verdict 面)。
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { classifySearchHealth, searchSkipVerdict } from "../tasks/search-admission.mjs";
import { runDiscoverRound } from "../run-discover-cli.mjs";
import { roundHosts, roundDupRegistries } from "../tools/discovery-tools.mjs";
import { DISCOVER_SEARCH_HEALTH } from "../../pipeline-core/artifacts.mjs";

const HERE = path.resolve(import.meta.dirname, "..");
const FIXTURES = path.resolve(HERE, "..", "pipeline-core", "fixtures", "pipeline");
const ROUND = "2026-06-01-0400-discover";

const openBreaker = (file, { openedAt = Date.now(), state = "open" } = {}) => {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, JSON.stringify({ version: 1, channels: { web_search: { state, consec: 3, opened_at: openedAt, last_code: "quota" } }, events: [] }));
};

// —— 三态分类(纯函数)——
test("#1632 classifySearchHealth:all_failed/partial/zero_result/ok/no_calls 四态一空", () => {
  assert.deepEqual(classifySearchHealth([{ ok: false, code: "quota" }, { ok: false, code: "channel_auth" }]), { state: "all_failed", executed: 2, ok: 0 });
  assert.deepEqual(classifySearchHealth([{ ok: true, n: 5 }, { ok: false, code: "quota" }]), { state: "partial", executed: 2, ok: 1 });
  assert.deepEqual(classifySearchHealth([{ ok: true, n: 0 }, { ok: true, n: 0 }]), { state: "zero_result", executed: 2, ok: 2 }); // 零结果=有效结论,非全败
  assert.deepEqual(classifySearchHealth([{ ok: true, n: 3 }]), { state: "ok", executed: 1, ok: 1 });
  assert.deepEqual(classifySearchHealth([]), { state: "no_calls", executed: 0, ok: 0 });
  assert.deepEqual(classifySearchHealth([{ ok: "yes" }]), { state: "no_calls", executed: 0, ok: 0 }); // 非布尔 ok=未执行不计
});

test("#1632 searchSkipVerdict:block(skip)/probe(自愈放行)/closed(放行)/half_open(skip)/坏件(闭路放行)", () => {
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
    assert.equal(v.action, "probe"); // 本槽第一调用获探活名额=自愈
    openBreaker(file, { state: "half_open" }); // 探活在飞
    v = searchSkipVerdict({ breakerFile: file, knobs });
    assert.equal(v.skip, true);
    fs.rmSync(file); // 缺席=闭路
    assert.equal(searchSkipVerdict({ breakerFile: file, knobs }).skip, false);
    fs.writeFileSync(file, "{corrupt"); // 坏件=闭路放行(fail-closed 判例:证据坏=无证据)
    v = searchSkipVerdict({ breakerFile: file, knobs });
    assert.equal(v.skip, false);
  } finally { fs.rmSync(tmp, { recursive: true, force: true }); }
});

// —— 相位级接线(全链 faux 轮;breaker 种子在沙箱 opsRoot)——
async function runRoundWithBreaker(breakerSeed) {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "v2-search-adm-e2e-"));
  const tree = { tmp, docsRoot: path.join(tmp, "docs"), opsRoot: path.join(tmp, "docs", "ops") };
  if (breakerSeed) openBreaker(path.join(tree.opsRoot, "breaker.json"), breakerSeed);
  roundHosts.clear(); roundDupRegistries.clear();
  const savedEnv = ["DOCS_ROOT", "LEDGER_FILE"].map((k) => [k, process.env[k]]);
  process.env.DOCS_ROOT = tree.docsRoot;
  process.env.LEDGER_FILE = path.join(tree.opsRoot, "ledger.md");
  try {
    const r = await runDiscoverRound({
      roundId: ROUND, fixturesDir: FIXTURES,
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

test("#1632 probe(冷却已过)= 不短路,faux 轮照常跑 SHORTLIST(行为不变面)", async () => {
  const { r, tree } = await runRoundWithBreaker({ openedAt: Date.now() - 7 * 3600 * 1000 });
  try {
    assert.equal(r.status, "completed", JSON.stringify(r));
    const stages = Object.fromEntries(r.envelope.pipeline.stages.map((s) => [s.name, s]));
    assert.equal(stages.SHORTLIST.status, "done"); // 正常模型步(非 degraded)
    assert.ok(!fs.existsSync(path.join(tree.opsRoot, "rounds", ROUND, DISCOVER_SEARCH_HEALTH)));
  } finally { fs.rmSync(tree.tmp, { recursive: true, force: true }); }
});
