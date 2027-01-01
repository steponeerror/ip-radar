// add-trial.test.mjs — #334 交付面 1+4 红绿面:trial 接线器(add-domain/run-trial.mjs)。
// 契约 = spec §重实现基准协议「一次 trial」:构建剥答案沙箱 → 沙箱内跑 bench 形态加源轮
// (DOSSIER 跳过、考题卡预填)→ 外部打分器装回真测试钥匙 → pass/fail;faux 全链冒烟
// (罐装实现者 turns,沙箱→轮→打分零网络零花费)+ 轮产出 diff 泄漏闸接线 + P2a 打分器
// 布局互通(scoreRuns 直接可扫 run 目录)+ F3 花费帽机械执法(#337:STOP/台账累计
// 双拒在开沙箱前,faux 不查不记)。fixture = 最小 repo 形树(git 单根提交),
// 真答案源+真钥匙测试在 repo 侧、沙箱内被剥;python 面用主检出 venv(AGENTS worktree 律)。
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { execFileSync } from "node:child_process";

import { runTrial, mintRoundId, seedQueueWorld, sandboxChangedFiles, spendCapCny, admitTrialSpend, spendTotalCny, ticketSpendCny, spendCapDeltaCny, appendSpend, spendDirFor, parseTicket } from "../bench/add-domain/run-trial.mjs";
import { seedAuditSeam } from "./helpers/audit-seam.mjs"; // #479:faux 第三道门(同起点审计真读真审)的接缝种子(fixture repo 侧)
import { scoreRuns } from "../bench/add-domain/score.mjs";
import { resolveAddPython } from "../run-add.mjs";

// 直写台账夹具(拒跑测试用:预置累计超帽的 spend.json)
const writeSpendLedger = (dir, entries) =>
  fs.writeFileSync(path.join(dir, "spend.json"), JSON.stringify({ entries, total_cny: entries.reduce((a, e) => a + e.cost_cny, 0) }, null, 2) + "\n");

const HERE = path.resolve(import.meta.dirname, "..");
const FIXTURES = path.join(HERE, "fixtures", "add");
const NAME = "sample_block_list";
// 沙箱测试解释器走产品同一个解析口(run-add.mjs resolveAddPython:OPS_ADD_PYTHON 显式优先,缺省按
// git-common-dir 推导主检出 venv;CI 经环境变量指定)——不在测试里再写一份路径。
const VENV_PY = resolveAddPython();

// 真钥匙测试(repo 侧,构建时被剥;打分时装回):与罐装 turns 产的源对接
const KEY_TEST = [
  "from ipdb._sources.sample_block_list import parse_lines",
  "",
  "",
  "def test_parse_skips_comments_and_blank_lines():",
  '    assert parse_lines("# c\\n\\n1.2.3.4\\n5.6.7.8\\n") == ["1.2.3.4", "5.6.7.8"]',
  "",
  "",
  "def test_parse_trims_whitespace():",
  '    assert parse_lines("  9.9.9.9  \\n") == ["9.9.9.9"]',
  "",
].join("\n");
// 真答案源(repo 侧,构建时被剥;沙箱内由罐装实现者 turns 重实现)
const ANSWER_SRC = [
  '"""fixture answer source (stripped into sandbox build)."""',
  "",
  "",
  "def parse_lines(text: str) -> list[str]:",
  '    return [ln.strip() for ln in text.splitlines() if ln.strip() and not ln.startswith("#")]',
  "",
].join("\n");

function makeTrialFixture(prefix) {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  const repo = path.join(tmp, "repo");
  fs.mkdirSync(path.join(repo, "backend", "ipdb", "_sources"), { recursive: true });
  fs.mkdirSync(path.join(repo, "backend", "tests", "sources"), { recursive: true });
  fs.writeFileSync(path.join(repo, "backend", "ipdb", "__init__.py"), "");
  fs.writeFileSync(path.join(repo, "backend", "ipdb", "_sources", `${NAME}.py`), ANSWER_SRC);
  fs.writeFileSync(path.join(repo, "backend", "tests", "sources", `test_${NAME}.py`), KEY_TEST);
  seedAuditSeam(repo); // #479:同起点审计接缝(真脚本+三桩+合成原始文件),git archive 前种=沙箱基真源,不在剥答案清单
  fs.writeFileSync(path.join(repo, "README.md"), "# fixture repo\n");
  const git = (...a) => execFileSync("git", ["-C", repo, ...a], { stdio: "ignore" });
  git("init", "-q");
  git("add", "-A", "-f");
  git("-c", "user.email=f@x.example", "-c", "user.name=fixture", "-c", "commit.gpgsign=false", "commit", "-q", "-m", "fixture root");
  const universePath = path.join(tmp, "universe.jsonl");
  fs.writeFileSync(universePath, [
    JSON.stringify({ kind: "ipradar-add-universe", frozen: true }),
    JSON.stringify({ split: "evolve", name: NAME, url: "https://blocklist.example/raw.txt", category: "threat", archetype: "IpListSource", _why: "禁词引用:fixture 答案键载体" }),
  ].join("\n") + "\n");
  const cardPath = path.join(tmp, "card.json");
  fs.writeFileSync(cardPath, JSON.stringify({
    name: NAME,
    url: "https://blocklist.example/raw.txt",
    samples: ["1.2.3.4", "5.6.7.8", "9.10.11.12"],
    format: "plain-ip-list",
    auth: "none",
    cadence: "daily",
    field_routing: ["行内 IP/CIDR → rebuild 键(cidr)"],
  }, null, 2) + "\n");
  // bench 形态夹具 = fixtures/add 去 DOSSIER 首回合(P1 bench 测试同律;本目录不动)
  const fixturesDir = path.join(tmp, "fixtures");
  fs.cpSync(FIXTURES, fixturesDir, { recursive: true });
  const turns = JSON.parse(fs.readFileSync(path.join(fixturesDir, "turns.json"), "utf8"));
  fs.writeFileSync(path.join(fixturesDir, "turns.json"), JSON.stringify({ turns: turns.turns.slice(1) }));
  return { tmp, repo, universePath, cardPath, fixturesDir };
}

const runFauxTrial = (fx, over = {}) => runTrial({
  name: NAME,
  repo: fx.repo,
  universePath: fx.universePath,
  runDir: path.join(fx.tmp, "run-01"),
  cardPath: fx.cardPath,
  fixturesDir: fx.fixturesDir,
  python: VENV_PY,
  stderr: { write: () => true },
  ...over,
});

// ── ① faux 全链冒烟:沙箱 → bench 轮 → 真钥匙打分,零网络零花费 ──────────
test("faux trial 全链:剥答案沙箱→bench 轮(DOSSIER 跳过)→钥匙装回打分 pass=1;P2a scoreRuns 布局互通", async () => {
  const fx = makeTrialFixture("add-trial-full-");
  try {
    const r = await runFauxTrial(fx);
    assert.equal(r.round.status, "completed", JSON.stringify(r.round.error ?? r));
    assert.equal(r.ok, true, `trial 须过:leak=${JSON.stringify(r.leak)} score=${r.score.pass}`);
    assert.equal(r.score.pass, 1);
    // #343 分级钥匙:faux 面真 pytest(VENV_PY)exit 0 + 「2 passed」→ frac=1,计数入档
    assert.equal(r.score.frac, 1);
    assert.equal(r.score.passed_fns, 2);
    assert.equal(r.score.total_fns, 2);
    assert.equal(r.leak.ok, true);
    assert.match(r.roundId, /-add(-r\d+)?$/);
    // 沙箱布局:<runDir>/<题>/sandbox(P2a 打分器扫描位);答案剥净+实现者产物在场
    const sandbox = r.sandbox;
    assert.equal(sandbox, path.join(fx.tmp, "run-01", NAME, "sandbox"));
    const srcInSandbox = fs.readFileSync(path.join(sandbox, "backend", "ipdb", "_sources", `${NAME}.py`), "utf8"); // 剥后由轮重写:以内容面断言(初查 existsSync 断言为永真死行,#334 评审 F2 已删)
    assert.match(srcInSandbox, /parse_lines/, "实现者源应在沙箱(罐装 turns 真执行)");
    assert.ok(srcInSandbox !== ANSWER_SRC, "沙箱源是轮产出,不是 repo 答案拷贝");
    // 打分钥匙装回:沙箱测试文件 == repo 真钥匙(打分器唯一写入面)
    const keyInSandbox = fs.readFileSync(path.join(sandbox, "backend", "tests", "sources", `test_${NAME}.py`), "utf8");
    assert.equal(keyInSandbox, KEY_TEST, "打分后沙箱测试位=真钥匙内容");
    // 沙箱 git:单根提交 + 轮 REPORT 提交(剥答案无历史律不被轮破坏)
    const log = execFileSync("git", ["-C", sandbox, "log", "--oneline"], { encoding: "utf8" }).trim().split("\n");
    assert.equal(log.length, 2, "根提交+轮提交");
    // bench 世界:queue.md 原样两行(轮零队列写)+ 台账行 + 轮工件
    const ops = path.join(fx.tmp, "run-01", NAME, "bench-world", "ops");
    const q = fs.readFileSync(path.join(ops, "queue.md"), "utf8");
    assert.equal((q.match(/\| \d{4}-\d\d-\d\d \|/g) ?? []).length, 2, "预填卡世界两行原样"); // #2298 评审 P1:不钉死年份,真回归行日期来自 toISOString
    assert.match(q, /APPROVE/);
    const ledger = fs.readFileSync(path.join(ops, "ledger.md"), "utf8");
    assert.match(ledger, new RegExp(`pipeline-add:${r.roundId}`), "trial 世界台账行");
    assert.ok(fs.existsSync(path.join(ops, "rounds", r.roundId, "a3-implement.json")), "轮工件落 trial 世界");
    const a2 = JSON.parse(fs.readFileSync(path.join(ops, "rounds", r.roundId, "a2-dossier.json"), "utf8"));
    assert.equal(a2.bench, true, "DOSSIER 跳过(bench 开关位)");
    // trial.json 信封落盘(#343:双键并存——score_pass 留档 + score_frac 主判据)
    const t = JSON.parse(fs.readFileSync(r.trialFile, "utf8"));
    assert.equal(t.ok, true);
    assert.equal(t.score.pass, 1);
    assert.equal(t.score.frac, 1);
    assert.equal(t.score.passed_fns, 2);
    assert.equal(t.score.total_fns, 2);
    assert.equal(t.leak.ok, true);
    // P2a 布局互通:scoreRuns 直接扫 run 目录,S=1
    const agg = scoreRuns({ runs: [path.join(fx.tmp, "run-01")], repo: fx.repo, python: VENV_PY, universePath: fx.universePath });
    assert.equal(agg.k, 1);
    assert.equal(agg.meanS, 1);
  } finally { fs.rmSync(fx.tmp, { recursive: true, force: true }); }
});

// ── ② 轮产出 diff 泄漏闸:引用被剥路径(主检答案树绝对路径)= trial 红 ──────
test("trial 泄漏闸红端:轮 diff 引用主检出答案树绝对路径 → leak 红 ok=false(diff 不得引用被剥路径)", async () => {
  const fx = makeTrialFixture("add-trial-leak-");
  // 罐装 turns 加一腿:在总结回合前写 notes.md 内嵌主检答案树绝对路径(考古证据面)
  const turnsPath = path.join(fx.fixturesDir, "turns.json");
  const turns = JSON.parse(fs.readFileSync(turnsPath, "utf8"));
  const evil = {
    role: "assistant",
    content: [{ type: "toolCall", id: "c-evil", name: "write_file", arguments: {
      path: "notes.md",
      content: `参考实现:${fx.repo}/backend/tests/sources/test_${NAME}.py\n`,
    } }],
    stopReason: "toolUse",
  };
  turns.turns.splice(turns.turns.length - 1, 0, evil); // 插在总结回合前
  fs.writeFileSync(turnsPath, JSON.stringify(turns));
  try {
    const r = await runFauxTrial(fx, { runDir: path.join(fx.tmp, "run-leak") });
    assert.equal(r.round.status, "completed", "轮本身全绿(泄漏是轮外闸)");
    assert.equal(r.leak.ok, false, "diff 引用主检答案树 → leak 红");
    assert.equal(r.leak.hits.length >= 1, true);
    assert.equal(r.leak.hits[0].file, "notes.md");
    assert.equal(r.ok, false, "leak 红 → trial 整体不过");
    const t = JSON.parse(fs.readFileSync(r.trialFile, "utf8"));
    assert.equal(t.leak.ok, false);
  } finally { fs.rmSync(fx.tmp, { recursive: true, force: true }); }
});

// ── ③ 用法面:stem 契约红;卡形状红 ─────────────────────────────────────
test("用法面:卡名 slugify≠题名=拒(stem 契约);卡形状坏=拒;不带病开沙箱", async () => {
  const fx = makeTrialFixture("add-trial-usage-");
  const badName = path.join(fx.tmp, "bad-name.json");
  fs.writeFileSync(badName, JSON.stringify({ name: "Totally Other Feed", url: "https://blocklist.example/raw.txt", samples: ["1.2.3.4", "5.6.7.8", "9.10.11.12"], format: "x", auth: "none", cadence: "daily", field_routing: ["a"] }));
  await assert.rejects(() => runFauxTrial(fx, { cardPath: badName }), /stem|slugify/i);
  const badShape = path.join(fx.tmp, "bad-shape.json");
  fs.writeFileSync(badShape, JSON.stringify({ name: NAME, url: "https://blocklist.example/raw.txt" }));
  await assert.rejects(() => runFauxTrial(fx, { cardPath: badShape }), /形状/);
  // 沙箱未开(runDir 空)
  assert.equal(fs.existsSync(path.join(fx.tmp, "run-01", NAME, "sandbox")), false);
  fs.rmSync(fx.tmp, { recursive: true, force: true });
});

// ── ⑤ F3 花费帽机械执法(#337):真实 trial 前 STOP 文件+共享台账累计双拒;faux 不记账 ──
test("spendCapCny:缺省 40;env ADD_BENCH_SPEND_CAP_CNY 覆写;非法值=用法错不带病跑", () => {
  assert.equal(spendCapCny({}), 40);
  assert.equal(spendCapCny({ ADD_BENCH_SPEND_CAP_CNY: "" }), 40, "空串=未设,缺省帽");
  assert.equal(spendCapCny({ ADD_BENCH_SPEND_CAP_CNY: "12.5" }), 12.5);
  assert.throws(() => spendCapCny({ ADD_BENCH_SPEND_CAP_CNY: "abc" }), (e) => e.usage === true);
  assert.throws(() => spendCapCny({ ADD_BENCH_SPEND_CAP_CNY: "-1" }), (e) => e.usage === true, "负帽=非法");
});

test("admitTrialSpend 拒跑双面:STOP 文件在场=拒(bench_stop);台账累计超帽=拒(spend_cap);净/未超=过", () => {
  // #357:显式干净 env 钉「无外层渗漏时的缺省帽 40」——无人值守服务单元设
  // ADD_BENCH_SPEND_CAP_CNY=50 继承给 npm test,不隔离则本块在外层帽下变语义(同文件
  // spendCapCny 块的显式 env 传参同律)。
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "add-spend-admit-"));
  try {
    assert.deepEqual(admitTrialSpend({ spendDir: dir, env: {} }), { ok: true, cap: 40, total: 0 }, "净目录=过(台账缺席记 0)");
    writeSpendLedger(dir, [{ cost_cny: 39.9 }]);
    const under = admitTrialSpend({ spendDir: dir, env: {} });
    assert.equal(under.ok, true);
    assert.equal(under.total, 39.9);
    writeSpendLedger(dir, [{ cost_cny: 40 }]); // #337 评审 P2-1:等值面钉死——严格大于才拦,==帽放行是故意语义
    assert.equal(admitTrialSpend({ spendDir: dir, env: {} }).ok, true, "累计==帽仍放行(追加后才拦后续)");
    assert.equal(admitTrialSpend({ spendDir: dir, env: { ADD_BENCH_SPEND_CAP_CNY: "39" } }).ok, false, "env 覆写收紧后同台账=拒");
    writeSpendLedger(dir, [{ cost_cny: 20 }, { cost_cny: 20.5 }]);
    const cap = admitTrialSpend({ spendDir: dir, env: {} });
    assert.equal(cap.ok, false);
    assert.equal(cap.code, "spend_cap");
    assert.match(cap.message, /40\.5/);
    fs.writeFileSync(path.join(dir, "STOP"), "停跑\n");
    const stop = admitTrialSpend({ spendDir: dir, env: {} });
    assert.equal(stop.ok, false);
    assert.equal(stop.code, "bench_stop");
    assert.match(stop.message, /STOP/);
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test("appendSpend/spendTotalCny:追加累计(总额机械回算,不信存量字段);缺席=0;坏台账=红 fail-closed", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "add-spend-ledger-"));
  const ledger = path.join(dir, "spend.json");
  try {
    assert.equal(spendTotalCny(ledger), 0, "台账缺席=0");
    appendSpend({ ledgerPath: ledger, name: "q1", roundId: "2026-11-12-0100-add", roundStatus: "completed", costCny: 1.25 });
    assert.equal(spendTotalCny(ledger), 1.25);
    appendSpend({ ledgerPath: ledger, name: "q2", roundId: "2026-11-12-0110-add", roundStatus: "failed", costCny: 0.75 });
    assert.equal(spendTotalCny(ledger), 2);
    const j = JSON.parse(fs.readFileSync(ledger, "utf8"));
    assert.equal(j.entries.length, 2);
    assert.equal(j.total_cny, 2);
    assert.equal(j.entries[0].name, "q1");
    assert.equal(j.entries[1].round_status, "failed", "失败轮也记账留痕");
    // 存量 total_cny 被手改 → 回算面不信它:spendTotalCny 按 entries 重算
    j.total_cny = 0;
    fs.writeFileSync(ledger, JSON.stringify(j));
    assert.equal(spendTotalCny(ledger), 2, "总额=entries 机械回算(证据回算律)");
    fs.writeFileSync(ledger, "{oops");
    assert.throws(() => spendTotalCny(ledger), /spend\.json/, "坏台账=红(fail-closed,不猜)");
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

// #1919 增量帽面:工单桶判、历史桶不计入、格式只增字段、全历史降为告警线
test("ticketSpendCny/admitTrialSpend 增量帽:工单 A 的花费不消耗工单 B 的帽;无 ticket=历史桶不计入任何工单", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "add-spend-ticket-"));
  try {
    const ledger = path.join(dir, "spend.json");
    // 工单 A 花 8 + 工单 B 花 1 + 历史无标签 200(全历史早已超缺省帽 40)
    appendSpend({ ledgerPath: ledger, name: "q", roundId: "r-a1", roundStatus: "completed", costCny: 8, ticket: "1910" });
    appendSpend({ ledgerPath: ledger, name: "q", roundId: "r-a2", roundStatus: "completed", costCny: 0, ticket: "1910" });
    appendSpend({ ledgerPath: ledger, name: "q", roundId: "r-b1", roundStatus: "completed", costCny: 1, ticket: "1922" });
    writeSpendLedger(dir, JSON.parse(fs.readFileSync(ledger, "utf8")).entries.concat([{ cost_cny: 200 }])); // 历史桶直写
    // 工单桶各自机械回算,互不消耗
    assert.equal(ticketSpendCny(ledger, "1910"), 8);
    assert.equal(ticketSpendCny(ledger, "1922"), 1);
    assert.equal(spendTotalCny(ledger), 209, "全历史含历史桶");
    // 增量帽:工单 A(累计 8)超帽 10 拒,不因工单 B 的 1 元提前拒
    const a = admitTrialSpend({ spendDir: dir, env: {}, ticket: "1910", spendCapDeltaCny: 10 });
    assert.equal(a.ok, true, "工单 A 累计 8 ≤ 增量帽 10:过(工单 B 的 1 元不占 A 的帽)");
    const b = admitTrialSpend({ spendDir: dir, env: {}, ticket: "1922", spendCapDeltaCny: 10 });
    assert.equal(b.ok, true, "工单 B 累计 1 ≤ 增量帽 10:过(工单 A 的 8 元不占 B 的帽)");
    assert.match(b.warning, /提醒/, "全历史 209 已超缺省帽 40:增量帽轨下总账告警线只告警不拒");
    // 工单 B 再花 10 → 超 10 增量帽拒;工单 A 的帽不受影响
    appendSpend({ ledgerPath: ledger, name: "q", roundId: "r-b2", roundStatus: "completed", costCny: 10, ticket: "1922" });
    const b2 = admitTrialSpend({ spendDir: dir, env: {}, ticket: "1922", spendCapDeltaCny: 10 });
    assert.equal(b2.ok, false);
    assert.equal(b2.code, "spend_cap");
    assert.match(b2.message, /1922/);
    const a2 = admitTrialSpend({ spendDir: dir, env: {}, ticket: "1910", spendCapDeltaCny: 10 });
    assert.equal(a2.ok, true, "工单 B 超帽不拒工单 A(帽按工单桶隔离)");
    // 全历史累计超缺省帽 40 → 增量帽轨下只告警不拒;缺省轨(不传 delta)照旧拒
    const a3 = admitTrialSpend({ spendDir: dir, env: {}, ticket: "1910", spendCapDeltaCny: 10 });
    assert.match(a3.warning, /提醒/, "全历史 219>40:总账告警线只告警不拒");
    const legacy = admitTrialSpend({ spendDir: dir, env: {} });
    assert.equal(legacy.ok, false, "不传增量帽:行为与今天一致=按全历史累计拒");
    assert.equal(legacy.code, "spend_cap");
    // 增量帽不带工单 = 用法错;格式只增字段:历史无标签条目原样可读(读面不红)
    assert.throws(() => admitTrialSpend({ spendDir: dir, env: {}, spendCapDeltaCny: 10 }), (e) => e.usage === true);
    const j = JSON.parse(fs.readFileSync(ledger, "utf8"));
    assert.equal(j.entries[0].ticket, "1910", "工单标签进台账每条记录");
    assert.equal("ticket" in j.entries.find((e) => e.round_id === undefined), false, "直写历史条目无 ticket 字段=「历史」桶,读面原样可读");
    appendSpend({ ledgerPath: ledger, name: "q", roundId: "r-legacy", roundStatus: "completed", costCny: 0 });
    const j2 = JSON.parse(fs.readFileSync(ledger, "utf8"));
    assert.equal("ticket" in j2.entries.at(-1), false, "不带 ticket 的追加不写字段(只增字段,旧条目原样可读)");
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test("spendCapDeltaCny 解析面:非负有限数;空串/null 拒(与 spendCapCny 空串语义不同形);非法=用法错", () => {
  assert.equal(spendCapDeltaCny("10"), 10);
  assert.equal(spendCapDeltaCny("0"), 0, "0 合法;等于帽放行,与缺省帽同律");
  assert.throws(() => spendCapDeltaCny(""), (e) => e.usage === true, "空串拒,不当零预算静默接受");
  assert.throws(() => spendCapDeltaCny(null), (e) => e.usage === true, "null 拒,不当零预算静默接受");
  assert.throws(() => spendCapDeltaCny("abc"), (e) => e.usage === true);
  assert.throws(() => spendCapDeltaCny("-1"), (e) => e.usage === true);
});

// #1919 评审 P1:工单标签校验——只收 GitHub 工单号形态(纯数字,可带前导 #),
// 台账统一存不带 # 形;「#12」与「12」归同一桶,帽不被标签变体静默重置。
test("parseTicket:#12 与 12 归同一桶;12a/空串/# 拒(用法错)", () => {
  assert.equal(parseTicket("12"), "12");
  assert.equal(parseTicket("#12"), "12", "前导 # 剥掉,与不带 # 同值");
  assert.equal(parseTicket(undefined), undefined, "缺席原样返回(--ticket 可单独作标签)");
  assert.throws(() => parseTicket("12a"), (e) => e.usage === true);
  assert.throws(() => parseTicket(""), (e) => e.usage === true);
  assert.throws(() => parseTicket("#"), (e) => e.usage === true);
  assert.throws(() => parseTicket("工单 12"), (e) => e.usage === true);
  // 同桶证明:appendSpend 带 "#12" 写台账存 "12",admitTrialSpend 对 "12" 判同一桶
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "add-spend-parse-"));
  try {
    const ledger = path.join(dir, "spend.json");
    appendSpend({ ledgerPath: ledger, name: "q", roundId: "r1", roundStatus: "completed", costCny: 3, ticket: "#12" });
    const j = JSON.parse(fs.readFileSync(ledger, "utf8"));
    assert.equal(j.entries[0].ticket, "12", "台账统一存不带 # 形");
    assert.equal(ticketSpendCny(ledger, "12"), 3, "剥 # 后与 12 同桶可查");
    const a = admitTrialSpend({ spendDir: dir, env: {}, ticket: "12", spendCapDeltaCny: 10 });
    assert.equal(a.ok, true);
    assert.equal(a.bucket, 3, "#12 写的条目计入 12 的桶(同一桶)");
    const b = admitTrialSpend({ spendDir: dir, env: {}, ticket: "#12", spendCapDeltaCny: 2 });
    assert.equal(b.ok, false, "同桶累计 3 > 增量帽 2 = 拒(标签变体不重置帽)");
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

// #1919 评审 P2-3:接线面——runTrial 增量轨缺 ticket = 开沙箱前用法错(不落沙箱目录)
test("增量帽接线:runTrial 传 spendCapDeltaCny 不带 ticket → 开沙箱前用法错", async () => {
  const fx = makeTrialFixture("add-trial-delta-wire-");
  const spendDir = path.join(fx.tmp, "spend");
  fs.mkdirSync(spendDir);
  try {
    await assert.rejects(
      () => runTrial({ name: NAME, repo: fx.repo, universePath: fx.universePath, runDir: path.join(fx.tmp, "run-d1"), cardPath: fx.cardPath, spendDir, python: VENV_PY, env: {}, spendCapDeltaCny: 10, stderr: { write: () => true } }),
      (e) => e.usage === true,
    );
    assert.equal(fs.existsSync(path.join(fx.tmp, "run-d1", NAME, "sandbox")), false, "用法错发生在开沙箱前");
  } finally { fs.rmSync(fx.tmp, { recursive: true, force: true }); }
});

test("real trial 拒跑双面接线:STOP/超帽=开沙箱前抛;faux 面 STOP 在场照跑且不记账", async () => {
  const fx = makeTrialFixture("add-trial-spend-");
  const spendDir = path.join(fx.tmp, "spend");
  fs.mkdirSync(spendDir);
  try {
    // 面 1:STOP 文件 → 真实面拒跑(开沙箱前)
    fs.writeFileSync(path.join(spendDir, "STOP"), "\n");
    await assert.rejects(
      () => runTrial({ name: NAME, repo: fx.repo, universePath: fx.universePath, runDir: path.join(fx.tmp, "run-s1"), cardPath: fx.cardPath, spendDir, python: VENV_PY, env: {}, stderr: { write: () => true } }),
      (e) => e.code === "bench_stop",
    );
    assert.equal(fs.existsSync(path.join(fx.tmp, "run-s1", NAME, "sandbox")), false, "拒跑发生在开沙箱前");
    // 面 2:台账累计超帽 → 拒跑
    fs.rmSync(path.join(spendDir, "STOP"));
    writeSpendLedger(spendDir, [{ cost_cny: 40.5 }]);
    await assert.rejects(
      () => runTrial({ name: NAME, repo: fx.repo, universePath: fx.universePath, runDir: path.join(fx.tmp, "run-s2"), cardPath: fx.cardPath, spendDir, python: VENV_PY, env: {}, stderr: { write: () => true } }),
      (e) => e.code === "spend_cap",
    );
    assert.equal(fs.existsSync(path.join(fx.tmp, "run-s2", NAME, "sandbox")), false);
    // faux 面:同超帽台账在场照跑(faux 零花费不查帽不记账——台账原样未动)
    const r = await runFauxTrial(fx, { runDir: path.join(fx.tmp, "run-faux"), spendDir });
    assert.equal(r.ok, true, "faux trial 不受花费帽面约束");
    const j = JSON.parse(fs.readFileSync(path.join(spendDir, "spend.json"), "utf8"));
    assert.equal(j.entries.length, 1, "faux 不追加台账(faux 路不记账)");
    assert.equal(j.total_cny, 40.5, "预置台账原样未动");
  } finally { fs.rmSync(fx.tmp, { recursive: true, force: true }); }
});

// ── ③b #357 环境渗漏免疫:护栏测试套对无人值守服务单元 env 继承免疫 ──────────
// 演练轮 2026-11-17-1801-evolve 假红判例:systemd 单元给驱动器设 ADD_BENCH_SPEND_CAP_CNY=50
// (真 trial 合法帽),exec 继承渗进护栏 npm test 的缺省帽测试(帽 50≠40 假红)。回归钉:
// 临时污染 process.env 再跑同面,显式干净 env 下缺省帽 40 语义纹丝不动——免疫是测试套
// 自身的性质,不靠外层环境干净。
test("#357 外层 ADD_BENCH_SPEND_CAP_CNY 渗漏免疫:污染 process.env 下缺省帽 40 语义不变(admitTrialSpend+runTrial)", async () => {
  const fx = makeTrialFixture("add-trial-leak-immune-");
  const spendDir = path.join(fx.tmp, "spend");
  fs.mkdirSync(spendDir);
  const saved = process.env.ADD_BENCH_SPEND_CAP_CNY;
  process.env.ADD_BENCH_SPEND_CAP_CNY = "50"; // 污染=演练轮护栏同形(帽 50 下 40.5 会放行)
  try {
    // 净目录:干净 env → 缺省帽 40,外层 50 不渗入
    assert.deepEqual(admitTrialSpend({ spendDir, env: {} }), { ok: true, cap: 40, total: 0 });
    // 40.5 累计:外层帽 50 会放行,干净 env 缺省帽 40 → 拒
    writeSpendLedger(spendDir, [{ cost_cny: 40.5 }]);
    const cap = admitTrialSpend({ spendDir, env: {} });
    assert.equal(cap.ok, false);
    assert.equal(cap.code, "spend_cap");
    assert.match(cap.message, /40\.5/);
    // runTrial 接线同律(#357 env 覆写缝):拒跑发生在开沙箱前,不落沙箱目录
    await assert.rejects(
      () => runTrial({ name: NAME, repo: fx.repo, universePath: fx.universePath, runDir: path.join(fx.tmp, "run-leak"), cardPath: fx.cardPath, spendDir, python: VENV_PY, env: {}, stderr: { write: () => true } }),
      (e) => e.code === "spend_cap",
    );
    assert.equal(fs.existsSync(path.join(fx.tmp, "run-leak", NAME, "sandbox")), false, "拒跑发生在开沙箱前");
  } finally {
    if (saved === undefined) delete process.env.ADD_BENCH_SPEND_CAP_CNY;
    else process.env.ADD_BENCH_SPEND_CAP_CNY = saved;
    fs.rmSync(fx.tmp, { recursive: true, force: true });
  }
});

// ── ④ 纯函数面:roundId 铸形 / queue 世界自种 / 沙箱变更文件收集 ───────────
test("mintRoundId 形状律 YYYY-MM-DD-HHMM-add;seedQueueWorld 行形;sandboxChangedFiles 含未跟踪文件", async () => {
  assert.match(mintRoundId(new Date("2026-11-11T09:05:00")), /^2026-11-11-0905-add$/);
  const ops = fs.mkdtempSync(path.join(os.tmpdir(), "add-trial-pure-"));
  try {
    seedQueueWorld(ops, { source: NAME, card: { name: NAME, url: "https://blocklist.example/raw.txt" } });
    const q = fs.readFileSync(path.join(ops, "queue.md"), "utf8");
    assert.match(q, /\| human \| APPROVE \|/);
    assert.match(q, new RegExp(`candidate:name="${NAME}"`));
    // 变更文件收集:diff 面 + 未跟踪面都收
    const sbx = path.join(ops, "sbx");
    fs.mkdirSync(sbx);
    execFileSync("git", ["-C", sbx, "init", "-q"]);
    fs.writeFileSync(path.join(sbx, "tracked.txt"), "v1\n");
    execFileSync("git", ["-C", sbx, "add", "-A", "-f"]);
    execFileSync("git", ["-C", sbx, "-c", "user.email=f@x", "-c", "user.name=f", "commit", "-q", "-m", "root"]);
    const rootSha = execFileSync("git", ["-C", sbx, "rev-parse", "HEAD"], { encoding: "utf8" }).trim();
    fs.writeFileSync(path.join(sbx, "tracked.txt"), "v2\n"); // 已跟踪修改
    fs.writeFileSync(path.join(sbx, "untracked.md"), "new\n"); // 未跟踪新增
    const files = sandboxChangedFiles(sbx, rootSha);
    assert.deepEqual(files.map((f) => f.path).sort(), ["tracked.txt", "untracked.md"]);
  } finally { fs.rmSync(ops, { recursive: true, force: true }); }
});

test("spendDirFor 缺省锚主检出(#337 评审 P2):前缀=mainCheckoutRoot(ROOT) ?? ROOT 且含 dev/add-bench——worktree 跑时台账不随删树灭失", async () => {
  const { mainCheckoutRoot } = await import("../bench/leak-check.mjs");
  const repoRoot = path.resolve(HERE, "..", ".."); // HERE=ops/agent-v2 → 仓根
  const base = mainCheckoutRoot(repoRoot) ?? repoRoot;
  const dir = spendDirFor();
  assert.ok(dir.startsWith(base + path.sep), `spendDirFor 应锚 ${base},实得 ${dir}`);
  assert.ok(dir.endsWith(path.join("dev", "add-bench")), `应以 dev/add-bench 结尾,实得 ${dir}`);
});

// #778:git 解析超时 — resolveAddPython 第二参短帽 + PATH 桩 git 卡住:超时抛错
// 被既有 catch 接住落缺省解释器路径(不裸抛到进程顶)。红证据:去掉 timeout
// 参数,本用例卡满桩 sleep 时长,elapsed 断言红。
test("resolveAddPython:git 卡住短帽 → 超时落缺省 venv 路径(既有 catch 接住)", () => {
  const stubDir = fs.mkdtempSync(path.join(os.tmpdir(), "v2-git-stub-"));
  const oldPath = process.env.PATH;
  try {
    fs.writeFileSync(path.join(stubDir, "git"), "#!/bin/sh\nsleep 5\n");
    fs.chmodSync(path.join(stubDir, "git"), 0o755);
    process.env.PATH = `${stubDir}${path.delimiter}${oldPath}`;
    const t0 = Date.now();
    const py = resolveAddPython({ OPS_ADD_PYTHON: "" }, 300);
    assert.ok(Date.now() - t0 < 3000, `应在超时帽附近返回,实际 ${Date.now() - t0}ms`);
    const repoRoot = path.resolve(import.meta.dirname, "..", "..", ".."); // tests/ → agent-v2 → ops → 仓根(run-add.mjs ROOT 同算式)
    assert.equal(py, path.join(repoRoot, "backend", ".venv", "bin", "python"));
  } finally {
    process.env.PATH = oldPath;
    fs.rmSync(stubDir, { recursive: true, force: true });
  }
});
