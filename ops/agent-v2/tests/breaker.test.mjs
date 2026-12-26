// breaker.test.mjs — 跨轮通道熔断器(#199 交付B;#607 票 A 单测迁移:原面只在
// rounds.test.mjs 被 host 集成面顺带覆盖,纯核/有态壳无直测)。四面:①旋钮读面
// (缺省 3/21600、空串回落、0=禁用、负/NaN usage 错);②纯核三态判读+结算
// (计数码闭集恰三员、暂态不计入、半开名额唯一、阈值开断/重开/恢复);
// ③有态壳(落盘 tmp+rename、新实例读同状态、跨进程可见、snapshot 五员全列);
// ④三转移台账留痕(opened/reopened/recovered 写 ledger_append,写败不抛)。
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { waitFor } from "./helpers/wait-for.mjs"; // 等条件不等时长(卡4 U9;verdict() 有副作用不能当轮询条件,见下方注)

const HERE = import.meta.dirname;
const B = await import(path.join(HERE, "../../pipeline-core/tools/breaker.mjs"));
const { BREAKER_CHANNELS, BREAKER_COUNTED_CODES, readBreakerKnobs, emptyBreakerState,
  verdictFor, grantProbe, applyResult, breakerSnapshot, mkBreaker } = B;

const K = { threshold: 2, cooldownS: 21600 };

// ① 旋钮读面
test("readBreakerKnobs:缺省 3/21600/600;空串/缺 undefined 回落;0=禁用合法;负/NaN=usage 错", () => {
  assert.deepEqual(readBreakerKnobs({}), { threshold: 3, cooldownS: 21600, probeTimeoutS: 600 });
  assert.deepEqual(readBreakerKnobs({ OPS_BREAKER_THRESHOLD: "", OPS_BREAKER_COOLDOWN_S: "", OPS_BREAKER_PROBE_TIMEOUT_S: "" }), { threshold: 3, cooldownS: 21600, probeTimeoutS: 600 });
  assert.deepEqual(readBreakerKnobs({ OPS_BREAKER_THRESHOLD: "0", OPS_BREAKER_COOLDOWN_S: "60", OPS_BREAKER_PROBE_TIMEOUT_S: "30" }), { threshold: 0, cooldownS: 60, probeTimeoutS: 30 });
  for (const bad of ["-1", "abc"]) {
    assert.throws(() => readBreakerKnobs({ OPS_BREAKER_THRESHOLD: bad }), (e) => e.usage === true && /须为非负数/.test(e.message)); // #559 票 C 待定项⑥:收编 budget readKnob 单源,文案随 budget 形
    assert.throws(() => readBreakerKnobs({ OPS_BREAKER_COOLDOWN_S: bad }), (e) => e.usage === true);
    assert.throws(() => readBreakerKnobs({ OPS_BREAKER_PROBE_TIMEOUT_S: bad }), (e) => e.usage === true); // #1632 评审 P2 新钮同形
  }
  assert.deepEqual([...BREAKER_CHANNELS].sort(), ["fetch_url", "gh_search", "rss_parse", "web_read", "web_search"]);
  assert.deepEqual([...BREAKER_COUNTED_CODES].sort(), ["channel_auth", "channel_missing", "quota"], "计数码闭集恰三员(暂态/IO 不计入)");
});

// ② 纯核判读 verdictFor
test("verdictFor:closed=allow;open 冷却未到=block 带 retryAfterS;冷却到=probe;half_open=block(名额在飞)", () => {
  const empty = emptyBreakerState();
  assert.deepEqual(verdictFor(empty, "gh_search", 0, K), { action: "allow", channel: "gh_search" });
  assert.deepEqual(verdictFor(empty, "gh_search", 0, { threshold: 0, cooldownS: 1 }), { action: "allow", channel: "gh_search" }, "threshold=0=禁用");
  const open = { version: 1, channels: { gh_search: { state: "open", consec: 2, opened_at: 0 } } };
  const blocked = verdictFor(open, "gh_search", 1000, K);
  assert.equal(blocked.action, "block");
  assert.equal(blocked.retryAfterS, Math.ceil((21600 * 1000 - 1000) / 1000), "retryAfter=冷却余量向上取整");
  const probed = verdictFor(open, "gh_search", 21600 * 1000, K);
  assert.deepEqual(probed, { action: "probe", channel: "gh_search" }, "冷却到=半开探活");
  const half = { version: 1, channels: { gh_search: { state: "half_open", consec: 2 } } };
  assert.deepEqual(verdictFor(half, "gh_search", 0, K), { action: "block", channel: "gh_search", probe_in_flight: true }, "防并发第二调用蹭探活名额");
  // #1632 评审 P2:half_open 探活过期(probe_at 超 probeTimeoutS)→ probe 重授探活;probe_at 缺席=无证据维持 block
  const halfDated = { version: 1, channels: { gh_search: { state: "half_open", consec: 2, probe_at: 0 } } };
  assert.deepEqual(verdictFor(halfDated, "gh_search", 601_000, { threshold: 2, cooldownS: 21600, probeTimeoutS: 600 }), { action: "probe", channel: "gh_search", probe_expired: true }, "探活过期重授");
  assert.deepEqual(verdictFor(halfDated, "gh_search", 599_999, { threshold: 2, cooldownS: 21600, probeTimeoutS: 600 }), { action: "block", channel: "gh_search", probe_in_flight: true }, "未过期仍 block");
  assert.deepEqual(verdictFor(halfDated, "gh_search", 10**13, { threshold: 2, cooldownS: 21600, probeTimeoutS: 0 }), { action: "block", channel: "gh_search", probe_in_flight: true }, "probeTimeoutS=0=不检过期");
});

// ② 纯核结算 applyResult
test("applyResult:计数码累连续至阈值→opened;非计数码零改;半开失败→reopened;半开暂态失败退回 open 原 opened_at;成功→recovered 清零", () => {
  const st = emptyBreakerState();
  // 1 次计数失败:只累 consec
  let r = applyResult(st, "gh_search", { ok: false, code: "quota" }, 100, K);
  assert.equal(r.transition, null);
  assert.equal(r.state.channels.gh_search.consec, 1);
  assert.equal(r.changed, true);
  // 非计数码(transient)不改状态
  r = applyResult(r.state, "gh_search", { ok: false, code: "transient" }, 110, K);
  assert.equal(r.changed, false);
  assert.equal(r.state.channels.gh_search.consec, 1);
  // 第 2 次计数失败(=threshold)→ opened + 留痕事件
  r = applyResult(r.state, "gh_search", { ok: false, code: "channel_auth" }, 120, K);
  assert.equal(r.transition, "opened");
  assert.equal(r.state.channels.gh_search.state, "open");
  assert.equal(r.state.channels.gh_search.opened_at, 120);
  assert.equal(r.state.events.length, 1);
  assert.deepEqual(r.state.events[0], { at: 120, transition: "opened", channel: "gh_search", code: "channel_auth", consec: 2 });
  // open 途中计数失败=防防御重开(半开名额=新证据链,consec 从 1 起算;opened_at 刷新)
  r = applyResult(r.state, "gh_search", { ok: false, code: "quota" }, 130, K);
  assert.equal(r.transition, "reopened");
  assert.equal(r.state.channels.gh_search.consec, 1);
  // 冷却到→探活;探活失败(计数)→ reopened 新整窗
  const granted = grantProbe(r.state, "gh_search", 21700 * 1000);
  assert.equal(granted.channels.gh_search.state, "half_open");
  r = applyResult(granted, "gh_search", { ok: false, code: "quota" }, 21701 * 1000, K);
  assert.equal(r.transition, "reopened");
  // 半开 + 暂态失败:退回 open 原 opened_at(名额耗但暂态不算死亡证据)
  const g2 = grantProbe({ version: 1, channels: { gh_search: { state: "open", consec: 2, opened_at: 500 } } }, "gh_search", 1000);
  r = applyResult(g2, "gh_search", { ok: false, code: "transient" }, 1100, K);
  assert.equal(r.changed, true);
  assert.equal(r.transition, null);
  assert.equal(r.state.channels.gh_search.state, "open");
  assert.equal(r.state.channels.gh_search.opened_at, 500, "原窗不动(下个冷却窗自动再探)");
  // 成功(半开)→ recovered,consec 清零,recovered 事件
  const g3 = grantProbe({ version: 1, channels: { gh_search: { state: "open", consec: 2, opened_at: 0 } } }, "gh_search", 21600 * 1000);
  r = applyResult(g3, "gh_search", { ok: true, code: "http_ok" }, 21700 * 1000, K);
  assert.equal(r.transition, "recovered");
  assert.equal(r.state.channels.gh_search.state, "closed");
  assert.equal(r.state.channels.gh_search.consec, 0);
  // closed 且已清零的成功:零写(回声律)
  r = applyResult(r.state, "gh_search", { ok: true }, 21800 * 1000, K);
  assert.equal(r.changed, false);
  // threshold=0:任何输入零改零写
  r = applyResult(emptyBreakerState(), "gh_search", { ok: false, code: "quota" }, 0, { threshold: 0, cooldownS: 1 });
  assert.equal(r.changed, false);
});

test("breakerSnapshot:闭集五员恒全列(缺省闭路),带 threshold/cooldown_s 观察面", () => {
  const snap = breakerSnapshot(emptyBreakerState(), K);
  assert.equal(snap.threshold, 2);
  assert.equal(snap.cooldown_s, 21600);
  assert.deepEqual(Object.keys(snap.channels).sort(), [...BREAKER_CHANNELS].sort());
  assert.deepEqual(snap.channels.rss_parse, { state: "closed", consec: 0, opened_at: null });
  const snap2 = breakerSnapshot({ version: 1, channels: { web_read: { state: "open", consec: 3, opened_at: 9 } } }, K);
  assert.deepEqual(snap2.channels.web_read, { state: "open", consec: 3, opened_at: 9 });
});

// ③④ 有态壳
test("mkBreaker 有态壳:阈值→熔断落盘→冷却探活(half_open 落盘)→恢复;新实例读同状态;snapshot 观察面", async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "v2-breaker-"));
  try {
    const file = path.join(dir, "ops", "breaker.json");
    const ledger = path.join(dir, "ops", "ledger.md");
    const knobs = { threshold: 1, cooldownS: 1 }; // 冷却 1s=测试窗内可探活
    const b1 = mkBreaker({ file, env: {}, knobs, round: "discover", ledgerFile: ledger });
    assert.equal(b1.verdict("web_search").action, "allow");
    assert.equal(b1.record("web_search", { ok: false, code: "channel_auth" }), "opened");
    assert.equal(b1.verdict("web_search").action, "block", "熔断后 block");
    // 新实例读同状态(跨轮持久)
    const b2 = mkBreaker({ file, env: {}, knobs, round: "discover", ledgerFile: ledger });
    assert.equal(b2.verdict("web_search").action, "block");
    const snapOpen = b2.snapshot();
    assert.deepEqual(snapOpen.channels.web_search, { state: "open", consec: 1, opened_at: snapOpen.channels.web_search.opened_at });
    // 等时钟不轮询 verdict():第一次 verdict("web_search") 回 probe 就把探活名额发掉并落盘,
    // 拿它当轮询条件会把名额提前用掉,下一行「名额唯一」断言必红(U9 任务书注)。
    // mkBreaker 无可注入时钟(设计件 §6 留的问题),到期时刻取 opened_at + 冷却秒数。
    await waitFor(() => Date.now() >= snapOpen.channels.web_search.opened_at + knobs.cooldownS * 1000,
      { what: "熔断冷却到期", timeoutMs: 5000 });
    assert.equal(b2.verdict("web_search").action, "probe", "冷却到=探活放行");
    assert.equal(JSON.parse(fs.readFileSync(file, "utf8")).channels.web_search.state, "half_open", "名额授予即落盘");
    assert.equal(b2.verdict("web_search").action, "block", "第二判定见 half_open=block(名额唯一)");
    assert.equal(b2.record("web_search", { ok: true }), "recovered");
    assert.equal(b2.verdict("web_search").action, "allow");
    // 坏状态文件=fail-closed 重置空态(证据坏=无证据,不开断也不炸轮)
    fs.writeFileSync(file, "{corrupted");
    const b3 = mkBreaker({ file, env: {}, knobs, round: "discover", ledgerFile: ledger });
    assert.equal(b3.verdict("web_search").action, "allow");
    // snapshot 只读(不造文件:回声律)——删文件后 snapshot 不重建
    fs.rmSync(file);
    const snap = b3.snapshot();
    assert.equal(snap.channels.web_search.state, "closed");
    assert.equal(fs.existsSync(file), false, "snapshot 零写(观察面)");
    // 三转移台账留痕:opened/recovered 在案(bash lib.sh ledger_append 真跑)
    const ledgerText = fs.readFileSync(ledger, "utf8");
    assert.match(ledgerText, /breaker_opened channel=web_search code=channel_auth/);
    assert.match(ledgerText, /breaker_recovered channel=web_search/);
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

// #1352 返工 P3-1:persist 写败仍吞成 false(#1352 收编 writeJsonAtomic 后写败路径不炸轮的承诺在调用点钉住;
// <file>.tmp 被目录占用 = writeFileAtomic 的 openSync(w) 必败,无论换前 plain writeFileSync 还是换后 tmp+rename 都走同一条 catch)。
test("mkBreaker:persist 写败(breaker.json.tmp 被目录占用)→ record 不抛、照常返回转移,log 有「状态写败」", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "v2-breaker-tmpdir-"));
  try {
    const logs = [];
    const file = path.join(dir, "breaker.json");
    fs.mkdirSync(`${file}.tmp`); // 占 tmp 成目录:openSync(w) 对目录 EISDIR,写必败
    // #1549:ledgerFile 显式注入临时目录——缺省回退 <仓根>/docs/ops/ledger.md,测试会往仓内 docs 落台账(#1549 根治前实证)
    const b = mkBreaker({ file, env: {}, knobs: { threshold: 1, cooldownS: 1 }, round: "discover", ledgerFile: path.join(dir, "ops", "ledger.md"), log: (l) => logs.push(l) });
    assert.equal(b.record("web_search", { ok: false, code: "channel_auth" }), "opened", "写败吞成 false,内存态照常出转移");
    assert.ok(logs.some((l) => /状态写败/.test(l)), "log 有「状态写败」");
    assert.equal(fs.existsSync(file), false, "目标名下无半写件");
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test("mkBreaker:threshold=0 禁用面(verdict allow/record null)非通道名直 allow", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "v2-breaker-off-"));
  try {
    const b = mkBreaker({ file: path.join(dir, "breaker.json"), env: {}, knobs: { threshold: 0, cooldownS: 1 }, round: "r" });
    assert.equal(b.verdict("gh_search").action, "allow");
    assert.equal(b.record("gh_search", { ok: false, code: "quota" }), null);
    const b2 = mkBreaker({ file: path.join(dir, "breaker.json"), env: {}, knobs: { threshold: 1, cooldownS: 1 }, round: "r" });
    assert.equal(b2.verdict("not_a_channel").action, "allow", "通道闭集外=直 allow(不做熔断语义)");
    assert.equal(b2.record("not_a_channel", { ok: false, code: "quota" }), null);
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

// #778:ledger_append 超时 — 短帽 + PATH 桩 bash 卡住:超时抛错被 ledgerNote
// 既有 catch 接住(写败不炸轮,appendRefusalTrace 判例),record 照常返回转移。
// 红证据:去掉 timeout 参数,本用例卡满桩 sleep 时长,elapsed 断言红。
test("mkBreaker:ledger_append 卡住短帽 → timeout 被既有 catch 接住,record 不炸轮、log 留写败痕", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "v2-breaker-timeout-"));
  const stubDir = fs.mkdtempSync(path.join(os.tmpdir(), "v2-bash-stub-"));
  const oldPath = process.env.PATH;
  try {
    fs.writeFileSync(path.join(stubDir, "bash"), "#!/bin/sh\nsleep 5\n");
    fs.chmodSync(path.join(stubDir, "bash"), 0o755);
    process.env.PATH = `${stubDir}${path.delimiter}${oldPath}`;
    const logs = [];
    // #1549:同上,ledgerFile 注入临时目录(本测试 bash 是 stub,不会真写,注入为防御缺省回退)
    const b = mkBreaker({ file: path.join(dir, "breaker.json"), env: {}, knobs: { threshold: 1, cooldownS: 1 }, round: "discover", ledgerFile: path.join(dir, "ops", "ledger.md"), ledgerTimeoutMs: 300, log: (l) => logs.push(l) });
    const t0 = Date.now();
    assert.equal(b.record("web_search", { ok: false, code: "channel_auth" }), "opened", "转移照常(台账写败不炸轮)");
    assert.ok(Date.now() - t0 < 3000, `record 应在超时帽附近返回,实际 ${Date.now() - t0}ms`);
    assert.ok(logs.some((l) => /台账留痕写败/.test(l)), "写败留痕进 log");
  } finally {
    process.env.PATH = oldPath;
    fs.rmSync(dir, { recursive: true, force: true });
    fs.rmSync(stubDir, { recursive: true, force: true });
  }
});
