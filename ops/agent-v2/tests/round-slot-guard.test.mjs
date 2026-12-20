// round-slot-guard.test.mjs — 同调度窗重复轮准入守卫契约面(ops/agent-v2/tasks/round-slot-guard.mjs,#1633)。
// 钉六律:①同窗同型、prior 整轮完成(done+CLOSE)→ skip 且 reason 留痕 prior id(#1633
// 票面「第二次触发被跳过且留痕」);②跨窗放行(健康轮一日三窗 03:30/11:30/19:30 UTC
// 各落一桶,04:30 窗 done → 12:45 起轮放行——评审 P0-1 返工钉,原版按日判槽把生产场景
// 钉成应拦);③failed/aborted 补跑与在飞/中止残件放行(--force 显式补跑同;在飞不拦=
// 取消链续跑面,#558/#415);④--to-phase 停笔 done(无 CLOSE)不拦=局部重跑面(评审 P2);
// ⑤同 roundId 幂等重入不拦(#1633 票面「手动补跑路径保留」);⑥异窗异型零影响、目录缺席/
// 残件/读败放行(#1633 票面「不同时间段不受影响」)。
// CLI 接线面:runHealthRound/runDiscoverRound 的 slot_taken refused 早退(先于月帽准入)
// 各钉一条 + --force 越过守卫真接线(同窗 done prior + 月帽设 0 → 拒跑码=budget_monthly
// 非 slot_taken,证明守卫确被越过,评审 P1-2 返工)。
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { slotOf, slotTaken } from "../tasks/round-slot-guard.mjs";
import { runHealthRound } from "../run-health-cli.mjs";
import { runDiscoverRound } from "../run-discover-cli.mjs";

const tmpDir = () => fs.mkdtempSync(path.join(os.tmpdir(), "v2-slot-guard-"));
const devnull = () => fs.createWriteStream(os.devNull);

// 造一个 prior 轮目录:seed={claim:bool, status:string|null, stages?:string[]}(缺省 stages
// 含 CLOSE=整轮镜像形状;停笔轮用 stages:["SCAN"] 造)
function seedRound(root, roundId, { claim = false, status = null, stages = null } = {}) {
  const dir = path.join(root, "rounds", roundId);
  fs.mkdirSync(dir, { recursive: true });
  if (claim) fs.writeFileSync(path.join(dir, ".v2-claim.json"), JSON.stringify({ token: "t", taskId: 1 }));
  if (status)
    fs.writeFileSync(path.join(dir, "state.json"), JSON.stringify({
      round_id: roundId, status, stages: stages ?? (status === "done" ? ["SCAN", "CLOSE"] : ["SCAN"]),
    }));
  return dir;
}

test("#1633 slotOf:槽=UTC 日+轮型+调度窗(health 8h 桶 / discover 整日);-rN 后缀同槽", () => {
  assert.deepEqual(slotOf("2026-12-20-0430-health"), { date: "2026-12-20", type: "health", window: "0" });
  assert.deepEqual(slotOf("2026-12-20-1245-health"), { date: "2026-12-20", type: "health", window: "1" });
  assert.deepEqual(slotOf("2026-12-20-1930-health").window, "2"); // 三 cron 窗各落一桶
  assert.deepEqual(slotOf("2026-12-20-0230-health").window, "0"); // CEST 作息(02:30/10:30/18:30 UTC)同构
  assert.deepEqual(slotOf("2026-12-20-1030-health").window, "1");
  assert.deepEqual(slotOf("2026-12-20-1830-health").window, "2");
  assert.deepEqual(slotOf("2026-12-20-0741-discover-r2"), { date: "2026-12-20", type: "discover", window: "day" });
  assert.equal(slotOf("garbage"), null);
  assert.equal(slotOf(undefined), null);
});

test("#1633 同窗同型 prior 整轮完成 → skip 且 reason 留痕 prior id(第二次触发被跳过)", () => {
  const tmp = tmpDir();
  try {
    seedRound(tmp, "2026-12-20-0300-health", { status: "done" });
    const r = slotTaken({ roundId: "2026-12-20-0500-health", opsRoot: tmp, stderr: devnull() });
    assert.equal(r.skip, true);
    assert.equal(r.prior, "2026-12-20-0300-health");
    assert.match(r.reason, /slot_taken:2026-12-20-0300-health/);
    assert.match(r.reason, /整轮完成/);
  } finally { fs.rmSync(tmp, { recursive: true, force: true }); }
});

test("#1633 判据形状兼容(复审 r2 P0):健康轮镜像=记录对象数组含 CLOSE → 占槽;discover 字符串数组 → 占槽;健康轮停笔(对象数组无 CLOSE)/stages 缺失 → 放行", () => {
  const tmp = tmpDir();
  try {
    // 健康轮真实终态镜像形状(health-round.mjs CLOSE 写镜像传 ctx.state.stages=记录对象数组,
    // #408 health-e2e「镜像 stages 全相位含 CLOSE」同形)——修前 includes("CLOSE") 恒假=死代码
    seedRound(tmp, "2026-12-20-0300-health", { status: "done",
      stages: [{ name: "SCAN", status: "done", attempts: 1, dur_ms: 3, usage: null }, { name: "CLOSE", status: "done", attempts: 1, dur_ms: 0, usage: null }] });
    let r = slotTaken({ roundId: "2026-12-20-0500-health", opsRoot: tmp, stderr: devnull() });
    assert.equal(r.skip, true, "健康轮对象形镜像含 CLOSE 必须占槽");
    assert.equal(r.prior, "2026-12-20-0300-health");
    // discover 镜像=字符串数组(discover-round.mjs 写 staged.map(s=>s.name))仍占槽
    seedRound(tmp, "2026-12-20-0500-discover", { status: "done", stages: ["SCAN", "CLOSE"] });
    r = slotTaken({ roundId: "2026-12-20-0741-discover", opsRoot: tmp, stderr: devnull() });
    assert.equal(r.skip, true);
    // 停笔镜像同形但无 CLOSE(--to-phase 写 stage:<停笔相位>)→ 放行(独立窗,免撞上面窗 0 的 done prior)
    const stopDir = path.join(tmp, "rounds", "2026-12-20-1200-health");
    fs.mkdirSync(stopDir, { recursive: true });
    fs.writeFileSync(path.join(stopDir, "state.json"), JSON.stringify({ status: "done", stage: "ITEMIZE",
      stages: [{ name: "SCAN", status: "done", attempts: 1, dur_ms: 3, usage: null }] }));
    r = slotTaken({ roundId: "2026-12-20-1400-health", opsRoot: tmp, stderr: devnull() });
    assert.equal(r.skip, false);
    // stages 缺失=证据不足 → 放行
    fs.writeFileSync(path.join(stopDir, "state.json"), JSON.stringify({ status: "done" }));
    r = slotTaken({ roundId: "2026-12-20-1400-health", opsRoot: tmp, stderr: devnull() });
    assert.equal(r.skip, false);
  } finally { fs.rmSync(tmp, { recursive: true, force: true }); }
});

test("#1633 跨窗放行:04:30 窗 done → 12:45 起轮放行(健康轮一日三窗;评审 P0-1 返工钉)", () => {
  const tmp = tmpDir();
  try {
    seedRound(tmp, "2026-12-20-0430-health", { status: "done" });
    let r = slotTaken({ roundId: "2026-12-20-1245-health", opsRoot: tmp, stderr: devnull() });
    assert.equal(r.skip, false);
    seedRound(tmp, "2026-12-20-1300-health", { status: "done" }); // 第二窗也 done
    r = slotTaken({ roundId: "2026-12-20-2000-health", opsRoot: tmp, stderr: devnull() }); // 第三窗仍放行
    assert.equal(r.skip, false);
  } finally { fs.rmSync(tmp, { recursive: true, force: true }); }
});

test("#1633 同窗 prior 在飞(claim 在/骨架无终态/running)→ 放行(取消链续跑面,#558/#415;真同时起轮由 db-lock 拒)", () => {
  const tmp = tmpDir();
  try {
    seedRound(tmp, "2026-12-20-0300-health", { claim: true });
    let r = slotTaken({ roundId: "2026-12-20-0500-health", opsRoot: tmp, stderr: devnull() });
    assert.equal(r.skip, false);
    seedRound(tmp, "2026-12-20-0300-discover", { status: "running" }); // running 镜像=在飞
    r = slotTaken({ roundId: "2026-12-20-0741-discover", opsRoot: tmp, stderr: devnull() });
    assert.equal(r.skip, false);
  } finally { fs.rmSync(tmp, { recursive: true, force: true }); }
});

test("#1633 failed/aborted prior 放行(补偿补跑刚需);同窗另有余 done prior 仍拦", () => {
  const tmp = tmpDir();
  try {
    seedRound(tmp, "2026-12-20-0300-health", { status: "failed" });
    let r = slotTaken({ roundId: "2026-12-20-0500-health", opsRoot: tmp, stderr: devnull() });
    assert.equal(r.skip, false); // 失败补跑放行
    seedRound(tmp, "2026-12-20-0600-health", { status: "aborted" });
    r = slotTaken({ roundId: "2026-12-20-0700-health", opsRoot: tmp, stderr: devnull() });
    assert.equal(r.skip, false);
    seedRound(tmp, "2026-12-20-0800-health", { status: "done" });
    r = slotTaken({ roundId: "2026-12-20-0900-health", opsRoot: tmp, stderr: devnull() });
    assert.equal(r.skip, true); // 窗内任一整轮 done 即拦
  } finally { fs.rmSync(tmp, { recursive: true, force: true }); }
});

test("#1633 --to-phase 停笔 done(stages 无 CLOSE)不拦=局部重跑面(评审 P2);镜像缺 stages 同放行", () => {
  const tmp = tmpDir();
  try {
    seedRound(tmp, "2026-12-20-0300-health", { status: "done", stages: ["SCAN"] }); // 停笔相位镜像
    let r = slotTaken({ roundId: "2026-12-20-0500-health", opsRoot: tmp, stderr: devnull() });
    assert.equal(r.skip, false);
    fs.writeFileSync(path.join(tmp, "rounds", "2026-12-20-0300-health", "state.json"), JSON.stringify({ status: "done" })); // 无 stages=证据不足
    r = slotTaken({ roundId: "2026-12-20-0500-health", opsRoot: tmp, stderr: devnull() });
    assert.equal(r.skip, false);
  } finally { fs.rmSync(tmp, { recursive: true, force: true }); }
});

test("#1633 --force 显式补跑放行;同 roundId 幂等重入不拦", () => {
  const tmp = tmpDir();
  try {
    seedRound(tmp, "2026-12-20-0300-health", { status: "done" });
    const dn = devnull();
    let r = slotTaken({ roundId: "2026-12-20-0500-health", opsRoot: tmp, force: true, stderr: dn });
    assert.equal(r.skip, false);
    assert.equal(r.forced, true);
    r = slotTaken({ roundId: "2026-12-20-0300-health", opsRoot: tmp, stderr: dn }); // 同 id=续跑/重放
    assert.equal(r.skip, false);
  } finally { fs.rmSync(tmp, { recursive: true, force: true }); }
});

test("#1633 异窗异型/异日零影响;rounds 目录缺席=首轮放行;读败残件放行", () => {
  const tmp = tmpDir();
  const dn = devnull();
  try {
    seedRound(tmp, "2026-12-19-0300-health", { status: "done" }); // 昨日 done
    seedRound(tmp, "2026-12-20-0300-discover", { status: "done" }); // 同窗异型 done
    let r = slotTaken({ roundId: "2026-12-20-0500-health", opsRoot: tmp, stderr: dn });
    assert.equal(r.skip, false);
    fs.writeFileSync(path.join(tmp, "rounds", "corrupt-health"), "", { flag: "ax" }); // 文件残件非轮名(slotOf=null)
    r = slotTaken({ roundId: "2026-12-20-0500-health", opsRoot: tmp, stderr: dn });
    assert.equal(r.skip, false);
    fs.writeFileSync(path.join(tmp, "rounds", "2026-12-20-0300-health"), "not a dir"); // 目录残件非终态镜像 → 放行
    r = slotTaken({ roundId: "2026-12-20-0500-health", opsRoot: tmp, stderr: dn });
    assert.equal(r.skip, false);
    fs.rmSync(path.join(tmp, "rounds"), { recursive: true, force: true }); // 目录整体缺席=首轮
    fs.mkdirSync(path.join(tmp, "rounds"), { recursive: true });
    r = slotTaken({ roundId: "2026-12-20-0500-health", opsRoot: tmp, stderr: dn });
    assert.equal(r.skip, false);
  } finally { fs.rmSync(tmp, { recursive: true, force: true }); }
});

// —— CLI 接线面 ——

// 端到端一点:prior 用健康轮真实终态镜像形状(记录对象数组含 CLOSE,#408 同形),同窗再起
// 健康轮必须被 slot_taken 拒(复审 r2:修前该形状恒放行=守卫对健康轮死代码)。
test("#1633 CLI 接线:runHealthRound 同窗整轮 done prior(健康轮真实镜像形状=对象数组)→ refused(slot_taken),先于月帽准入零台账副作用", async () => {
  const tmp = tmpDir();
  try {
    fs.mkdirSync(path.join(tmp, "ops"), { recursive: true });
    seedRound(path.join(tmp, "ops"), "2026-12-20-0300-health", { status: "done",
      stages: [{ name: "RETRO", status: "done", attempts: 1, dur_ms: 3, usage: null }, { name: "CLOSE", status: "done", attempts: 1, dur_ms: 0, usage: null }] });
    const ledger = path.join(tmp, "ops", "ledger.md");
    const errChunks = [];
    const stderr = { write: (s) => errChunks.push(String(s)) };
    const r = await runHealthRound({
      roundId: "2026-12-20-0500-health",
      env: { DOCS_ROOT: tmp, LEDGER_FILE: ledger },
      stderr,
    });
    assert.equal(r.status, "refused");
    assert.equal(r.envelope.error.code, "slot_taken");
    assert.match(r.envelope.error.message, /2026-12-20-0300-health/);
    assert.ok(errChunks.join("").includes("[slot-skip] round=2026-12-20-0500-health"));
    assert.ok(!fs.existsSync(ledger), "守卫拒跑不得触达月帽台账(先于 admitRound)");
  } finally { fs.rmSync(tmp, { recursive: true, force: true }); }
});

test("#1633 CLI 接线:runDiscoverRound 同窗整轮 done prior → refused(slot_taken),先于月帽准入零台账副作用", async () => {
  const tmp = tmpDir();
  try {
    fs.mkdirSync(path.join(tmp, "ops"), { recursive: true });
    seedRound(path.join(tmp, "ops"), "2026-12-20-0500-discover", { status: "done" });
    const ledger = path.join(tmp, "ops", "ledger.md");
    const errChunks = [];
    const stderr = { write: (s) => errChunks.push(String(s)) };
    const r = await runDiscoverRound({
      roundId: "2026-12-20-0741-discover",
      env: { DOCS_ROOT: tmp, LEDGER_FILE: ledger },
      stderr,
    });
    assert.equal(r.status, "refused");
    assert.equal(r.code, "slot_taken");
    assert.match(r.message, /2026-12-20-0500-discover/);
    assert.ok(errChunks.join("").includes("[slot-skip] round=2026-12-20-0741-discover"));
    assert.ok(!fs.existsSync(ledger), "守卫拒跑不得触达月帽台账(先于 admitRound)");
  } finally { fs.rmSync(tmp, { recursive: true, force: true }); }
});

test("#1633 CLI 接线:--force 真越过守卫(同窗 done prior + 月帽设 0 → 拒跑码=budget_monthly 非 slot_taken;零模型调用)", async () => {
  const tmp = tmpDir();
  try {
    fs.mkdirSync(path.join(tmp, "ops"), { recursive: true });
    seedRound(path.join(tmp, "ops"), "2026-12-20-0300-health", { status: "done" });
    const ledger = path.join(tmp, "ops", "ledger.md");
    const r = await runHealthRound({
      roundId: "2026-12-20-0500-health",
      env: { DOCS_ROOT: tmp, LEDGER_FILE: ledger, OPS_PIPELINE_MONTHLY_CAP_CNY: "0" }, // 帽 0:越过守卫后第一个准入点即月帽拒跑
      stderr: { write: () => {} },
      force: true,
    });
    assert.equal(r.status, "refused");
    assert.equal(r.envelope.error.code, "budget_monthly", "--force 应越过 slot 守卫、落到月帽拒跑");
    assert.notEqual(r.envelope.error.code, "slot_taken");
  } finally { fs.rmSync(tmp, { recursive: true, force: true }); }
});
