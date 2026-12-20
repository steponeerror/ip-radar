// round-slot-guard.test.mjs — 同槽重复轮准入守卫契约面(ops/agent-v2/tasks/round-slot-guard.mjs,#1633)。
// 钉四律:①同 UTC 日同型、prior 已完成(done)→ skip 且 reason 带 prior id(#1633 票面
// 「第二次触发被跳过且留痕」);②同槽 prior 在飞(骨架/claim 在、无终态)→ skip;
// ③failed/aborted 补跑放行 + --force 显式补跑放行 + 同 roundId 幂等重入不拦(#1633 票面
// 「手动补跑路径保留」);④不同 UTC 日 / 不同轮型零影响(#1633 票面「不同时间段不受影响」)。
// CLI 接线面:runHealthRound/runDiscoverRound 的 slot_taken refused 早退(先于月帽准入与
// harness 开启)各钉一条(程序面直调,opts.env 注 tmp 根)。
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { slotOf, slotTaken } from "../tasks/round-slot-guard.mjs";
import { runHealthRound } from "../run-health-cli.mjs";

const tmpDir = () => fs.mkdtempSync(path.join(os.tmpdir(), "v2-slot-guard-"));

// 造一个 prior 轮目录:seed={claim:bool, status:string|null}
function seedRound(root, roundId, { claim = false, status = null } = {}) {
  const dir = path.join(root, "rounds", roundId);
  fs.mkdirSync(dir, { recursive: true });
  if (claim) fs.writeFileSync(path.join(dir, ".v2-claim.json"), JSON.stringify({ token: "t", taskId: 1 }));
  if (status) fs.writeFileSync(path.join(dir, "state.json"), JSON.stringify({ round_id: roundId, status, stages: ["SCAN"] }));
  return dir;
}

test("#1633 slotOf:槽=UTC 日+轮型;-rN 后缀同槽", () => {
  assert.deepEqual(slotOf("2026-12-20-0430-health"), { date: "2026-12-20", type: "health" });
  assert.deepEqual(slotOf("2026-12-20-0741-discover-r2"), { date: "2026-12-20", type: "discover" });
  assert.equal(slotOf("garbage"), null);
  assert.equal(slotOf(undefined), null);
});

test("#1633 同日同型 prior 已完成 → skip 且 reason 留痕 prior id(第二次触发被跳过)", () => {
  const tmp = tmpDir();
  try {
    seedRound(tmp, "2026-12-20-0430-health", { status: "done" });
    const r = slotTaken({ roundId: "2026-12-20-1245-health", opsRoot: tmp, stderr: fs.createWriteStream(os.devNull) });
    assert.equal(r.skip, true);
    assert.equal(r.prior, "2026-12-20-0430-health");
    assert.match(r.reason, /slot_taken:2026-12-20-0430-health/);
    assert.match(r.reason, /已完成/);
  } finally { fs.rmSync(tmp, { recursive: true, force: true }); }
});

test("#1633 同槽 prior 在飞(claim 在/骨架无终态)→ skip(进行中)", () => {
  const tmp = tmpDir();
  try {
    seedRound(tmp, "2026-12-20-0430-health", { claim: true });
    let r = slotTaken({ roundId: "2026-12-20-0500-health", opsRoot: tmp, stderr: fs.createWriteStream(os.devNull) });
    assert.equal(r.skip, true);
    assert.match(r.reason, /进行中/);
    seedRound(tmp, "2026-12-20-0330-discover", { status: "running" }); // running 镜像=在飞
    r = slotTaken({ roundId: "2026-12-20-0741-discover", opsRoot: tmp, stderr: fs.createWriteStream(os.devNull) });
    assert.equal(r.skip, true);
    assert.match(r.reason, /进行中/);
  } finally { fs.rmSync(tmp, { recursive: true, force: true }); }
});

test("#1633 failed/aborted prior 放行(补偿补跑刚需);同槽另有余 done prior 仍拦", () => {
  const tmp = tmpDir();
  try {
    seedRound(tmp, "2026-12-20-0430-health", { status: "failed" });
    let r = slotTaken({ roundId: "2026-12-20-0500-health", opsRoot: tmp, stderr: fs.createWriteStream(os.devNull) });
    assert.equal(r.skip, false); // 失败补跑放行
    seedRound(tmp, "2026-12-20-0600-health", { status: "aborted" });
    r = slotTaken({ roundId: "2026-12-20-0700-health", opsRoot: tmp, stderr: fs.createWriteStream(os.devNull) });
    assert.equal(r.skip, false);
    seedRound(tmp, "2026-12-20-0800-health", { status: "done" });
    r = slotTaken({ roundId: "2026-12-20-0900-health", opsRoot: tmp, stderr: fs.createWriteStream(os.devNull) });
    assert.equal(r.skip, true); // 槽内任一 done 即拦
  } finally { fs.rmSync(tmp, { recursive: true, force: true }); }
});

test("#1633 --force 显式补跑放行;同 roundId 幂等重入不拦", () => {
  const tmp = tmpDir();
  try {
    seedRound(tmp, "2026-12-20-0430-health", { status: "done" });
    const devnull = fs.createWriteStream(os.devNull);
    let r = slotTaken({ roundId: "2026-12-20-1245-health", opsRoot: tmp, force: true, stderr: devnull });
    assert.equal(r.skip, false);
    assert.equal(r.forced, true);
    r = slotTaken({ roundId: "2026-12-20-0430-health", opsRoot: tmp, stderr: devnull }); // 同 id=续跑/重放
    assert.equal(r.skip, false);
  } finally { fs.rmSync(tmp, { recursive: true, force: true }); }
});

test("#1633 不同 UTC 日 / 不同轮型不受影响;rounds 目录缺席=首轮放行;读败留痕放行", () => {
  const tmp = tmpDir();
  const devnull = fs.createWriteStream(os.devNull);
  try {
    seedRound(tmp, "2026-12-19-0430-health", { status: "done" }); // 昨日 done
    seedRound(tmp, "2026-12-20-0430-discover", { status: "done" }); // 同日异型 done
    let r = slotTaken({ roundId: "2026-12-20-1245-health", opsRoot: tmp, stderr: devnull });
    assert.equal(r.skip, false);
    fs.writeFileSync(path.join(tmp, "rounds", "corrupt-health"), "", { flag: "ax" }); // 目录残件非轮名(slotOf=null)
    r = slotTaken({ roundId: "2026-12-20-1300-health", opsRoot: tmp, stderr: devnull });
    assert.equal(r.skip, false);
    fs.rmSync(path.join(tmp, "rounds"), { recursive: true, force: true });
    fs.mkdirSync(path.join(tmp, "rounds"), { recursive: true });
    fs.writeFileSync(path.join(tmp, "rounds", "2026-12-20-0430-health"), "not a dir"); // readdir 正常,逐轮读败=在飞残件宁少算拦(判据见模块头注)
    r = slotTaken({ roundId: "2026-12-20-1245-health", opsRoot: tmp, stderr: devnull });
    assert.equal(r.skip, true);
    fs.rmSync(path.join(tmp, "rounds"), { recursive: true, force: true }); // 目录整体缺席=首轮
    fs.mkdirSync(path.join(tmp, "rounds"), { recursive: true });
    r = slotTaken({ roundId: "2026-12-20-1245-health", opsRoot: tmp, stderr: devnull });
    assert.equal(r.skip, false);
  } finally { fs.rmSync(tmp, { recursive: true, force: true }); }
});

test("#1633 CLI 接线:runHealthRound 同槽 done prior → refused(slot_taken),先于月帽准入零台账副作用", async () => {
  const tmp = tmpDir();
  try {
    // 守卫扫描根 = opsRootOf(env) = DOCS_ROOT/ops(与 round-id.mjs 同推导链)
    fs.mkdirSync(path.join(tmp, "ops"), { recursive: true });
    seedRound(path.join(tmp, "ops"), "2026-12-20-0430-health", { status: "done" });
    const ledger = path.join(tmp, "ops", "ledger.md");
    const errChunks = [];
    const stderr = { write: (s) => errChunks.push(String(s)) };
    const r = await runHealthRound({
      roundId: "2026-12-20-1245-health",
      env: { DOCS_ROOT: tmp, LEDGER_FILE: ledger },
      stderr,
    });
    assert.equal(r.status, "refused");
    assert.equal(r.envelope.error.code, "slot_taken");
    assert.match(r.envelope.error.message, /2026-12-20-0430-health/);
    assert.ok(errChunks.join("").includes("[slot-skip] round=2026-12-20-1245-health"));
    assert.ok(!fs.existsSync(ledger), "守卫拒跑不得触达月帽台账(先于 admitRound)");
  } finally { fs.rmSync(tmp, { recursive: true, force: true }); }
});

test("#1633 CLI 接线:--force 越过守卫(守卫不再早退;用非法 fromPhase 快速失败,不真起轮)", async () => {
  const tmp = tmpDir();
  try {
    fs.mkdirSync(path.join(tmp, "ops"), { recursive: true });
    seedRound(path.join(tmp, "ops"), "2026-12-20-0430-health", { status: "done" });
    const stderr = { write: () => {} };
    await assert.rejects(
      runHealthRound({
        roundId: "2026-12-20-1245-health",
        env: { DOCS_ROOT: tmp, LEDGER_FILE: path.join(tmp, "ops", "ledger.md") },
        stderr,
        force: true,
        fromPhase: "BOGUS", // 守卫放行后第一个校验点=usage 错;不真起轮零模型调用
      }),
      (e) => e?.usage === true,
    );
  } finally { fs.rmSync(tmp, { recursive: true, force: true }); }
});
