// wait-for.test.mjs — 等条件帮手的自测(U9 #2055;帮手只测面使用,不进实现)。
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawn } from "node:child_process";
import { waitFor, lockIsHeld } from "./helpers/wait-for.mjs";

test("waitFor:条件成立即返回(不等满帽)", async () => {
  let n = 0;
  await waitFor(() => ++n >= 3, { timeoutMs: 2000, what: "计数到 3" });
  assert.equal(n, 3);
});

test("waitFor:超时抛 AssertionError,消息含 what 与实际等了多久", async () => {
  const t0 = Date.now();
  await assert.rejects(
    () => waitFor(() => false, { timeoutMs: 60, stepMs: 10, what: "永不成立的条件" }),
    (e) => e instanceof assert.AssertionError && e.message.includes("永不成立的条件") && e.message.includes("ms"),
  );
  const waited = Date.now() - t0;
  assert.ok(waited >= 60 && waited < 5000, `应在帽附近超时(实耗 ${waited}ms)`);
});

test("lockIsHeld:自己用 flock 占住时为真,进程死后为假", async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "v2-waitfor-"));
  const lock = path.join(dir, "s.lock");
  try {
    assert.equal(lockIsHeld(lock), false, "无人持锁=假");
    // flock(1) 对带命令的形会 fork(exec 在子进程,锁随 fd 过继)——只杀父进程锁还在,
    // 必须 detached 自成进程组后整组杀(db-lock.test.mjs killTree 同判例)。
    const holder = spawn("flock", [lock, "sleep", "30"], { detached: true });
    await waitFor(() => lockIsHeld(lock), { what: "持锁人拿稳", timeoutMs: 5000 });
    assert.equal(lockIsHeld(lock), true);
    try { process.kill(-holder.pid, "SIGKILL"); } catch { /* 组已死 */ }
    await waitFor(() => !lockIsHeld(lock), { what: "锁随进程死释放", timeoutMs: 5000 });
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});
