// wait-for.test.mjs — 等条件帮手的自测(U9 #2055;帮手只测面使用,不进实现)。
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawn } from "node:child_process";
import { waitFor, lockIsHeld, procWaitingOnLock } from "./helpers/wait-for.mjs";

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
  let holder = null;
  try {
    assert.equal(lockIsHeld(lock), false, "无人持锁=假");
    // flock(1) 对带命令的形会 fork(exec 在子进程,锁随 fd 过继)——只杀父进程锁还在,
    // 必须 detached 自成进程组后整组杀(round-id-after-lock.test.mjs killTree 同判例)。
    holder = spawn("flock", [lock, "sleep", "30"], { detached: true });
    await waitFor(() => lockIsHeld(lock), { what: "持锁人拿稳", timeoutMs: 5000 });
    assert.equal(lockIsHeld(lock), true);
    try { process.kill(-holder.pid, "SIGKILL"); } catch { /* 组已死 */ }
    await waitFor(() => !lockIsHeld(lock), { what: "锁随进程死释放", timeoutMs: 5000 });
  } finally {
    // 失败路径(上面任一 waitFor 超时抛出)也把持锁组收走,不留 flock … sleep 30 给 runner 等。
    if (holder) { try { process.kill(-holder.pid, "SIGKILL"); } catch { /* 组已死 */ } }
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("procWaitingOnLock:同组持锁人不算等锁者,独立组里的真等锁者才为真", async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "v2-waitfor-"));
  const lock = path.join(dir, "p.lock");
  let holder = null;
  let waiter = null;
  try {
    // 持锁人不 detached,与测试进程同组:argv 同样含 flock+锁路径,但不是「在等锁」——
    // 带 pgrp 收窄时它不算(收窄让 round-id ④ 的等待只在薄壳真拉起 flock 后成立)。
    holder = spawn("flock", [lock, "sleep", "30"]);
    await waitFor(() => lockIsHeld(lock), { what: "持锁人拿稳", timeoutMs: 5000 });
    assert.equal(procWaitingOnLock(lock, { pgrp: process.pid }), false, "持锁人在本进程组,不是等锁者");
    // waiter detached 自成组(pgrp = waiter.pid),flock -w 上真等锁。
    waiter = spawn("flock", ["-w", "20", lock, "true"], { detached: true });
    await waitFor(() => procWaitingOnLock(lock, { pgrp: waiter.pid }), { what: "独立组里的等锁者卡上 flock", timeoutMs: 5000 });
  } finally {
    for (const p of [holder, waiter]) {
      if (p) { try { process.kill(-p.pid, "SIGKILL"); } catch { try { p.kill("SIGKILL"); } catch { /* 已死 */ } } }
    }
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
