import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawn } from "node:child_process";
// wait-for.test.mjs — 等条件帮手的自测(卡 4 U9 #2055 起建,卡 9 扩成现在这些;帮手只测面使用,不进实现)。
import { waitFor, lockIsHeld, flockPids, holdLock, killMatching, pidsMatching, killOnAbort, procWaitingOnLock } from "./helpers/wait-for.mjs";

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "v2-waitfor-"));
const lock = path.join(tmp, "s.sqlite.lock");
test.after(() => fs.rmSync(tmp, { recursive: true, force: true }));

test("waitFor:条件成立返回值;超时的错误信息点出条件、最后观察值、实等多久", async () => {
  let n = 0;
  assert.equal(await waitFor(() => (++n >= 3 ? n : 0), { stepMs: 5 }), 3);
  const t0 = Date.now();
  await assert.rejects(
    waitFor(() => false, { timeoutMs: 60, stepMs: 5, what: "持锁人拿稳" }),
    (e) => e.code === "ERR_ASSERTION" && /等「持锁人拿稳」超时:60ms 内没等到\(实等 \d+ms,最后一次观察到 false\)/.test(e.message) && Date.now() - t0 >= 55,
  );
});

test("waitFor:条件抛错算「还没成立」,错误信息里留着抛的什么", async () => {
  await assert.rejects(waitFor(() => { throw new Error("库还没建"); }, { timeoutMs: 30, stepMs: 5, what: "在飞行可见" }), /等「在飞行可见」超时:30ms 内没等到\(实等 \d+ms,最后一次观察到 条件抛错:库还没建\)/);
  await assert.rejects(waitFor(() => { throw new Error("库还没建"); }, { timeoutMs: 30, stepMs: 5, what: "在飞行可见" }), /条件抛错:库还没建/);
});

test("lockIsHeld / holdLock:空闲 false → 持锁人拿稳 true → release 后 false;共享持锁人独占探针也看得见", async () => {
  assert.equal(lockIsHeld(lock), false);
  assert.throws(() => lockIsHeld(path.join(tmp, "no-dir", "x.lock")), /flock 探针自己出错/); // 锁文件打不开时抛错,不报「被持」
  const h = await holdLock(lock, { shared: true });
  assert.equal(lockIsHeld(lock), true);
  assert.equal(flockPids(lock).length, 1);
  assert.deepEqual(flockPids(lock, "no-such-token"), []);
  h.release();
  await waitFor(() => !lockIsHeld(lock), { timeoutMs: 1000, what: "release 后锁空闲" });
  await waitFor(() => flockPids(lock).length === 0, { timeoutMs: 1000, what: "持锁人进程组已清" });
});

test("holdLock:锁已被别人持(或 flock 自己出错)→ 第二个持锁人在帽内红,消息点出条件", async () => {
  const h = await holdLock(lock);
  try {
    const t0 = Date.now();
    await assert.rejects(holdLock(lock, { timeoutMs: 80 }), (e) => /等「持锁人拿稳」超时:80ms 内没等到\(实等 \d+ms,最后一次观察到 条件抛错:持锁人已经退了\(退出码 1,信号 null\)/.test(e.message) && Date.now() - t0 >= 75);
    assert.equal(lockIsHeld(lock), true, "红过之后原持锁人还持着(没被误杀)");
  } finally { h.release(); }
  await assert.rejects(holdLock(path.join(tmp, "no-dir", "x.lock"), { timeoutMs: 50 }), (e) => /等「持锁人拿稳」超时:50ms.*持锁人已经退了\(退出码 66,信号 null\)/.test(e.message));
});

test("flockPids:带 token 时只认 argv 含 token 的等锁进程(持锁人不算)", async () => {
  const h = await holdLock(lock);
  const token = path.join(tmp, "stub-engine.mjs");
  fs.writeFileSync(token, "");
  const waiter = spawn("flock", ["-E", "16", "-w", "10", lock, process.execPath, token], { stdio: "ignore" });
  try {
    const pid = await waitFor(() => flockPids(lock, token)[0], { timeoutMs: 2000, what: "薄壳已在等锁" });
    assert.ok(Number.isInteger(pid));
    assert.equal(flockPids(lock, token).length, 1);
  } finally { waiter.kill("SIGKILL"); h.release(); }
});

test("killMatching:按 token 杀整棵树,argv 不带路径的 sleep 孙子也收;树里的锁随之释放", async (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "v2-waitfor-tree-"));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const lock = path.join(dir, "s.sqlite.lock");
  const top = spawn(process.execPath, ["-e", 'import { spawn } from "node:child_process"; const c = spawn("flock", [process.argv[1], "sleep", "60"], { stdio: "inherit" }); c.on("exit", () => process.exit(0));', lock], { detached: true, stdio: "ignore" });
  top.unref();
  await waitFor(() => lockIsHeld(lock), { what: "树里的 flock 拿到锁" });
  const before = pidsMatching(dir);
  const n = killMatching(dir);
  await waitFor(() => !lockIsHeld(lock), { what: "树被杀后锁释放" });
  assert.ok(before.length >= 3, `树里应有 node -e、flock、sleep 三个进程(实得 ${before.length})`);
  assert.equal(n, before.length);
  assert.equal(pidsMatching(dir).length, 0, "杀完不该有残留");
});

test("killOnAbort:测试超时中止时把树杀掉(t.signal 真中止一次)", { timeout: 1500 }, async (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "v2-waitfor-abort-"));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const lock = path.join(dir, "s.sqlite.lock");
  const top = spawn(process.execPath, ["-e", 'import { spawn } from "node:child_process"; const c = spawn("flock", [process.argv[1], "sleep", "60"], { stdio: "inherit" }); c.on("exit", () => process.exit(0));', lock], { detached: true, stdio: "ignore" });
  top.unref();
  killOnAbort(t, dir);
  await waitFor(() => lockIsHeld(lock), { what: "树里的 flock 拿到锁", timeoutMs: 1000 });
  // 人为触发中止,看监听器真的把树收掉(真超时路径见设计件附录 A 的 E3,不在仓里)
  const ac = new AbortController();
  killOnAbort({ signal: ac.signal }, dir);
  ac.abort();
  await waitFor(() => pidsMatching(dir).length === 0, { what: "中止后树被杀干净", timeoutMs: 1000 });
  assert.equal(lockIsHeld(lock), false, "锁随之释放");
});

test("waitFor:detail 只在超时那一刻取,拼在消息尾巴", async () => {
  const seen = [];
  await assert.rejects(
    () => waitFor(() => seen.some((s) => s === "sleeping"), { timeoutMs: 40, stepMs: 5, what: "任务进入退避在飞", detail: () => `seen=${JSON.stringify(seen)}` }),
    (e) => /等「任务进入退避在飞」超时:40ms 内没等到\(实等 \d+ms,最后一次观察到 false;seen=\[\]\)/.test(e.message),
  );
});

test("killMatching / killOnAbort:token 不是 os.tmpdir() 下的临时目录就拒绝,一个进程都不杀", () => {
  const me = process.pid;
  for (const bad of ["node", "/home/x/somewhere", path.join(os.tmpdir(), "no-such-dir-card9")]) {
    assert.throws(() => killMatching(bad), /token 必须是 os\.tmpdir\(\) 下/);
    assert.throws(() => killOnAbort({ signal: new AbortController().signal }, bad), /token 必须是 os\.tmpdir\(\) 下/);
  }
  assert.equal(process.kill(me, 0), true); // 自己还活着
});

test("killOnAbort:测试正常通过并删了临时目录后,测试进程照常退出(收尾后的那次中止不许抛)", { timeout: 10_000 }, async (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "v2-waitfor-koa-"));
  killOnAbort(t, dir);
  let holder = null;
  try {
    holder = await holdLock(path.join(dir, "x.lock"), { holdForS: 30, timeoutMs: 8000 });
  } finally {
    if (holder) holder.release();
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
    holder = spawn("flock", [lock, "sleep", "30"], { stdio: "ignore" }); // ignore:不带 stdio 管道,组杀后不留 sleep 30 孤儿占着管道(评 2064-r2 F1)
    await waitFor(() => lockIsHeld(lock), { what: "持锁人拿稳", timeoutMs: 5000 });
    // 负断言不依赖本进程是不是组长:先断不收窄时扫得到持锁人(pgrp 语义正确的基线)。
    assert.equal(procWaitingOnLock(lock), true, "不收窄时持锁人 argv 同含 flock+锁路径,扫得到");
    // waiter detached 自成组(pgrp = waiter.pid),flock -w 上真等锁。
    waiter = spawn("flock", ["-w", "20", lock, "true"], { detached: true });
    await waitFor(() => procWaitingOnLock(lock, { pgrp: waiter.pid }), { what: "独立组里的等锁者卡上 flock", timeoutMs: 5000 });
    // 组杀 waiter 后 pgrp 收窄断言转假:证明收窄真的只认该组,不是恒真。
    process.kill(-waiter.pid, "SIGKILL");
    await waitFor(() => procWaitingOnLock(lock, { pgrp: waiter.pid }) === false, { what: "waiter 组被杀后收窄断言转假", timeoutMs: 5000 });
  } finally {
    for (const p of [holder, waiter]) {
      if (p) { try { process.kill(-p.pid, "SIGKILL"); } catch { try { p.kill("SIGKILL"); } catch { /* 已死 */ } } }
    }
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
