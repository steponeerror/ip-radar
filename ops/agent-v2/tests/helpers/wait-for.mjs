// 测试专用等待助手(卡 9;在卡 4 U9 #2055 起建的第一版上扩成七个导出,加上 U9 留下的 procWaitingOnLock 共八个。只用 node: 内置模块——Q15 同一口径:
// npm 的 p-wait-for / wait-on 只给 waitFor 本身,不给锁探针和整树杀,为几十行加依赖不值)。
// 把「睡固定毫秒等某事发生」换成「轮询到条件成立」;超时时报出等的是什么、最后看到什么、等了多久。
// 只 import node: 内置;不进产品代码。
// 消费方(现况):db-lock.test.mjs、round-id-after-lock.test.mjs、breaker 相关自测与本文件自测;rounds / health-e2e 由卡 9 U4 接入。
import { AssertionError } from "node:assert";
import { spawn, spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { setTimeout as sleepMs } from "node:timers/promises";

const LOCK_HELD_EXIT = 73; // flock -E 专用码:只可能是「锁被别人持」(沿用卡 4 U9 写的 73);flock 自己出错是别的码(如目录不存在 = 66)

/** 轮询 cond 直到它返回非空值并返回该值;超时抛 AssertionError,消息带 what、最后一次观察值、实等毫秒;detail() 在超时那一刻补一段诊断。 */
export async function waitFor(cond, { timeoutMs = 10_000, stepMs = 10, what = "条件", detail } = {}) {
  const t0 = Date.now();
  let last = undefined;
  for (;;) {
    try { const v = await cond(); if (v) return v; last = v; } catch (e) { last = `条件抛错:${e?.message ?? e}`; }
    const elapsed = Date.now() - t0;
    if (elapsed >= timeoutMs) {
      const extra = detail ? `;${detail()}` : ""; // detail:超时那一刻再取一份诊断(如 seen 数组全文),不进每次轮询
      throw new AssertionError({ message: `等「${what}」超时:${timeoutMs}ms 内没等到(实等 ${elapsed}ms,最后一次观察到 ${String(last)}${extra})` });
    }
    await sleepMs(stepMs);
  }
}

/** 锁是否被人持着:flock -n 独占试探。空闲 = false;被持(对方独占或共享)= true;别的退出码 = flock 自己出问题,直接抛。
 *  注意:探针在锁空闲时会真拿一下锁再放,不是纯读——别在等锁窗内并发调(与被测进程的 flock -n 撞上会假「被持」;卡 4 U9 评审留下的提醒)。 */
export function lockIsHeld(lockPath) {
  const r = spawnSync("flock", ["-n", "-E", String(LOCK_HELD_EXIT), lockPath, "true"], { stdio: "ignore" });
  if (r.error) throw r.error;
  if (r.status === 0) return false;
  if (r.status === LOCK_HELD_EXIT) return true;
  throw new Error(`flock 探针自己出错(lock=${lockPath},退出码=${r.status},signal=${r.signal})`);
}

/** 正拿着或正等在这把锁上的 flock 进程号;给了 token 时只认 argv 里含 token 的(用来把薄壳拉起的等锁进程和测试自己的持锁人分开)。 */
export function flockPids(lockPath, token) {
  const pids = [];
  for (const n of fs.readdirSync("/proc")) {
    if (!/^\d+$/.test(n)) continue;
    let argv;
    try { argv = fs.readFileSync(`/proc/${n}/cmdline`, "utf8").split("\0"); } catch { continue; }
    if (path.basename(argv[0] ?? "") !== "flock" || !argv.includes(lockPath)) continue;
    if (token !== undefined && !argv.some((a) => a.includes(token))) continue;
    pids.push(Number(n));
  }
  return pids;
}

/** 某进程有没有子进程:flock 是先拿锁、后拉起它的命令,所以「它有了 sleep 子进程」= 「锁已在它手里」;拿不到锁(-n)它自己就退了,永远不会有子进程。 */
function hasChild(pid) {
  const want = `PPid:\t${pid}\n`;
  for (const n of fs.readdirSync("/proc")) {
    if (!/^\d+$/.test(n) || Number(n) === pid) continue;
    try { if (fs.readFileSync(`/proc/${n}/status`, "utf8").includes(want)) return true; } catch { /* 进程刚没了 */ }
  }
  return false;
}

/**
 * 起一个裸 flock 持锁人(对方独占;shared = true 拿共享锁),等到锁真的被它拿住才返回。
 * 返回 { child, release };release 对整个进程组 SIGKILL:flock 和它的 sleep 一起死,锁立刻放,
 * 也不留握着管道写端的孤儿进程(只杀 flock 的话 sleep 会过继着锁不放,父进程还会被它的管道拖住)。
 * 拿稳的信号是「它拉起了 sleep」,全程不去探锁:探针会在持锁人自己 flock(2) 之前的一瞬间抢到锁,把 -n 的持锁人挤掉。
 */
export async function holdLock(lockPath, { shared = false, holdForS = 60, timeoutMs = 10_000 } = {}) {
  // -n:拿不到就立刻退(排在别人后面等,不是持锁人该干的事)
  const child = spawn("flock", ["-n", ...(shared ? ["-s"] : []), lockPath, "sleep", String(holdForS)], { stdio: "ignore", detached: true });
  child.unref(); // 忘了 release 也别拖住测试进程:它自带 sleep 自燃
  const release = () => {
    if (child.exitCode !== null) return; // 自然退出 = sleep 已先退、组里没有孤儿;pid 可能已被回收复用,别对旧 pgid 发信号
    try { process.kill(-child.pid, "SIGKILL"); } catch { /* 已退 */ }
  };
  const mine = () => {
    if (child.exitCode !== null || child.signalCode !== null) {
      throw new Error(`持锁人已经退了(退出码 ${child.exitCode},信号 ${child.signalCode});flock -n 撞上别人持锁时退出码是 1,锁的目录不存在是 66`);
    }
    return hasChild(child.pid);
  };
  try { await waitFor(mine, { timeoutMs, what: "持锁人拿稳" }); } catch (e) { release(); throw e; }
  return { child, release };
}

/** 命令行里带 token 的进程及其全部后代的进程号。token 要用本测试独一份的临时目录绝对路径:引擎、flock 的 argv 里都带着它;sleep 这类 argv 不带路径的后代按 PPid 追。 */
export function pidsMatching(token) {
  const ppid = new Map(); // pid → 父 pid
  const roots = [];
  for (const n of fs.readdirSync("/proc")) {
    if (!/^\d+$/.test(n)) continue;
    let argv, status;
    try { argv = fs.readFileSync(`/proc/${n}/cmdline`, "utf8"); status = fs.readFileSync(`/proc/${n}/status`, "utf8"); } catch { continue; }
    const pp = /^PPid:\s+(\d+)/m.exec(status);
    if (pp) ppid.set(Number(n), Number(pp[1]));
    if (argv.split("\0").some((a) => a.includes(token))) roots.push(Number(n));
  }
  const out = new Set(roots);
  for (let grew = true; grew; ) { grew = false; for (const [c, p] of ppid) if (out.has(p) && !out.has(c)) { out.add(c); grew = true; } } // 一路追到孙辈及以下
  return [...out].filter((pid) => pid !== process.pid);
}

/** 杀进程前的防呆:token 只许是本测试独一份的临时目录(os.tmpdir() 下的绝对路径)。词太宽(如 "node")会误杀别的进程。 */
function assertTmpDirToken(token) {
  let ok = false;
  try { ok = path.isAbsolute(token) && token.startsWith(os.tmpdir() + path.sep) && fs.statSync(token).isDirectory(); } catch { ok = false; }
  if (!ok) throw new Error(`killMatching / killOnAbort 的 token 必须是 os.tmpdir() 下本测试独一份的临时目录绝对路径;实得 ${token}`);
}

/** SIGKILL 掉命令行里带 token 的整棵进程树(含 flock、引擎、孤儿 sleep),返回杀到的进程数。token 同 pidsMatching。 */
export function killMatching(token) {
  assertTmpDirToken(token);
  const pids = pidsMatching(token);
  for (const pid of pids) { try { process.kill(pid, "SIGKILL"); } catch { /* 已退 */ } }
  return pids.length;
}

/** 测试超时(node:test 的 t.signal 中止)时把带 token 的进程树杀干净;不杀的话 runner 会陪孤儿进程等到它自己退。 */
export function killOnAbort(t, token) {
  assertTmpDirToken(token);
  // 测试正常通过、收尾之后 node:test 也会把 t.signal 中止一次(2026-12-27 实测)。那时临时目录多半
  // 已经删了,killMatching 会因为「token 不是存在的目录」抛错;这个回调跑在测试之外,抛出去就是
  // 「A resource generated asynchronous activity after the test ended」,整个测试文件判红。
  // 真超时的那次目录还在,杀得到;收尾后的那次没有要杀的,吞掉。
  t.signal.addEventListener("abort", () => {
    try { killMatching(token); } catch { /* 测试已收尾、临时目录已删:没有要杀的 */ }
  });
}

// /proc/<pid>/stat 的进程组号:最后一个 ")" 之后第 3 个字段(comm 可含 ")",Linux proc(5))。
function pgrpOf(pid) {
  try {
    const stat = fs.readFileSync(`/proc/${pid}/stat`, "utf8");
    return Number(stat.slice(stat.lastIndexOf(")") + 2).split(" ")[2]);
  } catch { return null; }
}

// 有进程卡在这个锁文件的 flock 上:扫 /proc/*/cmdline,同形探法见 flockPids
// (锁文件路径只在 flock 进程的 argv 里;cmdline 项以 \0 分隔,整串 includes 即可)。
// opts.pgrp 收窄:只认该进程组里的进程——薄壳 detached 自成组,它拉起的 flock 同组;
// 测试进程自己组里的持锁人(`flock <锁> sleep 3`)argv 同样含 flock+锁路径,不收窄会把
// 等待满足在持锁人身上,退化成 0ms(评审 2064 Finding 1)。
// 卡 4 U9(#2055)留下的;最后一个调用方是 round-id-after-lock.test.mjs 的 ④,卡 9 U2 换掉它时一起删。
export function procWaitingOnLock(lockPath, { pgrp = null } = {}) {
  return fs.readdirSync("/proc").some((n) => /^\d+$/.test(n) && (() => {
    try {
      if (pgrp != null && pgrpOf(n) !== pgrp) return false;
      const cmd = fs.readFileSync(`/proc/${n}/cmdline`, "utf8");
      return cmd.includes("flock") && cmd.includes(lockPath);
    } catch { return false; }
  })());
}
