// wait-for.mjs — 测试助手:等条件不等时长(卡 4 U9 #2055;Q15 裁决=只用 node: 内置模块,
// npm 的 p-wait-for / wait-on 只给 waitFor 本身、不给锁探针,为一个 10 行函数加依赖不值)。
// 只测面使用,不进实现。
import fs from "node:fs";
import { spawnSync } from "node:child_process";
import { AssertionError } from "node:assert/strict";

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// 循环调 fn(同步或回 Promise),真了返回;超时抛 AssertionError(消息含 what 与实际等了多久)。
export async function waitFor(fn, { timeoutMs = 10000, stepMs = 10, what = "条件" } = {}) {
  const t0 = Date.now();
  for (;;) {
    if (await fn()) return;
    const waitedMs = Date.now() - t0;
    if (waitedMs >= timeoutMs) {
      throw new AssertionError({ message: `等待超时:等了 ${waitedMs}ms(帽 ${timeoutMs}ms)仍未等到 —— ${what}` });
    }
    await sleep(stepMs);
  }
}

// 锁文件被别人占着:flock -n -E 73 把「被持」定在退出码 73(产品 db-lock 同形探法)。
// status===73 = 被持;status===0 = 空闲;status===null(flock 缺席)或其他码(锁文件打不开等)
// 抛错点名探针失败,不把故障报成「被持」。注意:探针在锁空闲时会真拿一下锁再放,不是纯读——
// 别在等锁窗内并发调(与被测进程的 flock -n 撞上会假「被持」)。
export function lockIsHeld(lockPath) {
  const r = spawnSync("flock", ["-n", "-E", "73", lockPath, "true"]);
  const { status } = r;
  if (status === 73) return true;
  if (status === 0) return false;
  const detail = `退出码 ${status === null ? "null(flock 未起?)" : status}` +
    (r.error?.code ? `,error.code=${r.error.code}` : "") +
    (r.stderr?.toString().trim() ? `,stderr=${r.stderr.toString().trim()}` : "");
  throw new Error(`lockIsHeld 探针失败:flock ${lockPath} ${detail}`);
}

// /proc/<pid>/stat 的进程组号:最后一个 ")" 之后第 3 个字段(comm 可含 ")",Linux proc(5))。
function pgrpOf(pid) {
  try {
    const stat = fs.readFileSync(`/proc/${pid}/stat`, "utf8");
    return Number(stat.slice(stat.lastIndexOf(")") + 2).split(" ")[2]);
  } catch { return null; }
}

// 有进程卡在这个锁文件的 flock 上:扫 /proc/*/cmdline,同形探法见 db-lock.test.mjs ⑤
// (锁文件路径只在 flock 进程的 argv 里;cmdline 项以 \0 分隔,整串 includes 即可)。
// opts.pgrp 收窄:只认该进程组里的进程——薄壳 detached 自成组,它拉起的 flock 同组;
// 测试进程自己组里的持锁人(`flock <锁> sleep 3`)argv 同样含 flock+锁路径,不收窄会把
// 等待满足在持锁人身上,退化成 0ms(评审 2064 Finding 1)。
export function procWaitingOnLock(lockPath, { pgrp = null } = {}) {
  return fs.readdirSync("/proc").some((n) => /^\d+$/.test(n) && (() => {
    try {
      if (pgrp != null && pgrpOf(n) !== pgrp) return false;
      const cmd = fs.readFileSync(`/proc/${n}/cmdline`, "utf8");
      return cmd.includes("flock") && cmd.includes(lockPath);
    } catch { return false; }
  })());
}
