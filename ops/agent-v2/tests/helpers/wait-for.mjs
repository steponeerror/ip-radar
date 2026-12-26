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

// 锁文件被别人占着:flock -n 独占拿不到 = 被持(锁文件 flock O_CREAT 自建,同 db-lock 语义)。
export function lockIsHeld(lockPath) {
  return spawnSync("flock", ["-n", lockPath, "true"]).status !== 0;
}

// 有进程卡在这个锁文件的 flock 上:扫 /proc/*/cmdline,同形探法见 db-lock.test.mjs ⑤
// (锁文件路径只在 flock 进程的 argv 里;cmdline 项以 \0 分隔,整串 includes 即可)。
export function procWaitingOnLock(lockPath) {
  return fs.readdirSync("/proc").some((n) => /^\d+$/.test(n) && (() => {
    try {
      const cmd = fs.readFileSync(`/proc/${n}/cmdline`, "utf8");
      return cmd.includes("flock") && cmd.includes(lockPath);
    } catch { return false; }
  })());
}
