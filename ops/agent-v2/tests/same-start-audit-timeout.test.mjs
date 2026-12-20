// same-start-audit-timeout.test.mjs — #1330:SAME_START_AUDIT 子进程超时/spawn 败的信封分话与 stderr 落盘钉子。
// 事实口径(按评审 P1-1 更正,主会话裁定):发生于 2026-12-17 19:30 UTC 的健康轮是生产首次真跑该审计
// (docs 仓 docs/reports/2026-12-18-1318-otx-preflight facts-events-freshness.md C 节),子进程
// 吃满旧 30 分钟缺省帽才被 execFile SIGTERM 杀掉,落件 rc=-1、reason 冒号后为空——execFile 到帽
// 杀进程时 e.code 不是数字、e.stderr 是空串(`??` 不回退到 e.message)。历轮该相位 1–81 毫秒是
// 开关未开时 skip 路径的读数,不是审计耗时;开启路径量级约 20 分钟(docs 仓
// docs/reports/2026-12-15-744-scan work-log-1127.md,#479 乙二手引用)。帽值与审计放置位置由
// 所有者在工单 1333 裁,本工单只做诊断改善。本文件钉六面:
// ①帽旋钮缺省 30 分钟不变(env OPS_SAME_START_AUDIT_TIMEOUT_MS 可调);
// ②子进程不退出 → 到帽被杀、ok:false、code=same_start_audit_timeout、reason 明写
//   「子进程超时被杀」且 stderr 尾部落进信封(步侧把信封原样落 08b 工件 = stderr 落盘);
// ③stderr 为空时 reason 回退到 e.message,不再冒号后空串;
// ④stderr 取尾 200 字(折叠空白),长噪声在前、报错标记在尾时标记必在 reason 里;
// ⑤非到帽的信号死(如 SIGKILL)不冒充超时,reason 不含「超时被杀」。
// ⑥输出超 maxBuffer 被杀(killed 但非到帽,探针实测 code=ERR_CHILD_PROCESS_STDIO_MAXBUFFER)
//   不冒充超时,reason 明写 maxBuffer、不含「超时被杀」(二审 P2-2)。
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { sameStartAuditCli } from "../../pipeline-core/tools/measurement.mjs";
import { B } from "../../pipeline-core/tools/shared.mjs";

// 挂死替身:先(可选)往 stderr 打字,再显式 exec sleep 60——exec 替换 sh 本进程,SIGTERM
// 直达 sleep,不留孤儿;nice → 本脚本 → exec sleep 同进程链,execFile 超时 SIGTERM 一次即死。
const hangPy = ({ stderr = false, noise = "", killSelf = false } = {}, cleanupDirs) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "same-start-audit-hang-"));
  cleanupDirs.push(dir);
  const p = path.join(dir, "hang.sh");
  const lines = [];
  if (stderr && noise) lines.push(`echo ${JSON.stringify(noise)} >&2`);
  if (stderr && !noise) lines.push("echo boom-stderr >&2");
  if (killSelf === true) lines.push("kill -9 $$");
  // #1542:抖动源是 2 秒墙钟——桩每次固定灌 34,000,000 字节,对 33,554,432 字节的上限
  // 只有 1.3% 余量,负载高时灌不完就被墙钟先杀。timeoutMs 放 10 秒(该用例只断 reason
  // 文案不断耗时);桩改灌 64 MiB 只是防上限日后微调(review-1548 P3-1 订正归因)。
  if (killSelf === "maxbuffer") lines.push("head -c 67108864 /dev/zero | tr '\\0' x >&2");
  lines.push("exec sleep 60");
  fs.writeFileSync(p, `#!/bin/sh\n${lines.join("\n")}\n`);
  fs.chmodSync(p, 0o755);
  return p;
};

const withCleanup = async (fn) => {
  const dirs = [];
  try {
    return await fn(dirs);
  } finally {
    for (const d of dirs) fs.rmSync(d, { recursive: true, force: true });
  }
};

test("审计帽旋钮缺省 30 分钟不变(#1330 诊断改善;帽值与放置位置由所有者在工单 1333 裁)", () => {
  assert.equal(B.sameStartAuditTimeoutMs, 1_800_000);
});

test("子进程不退出 → 到帽被杀,相位失败,reason 明写超时且 stderr 尾部落进信封(#1330)", async () => {
  await withCleanup(async (dirs) => {
    const r = await sameStartAuditCli({ evalPy: hangPy({ stderr: true }, dirs), timeoutMs: 2000 });
    assert.equal(r.ok, false);
    assert.equal(r.env?.code, "same_start_audit_timeout");
    assert.match(r.env?.reason, /子进程超时被杀/);
    assert.match(r.env?.reason, /boom-stderr/, "stderr 尾必须落进失败信封(步侧原样落 08b 工件)");
  });
});

test("stderr 为空时 reason 回退到错误消息,不再冒号后空串(#1330;12-17 轮落件实形)", async () => {
  await withCleanup(async (dirs) => {
    const r = await sameStartAuditCli({ evalPy: hangPy({ stderr: false }, dirs), timeoutMs: 2000 });
    assert.equal(r.ok, false);
    assert.equal(r.env?.code, "same_start_audit_timeout");
    const afterColon = r.env?.reason.split(":").slice(1).join(":").trim();
    assert.ok(afterColon.length > 0, `reason 冒号后不得为空,实得:${JSON.stringify(r.env?.reason)}`);
  });
});

test("stderr 取尾部 200 字:300 字噪声在前、报错标记在尾,标记必在 reason、噪声开头不在(#1330 评审 P2-2)", async () => {
  await withCleanup(async (dirs) => {
    const noise = "n".repeat(300);
    const r = await sameStartAuditCli({
      evalPy: hangPy({ stderr: true, noise: `${noise} tail-marker-1330` }, dirs),
      timeoutMs: 2000,
    });
    assert.equal(r.ok, false);
    assert.match(r.env?.reason, /tail-marker-1330/, "stderr 尾部的报错标记必须落进 reason");
    assert.ok(!r.env?.reason.includes(noise), "stderr 开头的 300 字噪声不得整段进 reason(取尾非取头)");
  });
});

test("非到帽的信号死不冒充超时:kill -9 → reason 含 SIGKILL、不含「超时被杀」(#1330 评审 P2-3)", async () => {
  await withCleanup(async (dirs) => {
    const r = await sameStartAuditCli({ evalPy: hangPy({ killSelf: true }, dirs), timeoutMs: 2000 });
    assert.equal(r.ok, false);
    assert.equal(r.env?.code, "same_start_audit_timeout");
    assert.doesNotMatch(r.env?.reason, /超时被杀/, "SIGKILL 非到帽杀,不得写成超时");
    assert.match(r.env?.reason, /SIGKILL/, "信号死必须明写信号名");
  });
});

test("输出超 maxBuffer 被杀不冒充超时:reason 含 maxBuffer、不含「超时被杀」(#1330 二审 P2-2)", async () => {
  await withCleanup(async (dirs) => {
    const r = await sameStartAuditCli({ evalPy: hangPy({ killSelf: "maxbuffer" }, dirs), timeoutMs: 10000 });
    assert.equal(r.ok, false);
    assert.equal(r.env?.code, "same_start_audit_timeout");
    assert.match(r.env?.reason, /maxBuffer/, "maxBuffer 撑爆必须明写,不得并入其他分话");
    assert.doesNotMatch(r.env?.reason, /超时被杀/, "maxBuffer 非到帽杀,不得写成超时");
  });
});
