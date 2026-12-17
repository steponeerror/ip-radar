// same-start-audit-timeout.test.mjs — #1330:SAME_START_AUDIT 子进程挂死的超时与 stderr 落盘钉子。
// 2026-12-17 19:30 UTC 健康轮实测(docs 仓 docs/reports/2026-12-18-1318-otx-preflight
// facts-events-freshness.md C 节):审计相位挂满旧 30 分钟帽才被杀,落件 rc=-1、reason
// 冒号后为空——execFile 超时 SIGTERM 杀进程时 e.code 不是数字、e.stderr 是空串
// (`??` 不回退到 e.message)。本文件钉三面:①帽旋钮缺省 120 秒(历轮该相位 1–81 毫秒);
// ②子进程不退出 → 到帽被杀、ok:false、code=same_start_audit_timeout、reason 明写
// 「子进程超时被杀」且 stderr 尾部落进信封(步侧把信封原样落 08b 工件 = stderr 落盘);
// ③stderr 为空时 reason 回退到 e.message,不再冒号后空串。
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { sameStartAuditCli } from "../../pipeline-core/tools/measurement.mjs";
import { B } from "../../pipeline-core/tools/shared.mjs";

// 挂死替身:echo 到 stderr(可选)后 sleep 60 不退;nice → 本脚本 → exec sleep 同进程链,
// execFile 超时 SIGTERM 一次即死,测试毫秒级返回。
const hangPy = ({ stderr = false } = {}) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "same-start-audit-hang-"));
  const p = path.join(dir, "hang.sh");
  fs.writeFileSync(p, `#!/bin/sh\n${stderr ? 'echo boom-stderr >&2\n' : ""}sleep 60\n`);
  fs.chmodSync(p, 0o755);
  return p;
};

test("审计帽旋钮缺省 120 秒(#1330;历轮该相位 1–81 毫秒,旧缺省 30 分钟曾吃满墙钟)", () => {
  assert.equal(B.sameStartAuditTimeoutMs, 120_000);
});

test("子进程不退出 → 到帽被杀,相位失败,reason 明写超时且 stderr 尾部落进信封(#1330)", async () => {
  const r = await sameStartAuditCli({ evalPy: hangPy({ stderr: true }), timeoutMs: 500 });
  assert.equal(r.ok, false);
  assert.equal(r.env?.code, "same_start_audit_timeout");
  assert.match(r.env?.reason, /子进程超时被杀/);
  assert.match(r.env?.reason, /boom-stderr/, "stderr 尾必须落进失败信封(步侧原样落 08b 工件)");
});

test("stderr 为空时 reason 回退到错误消息,不再冒号后空串(#1330;12-17 轮落件实形)", async () => {
  const r = await sameStartAuditCli({ evalPy: hangPy({ stderr: false }), timeoutMs: 500 });
  assert.equal(r.ok, false);
  assert.equal(r.env?.code, "same_start_audit_timeout");
  const afterColon = r.env?.reason.split(":").slice(1).join(":").trim();
  assert.ok(afterColon.length > 0, `reason 冒号后不得为空,实得:${JSON.stringify(r.env?.reason)}`);
});
