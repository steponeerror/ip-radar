// same-start-audit-image.test.mjs — #712:审计脚本进镜像的约定钉子。
// sameStartAuditCli(ops/pipeline-core/tools/measurement.mjs)按仓库根拼脚本路径
// (容器内 ROOT=/app → /app/scripts/audit_same_start.py);镜像此前只 COPY
// backend/ frontend/ ops/ NEEDS.md,脚本缺席 → python 退出码 2 → 被归为
// 「审计面半死」→ #479 乙相位一开每轮 infra 失败(2026-12-01 手动排程发现)。
// 本地门不 docker(#528 test_dockerfile_needs_copy.mjs 同型先例),故三层文本/
// 文件面钉子,真镜像存在性断言在 CI docker job(ci.yml「Audit script present in
// image (#712)」步):①SAME_START_AUDIT_SCRIPT 常量 = 约定路径不漂;②本地检出
// 里脚本真在场(npm test 即可抓到脚本被挪走);③Dockerfile `COPY scripts/
// ./scripts/` 行在场(最终阶段 WORKDIR /app 之后)+ .dockerignore 不排除该文件
// (排除 = COPY 静默拷不到且 build 不报错)。
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { SAME_START_AUDIT_SCRIPT } from "../../pipeline-core/tools/measurement.mjs";
import { ROOT } from "../../pipeline-core/tools/shared.mjs";

const OPS = path.resolve(import.meta.dirname, "..", "..");
const REPO = path.resolve(OPS, ".."); // ops/ 在仓库根下一层

test("sameStartAuditCli 路径约定:<ROOT>/scripts/audit_same_start.py(#712)", () => {
  assert.equal(ROOT, REPO, "shared.mjs ROOT 应解析到仓库根(容器内 /app)");
  assert.equal(SAME_START_AUDIT_SCRIPT, path.join(REPO, "scripts", "audit_same_start.py"),
    "SAME_START_AUDIT_SCRIPT 必须是仓库根下 scripts/audit_same_start.py(容器内 /app/scripts/…)");
});

test("审计脚本真在场(npm test 即可抓到 scripts/audit_same_start.py 被挪走)", () => {
  assert.ok(fs.existsSync(SAME_START_AUDIT_SCRIPT), `审计脚本缺席:${SAME_START_AUDIT_SCRIPT}(sameStartAuditCli 会 spawn 败 → 审计面半死)`);
});

test("Dockerfile COPY scripts/ 行在场且在最终阶段 /app;.dockerignore 不排除 audit_same_start.py(#712)", () => {
  const lines = fs.readFileSync(path.join(REPO, "Dockerfile"), "utf8").split("\n");
  const copyIdx = lines.findIndex((l) => l.trim() === "COPY scripts/ ./scripts/");
  assert.notEqual(copyIdx, -1, "Dockerfile 缺 `COPY scripts/ ./scripts/` 行(容器内 sameStartAuditCli 找不到审计脚本)");
  const lastFromIdx = lines.reduce((acc, l, i) => (/^\s*FROM\s/.test(l) ? i : acc), -1);
  const workdirAppIdx = lines.findIndex((l) => l.trim() === "WORKDIR /app");
  assert.ok(copyIdx > lastFromIdx, `COPY scripts/ 行(第 ${copyIdx + 1} 行)必须在最后一个 FROM(第 ${lastFromIdx + 1} 行)之后的最终阶段`);
  assert.ok(copyIdx > workdirAppIdx && workdirAppIdx !== -1, `COPY scripts/ 行必须在 WORKDIR /app(第 ${workdirAppIdx + 1} 行)之后(落位 /app/scripts/)`);
  const ig = path.join(REPO, ".dockerignore");
  assert.ok(fs.existsSync(ig), ".dockerignore 缺席(现状应有)");
  // 简单通配:* = 任意段(不追 docker 的 ** / 字符类语义;test_dockerfile_needs_copy.mjs 同款)
  const globToRe = (p) => new RegExp(`^${p.split("*").map((s) => s.replace(/[.+?^${}()|[\]\\]/g, "\\$&")).join(".*")}$`);
  const ignoring = fs.readFileSync(ig, "utf8").split("\n").map((l) => l.trim())
    .filter((l) => l && !l.startsWith("#") && !l.startsWith("!")) // "!"/"!*"/!x = 取反行,不排除
    // 目标两枚:全路径 + 裸目录名(「scripts」「scripts/」「/scripts」这类目录式排除对全路径全匹配是盲的;评审建议 1)
    .filter((l) => ["scripts/audit_same_start.py", "scripts"]
      .some((t) => globToRe(l.replace(/^\/+|\/+$/g, "")).test(t)));
  assert.deepEqual(ignoring, [], `.dockerignore 这些模式会排除审计脚本(COPY 拷不到且 build 不报错):${ignoring.join("、")}`);
});
