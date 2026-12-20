// test_dockerfile_needs_copy.mjs — #528:Dockerfile COPY NEEDS.md 行钉子。
// 发现轮 SCAN 步(ops/pipeline-core/pipeline/steps.mjs)经 repoRoot=AGENT_DIR/../.. 读
// /app/doc/NEEDS.md;镜像缺该文件时 needs 面恒空,步只能留 needs_file: missing 留痕——
// 证据面不能缺。docker build 不在本地门内(纪律:不 docker),故钉 Dockerfile 文本行 +
// .dockerignore 不排除 NEEDS.md;build 层验证留主会话部署时看(hadolint/docker build --check
// 均不在工具面,报告里写明没验证)。
// #528 返工(评审建议 6)补两盲区:①行必须在最后一个 FROM 之后的最终阶段、且在
// WORKDIR /app 之后(挪进 opsagent 阶段=文件不在 /app,文本钉子照样绿);②.dockerignore
// 逐行做简单通配匹配(*=任意段),*.md / NEEDS* 这类前缀模式也拦。
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");

const assertCopyLineInFinalStage = (filename, ticket) => {
  const lines = fs.readFileSync(path.join(ROOT, "Dockerfile"), "utf8").split("\n");
  const copyIdx = lines.findIndex((l) => l.trim() === `COPY doc/${filename} ./doc/${filename}`);
  assert.notEqual(copyIdx, -1, `Dockerfile 缺 \`COPY doc/${filename} ./doc/${filename}\` 行(#${ticket})`);
  const lastFromIdx = lines.reduce((acc, l, i) => (/^\s*FROM\s/.test(l) ? i : acc), -1);
  const workdirAppIdx = lines.findIndex((l) => l.trim() === "WORKDIR /app");
  assert.ok(copyIdx > lastFromIdx, `COPY 行(第 ${copyIdx + 1} 行)必须在最后一个 FROM(第 ${lastFromIdx + 1} 行)之后的最终阶段`);
  assert.ok(copyIdx > workdirAppIdx && workdirAppIdx !== -1, `COPY 行必须在 WORKDIR /app(第 ${workdirAppIdx + 1} 行)之后(落位 /app/doc/${filename})`);
  return { copyIdx, lines };
};

test("Dockerfile:NEEDS.md COPY 行在场且在最终阶段 /app(#528 发现轮 needs 面)", () => {
  assertCopyLineInFinalStage("NEEDS.md", "528");
});

// #1692:THIRD-PARTY-NOTICES.md 随镜像分发——docker save / 推 registry 等二进制分发
// 路径自动合规;与 NEEDS.md 同一钉法(文本行 + .dockerignore 不排除,build 层留给 CI docker job)。
test("Dockerfile:THIRD-PARTY-NOTICES.md COPY 行在场且在最终阶段 /app(#1692)", () => {
  assertCopyLineInFinalStage("THIRD-PARTY-NOTICES.md", "1692");
});

test(".dockerignore:没有任何模式能排除 THIRD-PARTY-NOTICES.md(#1692,排除=COPY 静默拷空)", () => {
  const ig = path.join(ROOT, ".dockerignore");
  assert.ok(fs.existsSync(ig), ".dockerignore 缺席(现状应有)");
  const src = "doc/THIRD-PARTY-NOTICES.md";
  const dir = "doc";
  const globToRe = (p) => new RegExp(`^${p.split("*").map((s) => s.replace(/[.+?^${}()|[\]\\]/g, "\\$&")).join(".*")}$`);
  const ignoring = fs.readFileSync(ig, "utf8").split("\n").map((l) => l.trim().replace(/^\*\*\//, ""))
    .filter((l) => l && !l.startsWith("#") && !l.startsWith("!"))
    .filter((l) => globToRe(l).test(src) || globToRe(l).test(dir));
  assert.deepEqual(ignoring, [], `.dockerignore 这些模式会排除 THIRD-PARTY-NOTICES.md(整路径或目录模式,COPY 拷不到且 build 不报错):${ignoring.join("、")}`);
});

test(".dockerignore:没有任何模式能排除 NEEDS.md(排除=COPY 静默拷空,build 不报错)", () => {
  const ig = path.join(ROOT, ".dockerignore");
  assert.ok(fs.existsSync(ig), ".dockerignore 缺席(现状应有)");
  // 被守卫的目标从 Dockerfile 的 COPY 源路径派生(不手写):钉子行换目录时这里自动跟随,
  // 避免 COPY 改了源路径而本门还盯旧目录的错位假绿。
  const copyLine = fs.readFileSync(path.join(ROOT, "Dockerfile"), "utf8").split("\n")
    .find((l) => l.trim().startsWith("COPY") && /NEEDS\.md/.test(l));
  assert.ok(copyLine, "Dockerfile 缺 COPY NEEDS.md 行(目标路径无从派生)");
  const src = copyLine.trim().split(/\s+/).slice(1).filter((t) => !t.startsWith("--"))[0]; // COPY <源> <目标>(跳过 --chown 类旗标)
  const needsDir = path.posix.dirname(src); // 如 doc/NEEDS.md → "doc"
  // 简单通配:* = 任意段(不追 docker 的字符类语义;评审点名的 *.md / NEEDS* / !* 三形全覆盖)
  // 2026-12-08 文件搬进 doc/ 子目录后新增风险面:目录模式(单独一行 `doc` 会把整目录排除)也拦;
  // docker 的 `**/` 前缀含零层目录(**/doc 同样匹配根下 doc),匹配前先剥,目录模式才拦得住。
  const globToRe = (p) => new RegExp(`^${p.split("*").map((s) => s.replace(/[.+?^${}()|[\]\\]/g, "\\$&")).join(".*")}$`);
  const ignoring = fs.readFileSync(ig, "utf8").split("\n").map((l) => l.trim().replace(/^\*\*\//, ""))
    .filter((l) => l && !l.startsWith("#") && !l.startsWith("!")) // "!"/"!*"/!x = 取反行,不排除
    .filter((l) => globToRe(l).test(src) || globToRe(l).test(needsDir));
  assert.deepEqual(ignoring, [], `.dockerignore 这些模式会排除 NEEDS.md(整路径或目录模式,COPY 拷不到且 build 不报错):${ignoring.join("、")}`);
});
