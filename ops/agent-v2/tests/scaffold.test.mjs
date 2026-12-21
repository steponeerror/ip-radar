// scaffold.test.mjs — v2 骨架结构面断言(零网络零模型调用;票 #225)
// 面:①registry 红线(零工具/零自有任务;不装内建 CodingTools)②compaction 默认关
// ③SQLite journal=WAL(t1-notes「进程崩溃 commit 安全」的落库前提)④pi-ai 单实例@1.10.0
// (t1-notes 风险2 双实例陷阱;1.4.0 起同面)⑤db 落位推导。
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { execFileSync } from "node:child_process";
import { DatabaseSync } from "node:sqlite";
import { createRegistry } from "@earendil-works/pi-durable";
import { BACKGROUND_CONTEXT } from "@earendil-works/chord/context";
import { openNodeSqliteStorage } from "@earendil-works/pi-durable/storage/sqlite/node";
import { buildRegistry } from "../registry.mjs";
import { HARNESS_SETTINGS, ROOT } from "../entry.mjs";
import { resolveDbPath } from "../db-path.mjs"; // #583:库落位单源搬进 db-path.mjs(entry 不再导出)

const V2_DIR = path.resolve(import.meta.dirname, ".."); // ops/agent-v2

test("registry 红线:零内建 CodingTools;工具面=T4 微探针三只+T3 发现轮三只+P1 加源轮三只闭集;任务面=内建+四只轮任务", () => {
  const snapshot = buildRegistry().snapshot();
  // ops 红线(spec 背景节 + t1-notes §1.2):v2 不安装任何内建 coding 工具面
  // (CodingTools/read/write/edit/bash 一概不装)。工具闭集=三批闭集并集:
  //   ops 扩展 = T4 微探针三只(replay 全 unsafe;仅健康轮真 DEEP 面选装)
  //   ops-discover-tools = T3 发现轮三只只读通道工具(仅发现轮会话选装;root 面钉 [] 见 entry.mjs)
  //   ops-add-tools = #332 P1 加源轮三只编码工具(write_file/run_bash/run_pytest;
  //     仅加源轮会话选装——#331 定案 7 对「不装 CodingTools」红线的轮型化修正,
  //     沙箱根内的写/执行面;root/发现轮面仍零编码工具)
  const tools = snapshot.tools().map((t) => t.tool); // 快照元素={extension,tool} 包裹形(1.4.0)
  assert.deepEqual(tools.map((t) => t.name).sort(), ["reprobe_get", "reprobe_ua", "rss_parse", "run_bash", "run_pytest", "upstream_check", "web_read", "web_search", "write_file"], "工具面=三批闭集并集(多=越权,少=门红)");
  for (const name of ["reprobe_get", "reprobe_ua", "upstream_check"])
    assert.equal(tools.find((t) => t.name === name)?.replay, "unsafe", `${name} 必须 replay:unsafe(真网络重放=出网动作)`);
  for (const name of ["rss_parse", "web_read", "web_search"])
    assert.equal(tools.find((t) => t.name === name)?.annotations?.readOnlyHint, true, `${name} 非只读——发现轮闭集红线`);
  // 加源轮三只(#331 定案 7):沙箱内写/执行面——写同内容=幂等重放安全;
  // run_bash 任意副作用=unsafe;三只均非只读
  assert.deepEqual(Object.fromEntries(["write_file", "run_bash", "run_pytest"].map((n) => [n, tools.find((t) => t.name === n)?.replay])), { write_file: "safe", run_bash: "unsafe", run_pytest: "safe" }, "加源轮 replay 声明(写幂等/pytest 重跑安全/任意 bash unsafe)");
  for (const name of ["write_file", "run_bash", "run_pytest"])
    assert.notEqual(tools.find((t) => t.name === name)?.annotations?.readOnlyHint, true, `${name} 是写/执行面非只读`);
  assert.deepEqual(snapshot.installed().map((e) => e.name), ["ops", "ops-discover-tools", "ops-add-tools"], "安装序:ops 骨架→T3 发现轮工具→P1 加源轮工具(registry.mjs install 行序)");
  // 任务面:内建三 + T3 发现轮 + T4 健康轮两只 + P1 加源轮(命名形制随各自票面,不改写)。
  const names = (s) => s.tasks().map((t) => `${t.definition.name}@${t.definition.version}`).sort();
  assert.deepEqual(names(snapshot), [...names(createRegistry().snapshot()), "ops.add-round@1", "ops.discover-round@1", "ops-health-round@1", "ops-model-round@1"].sort());
});

test("compaction 默认关(t1-notes 风险5:自动摘要改写上下文,shadow 对拍期禁用)", () => {
  assert.equal(HARNESS_SETTINGS.compaction.enabled, false);
});

test("SQLite 落库 journal=WAL(chord 适配器缺省;断电面按 t1-notes 风险另计)", async () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "v2-scaffold-"));
  const dbPath = path.join(tmp, "wal.sqlite");
  const storage = await openNodeSqliteStorage(dbPath);
  await storage.close(BACKGROUND_CONTEXT);
  const ro = new DatabaseSync(dbPath, { readOnly: true });
  try {
    assert.equal(ro.prepare("PRAGMA journal_mode").get().journal_mode, "wal");
  } finally {
    ro.close();
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("pi-ai 单实例且 =1.10.0(单包 ops/node_modules;t1-notes 风险2 双实例陷阱已由 #412 收编)", () => {
  // #412 单包合并后 v1/v2 子树共用 ops/ 包根唯一 node_modules——「跨目录两份物理拷贝」
  // 结构性消失,闸保留为:npm ls 全树 pi-ai 物理路径唯一 + 版本钉 1.10.0(#1726 升)(两套凭证店/
  // 目录互不相识的旧风险面,api-map §0,防未来再分叉包根)。
  const out = execFileSync(
    "npm", ["ls", "@earendil-works/pi-ai", "--all", "--parseable"],
    { cwd: path.join(ROOT, "ops"), encoding: "utf8" },
  ).trim();
  const paths = out.split("\n").map((l) => l.trim()).filter(Boolean);
  assert.ok(paths.length >= 1, `npm ls 无输出:${out}`);
  assert.equal(new Set(paths).size, 1, `pi-ai 多物理实例:${paths.join(" | ")}`);
  assert.match(paths[0], /node_modules[/]@earendil-works[/]pi-ai$/);
  assert.equal(JSON.parse(fs.readFileSync(path.join(paths[0], "package.json"), "utf8")).version, "1.10.0");
  // 子树不得再自带 node_modules(单包纪律;防止旧两包布局回潮)
  for (const sub of ["pipeline-core", "agent-v2"]) {
    const subNm = path.join(ROOT, "ops", sub, "node_modules");
    assert.ok(!fs.existsSync(subNm), `ops/${sub}/node_modules 回潮(单包 #412):${subNm}`);
  }
});

test("db 落位:OPS_V2_DB > DOCS_ROOT/ops/agent-v2.sqlite > <仓根>/docs/ops/agent-v2.sqlite(t1-notes 建议3)", () => {
  assert.equal(resolveDbPath({ OPS_V2_DB: "/tmp/x.sqlite" }), "/tmp/x.sqlite");
  assert.equal(resolveDbPath({ DOCS_ROOT: "/d" }), path.join("/d", "ops", "agent-v2.sqlite"));
  assert.equal(resolveDbPath({}), path.join(ROOT, "docs", "ops", "agent-v2.sqlite"));
});
