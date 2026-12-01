// jsonl-single-source.test.mjs — JSONL 读面单源钉(#562 收尾三件之二)。
// 两面:①读行为对拍——旧实现(原 gates.mjs jsonl 表达式,合并后留在本测试当对照)
// 与共享 readJsonl 在同一样本(空行/坏行/parse 假值行)上输出逐字节相同;
// ②接线钉——四个旧拷贝消费点都改 import 共享模块且不再有本地定义(防手抄回流)。
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

const HERE = import.meta.dirname;
const { readJsonl } = await import(path.join(HERE, "../../pipeline-core/pipeline/jsonl.mjs"));

// 旧实现对照(原 gates.mjs:25-27 三件套逐字;合并后仅存于此,勿删)
const txtOld = (p) => { try { return fs.readFileSync(p, "utf8"); } catch { return null; } };
const jsonlOld = (p) => (txtOld(p) ?? "").split("\n").filter(Boolean).map((l) => { try { return JSON.parse(l); } catch { return null; } }).filter(Boolean);

test("readJsonl 对拍:空行/坏行/假值行/缺席文件与旧实现输出相同", () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "v2-jsonl-"));
  const p = path.join(tmp, "sample.jsonl");
  fs.writeFileSync(p, [
    JSON.stringify({ n: 1 }),
    "", // 空行跳过
    "{oops", // 坏行跳过(宁少算)
    "null", // parse 出假值:旧 filter(Boolean) 丢,母本表达式逐字保留=同丢
    JSON.stringify({ n: 2 }),
    "   ", // 纯空白行:JSON.parse 抛=跳过
    "false", // 同 null 面
    JSON.stringify({ n: 3 }),
  ].join("\n") + "\n");
  try {
    assert.deepEqual(readJsonl(p), jsonlOld(p));
    assert.deepEqual(readJsonl(p), [{ n: 1 }, { n: 2 }, { n: 3 }]);
    assert.deepEqual(readJsonl(path.join(tmp, "缺席.jsonl")), jsonlOld(path.join(tmp, "缺席.jsonl")));
    assert.deepEqual(readJsonl(path.join(tmp, "缺席.jsonl")), []);
  } finally { fs.rmSync(tmp, { recursive: true, force: true }); }
});

test("接线钉:四个旧拷贝点均 import jsonl.mjs 且无本地 jsonl/jsonlOf 定义回流", () => {
  const consumers = {
    "pipeline-core/pipeline/gates.mjs": /from "\.\/jsonl\.mjs"/,
    "pipeline-core/pipeline/steps.mjs": /from "\.\/jsonl\.mjs"/,
    "pipeline-core/pipeline/discovery-host.mjs": /from "\.\/jsonl\.mjs"/,
    "agent-v2/tasks/add-round.mjs": /from "\.\.\/\.\.\/pipeline-core\/pipeline\/jsonl\.mjs"/,
  };
  for (const [rel, re] of Object.entries(consumers)) {
    const src = fs.readFileSync(path.resolve(HERE, "../..", rel), "utf8");
    assert.match(src, re, `${rel} 缺 jsonl.mjs import(单源回流?)`);
    assert.doesNotMatch(src, /const (jsonl|jsonlOf) = /, `${rel} 本地 jsonl 定义回流(禁手抄)`);
  }
});
