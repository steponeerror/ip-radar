// phase-log.test.mjs — #1346 评审 P2-2/P2-4 单元面:无钟出口不打假 0.0s(耗时未知)、
// 期望工件缺席显式报「工件缺席或读败」与「没数字可抽=退化工件见轮目录」两族分立。
// phase-log 全部走调用方传入的 write(stdout 信封专线无涉),这里直接捕 write 返回面。
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { detailOf, logPhaseEnter, logPhaseDone, logDeepSpawn, logDeepVerdict } from "../../pipeline-core/pipeline/phase-log.mjs";
import { ARTIFACTS as A } from "../../pipeline-core/artifacts.mjs";

const capture = (fn) => {
  const lines = [];
  fn((s) => lines.push(String(s)));
  return lines;
};
const tmpDir = () => fs.mkdtempSync(path.join(os.tmpdir(), "phase-log-test-"));

test("无钟出口(durMs 缺、无进入行)时长尾巴=「耗时未知」,不打假 0.0s(评审 P2-2)", () => {
  const dir = tmpDir();
  const lines = capture((write) => logPhaseDone({ prefix: "[t]", name: "SCAN", dir, outcome: { status: "failed", reason: "预算墙" }, write }));
  assert.match(lines[0], /\[t\] SCAN 失败:预算墙,耗时未知\n$/, "无 t0 出口显式耗时未知;证红=旧码 null/1000 落假 0.0s,本断言红");
  assert.doesNotMatch(lines[0], /0\.0s/);
  fs.rmSync(dir, { recursive: true, force: true });
});

test("有进入行时退出行仍带秒数尾巴(回归面)", async (t) => {
  const dir = tmpDir();
  fs.writeFileSync(path.join(dir, A.DISCOVER_SCAN), JSON.stringify({ candidates: [1, 2] }));
  capture((write) => logPhaseEnter({ prefix: "[t]", name: "SCAN", dir, write }));
  await new Promise((r) => setTimeout(r, 20)); // 保证相减 > 0
  const lines = capture((write) => logPhaseDone({ prefix: "[t]", name: "SCAN", dir, write }));
  assert.match(lines[0], /\[t\] SCAN 完成:候选 2,\d+\.\ds\n$/);
  fs.rmSync(dir, { recursive: true, force: true });
});

test("detailOf 两族分立(评审 P2-4):期望工件缺席=工件缺席或读败;<文件名>;没数字可抽=null", () => {
  const dir = tmpDir();
  // 缺席族:PROBE 主工件不在 → 显式文件名
  assert.equal(detailOf("PROBE", dir), `工件缺席或读败:${path.basename(A.PROBE_SUMMARY)}`);
  // 读败族:JSON 坏 → 同一显式句
  fs.writeFileSync(path.join(dir, A.PROBE_SUMMARY), "{not json");
  assert.equal(detailOf("PROBE", dir), `工件缺席或读败:${path.basename(A.PROBE_SUMMARY)}`);
  // 没数字可抽族:工件在但键缺 → null(完成行退化「工件见轮目录」,宁少说)
  fs.writeFileSync(path.join(dir, A.PROBE_SUMMARY), JSON.stringify({}));
  assert.equal(detailOf("PROBE", dir), null);
  // VERIFY:主工件缺席→缺席句;主在但双数组缺→null(P2-4 修前两种混成同一 null)
  assert.equal(detailOf("VERIFY", dir), `工件缺席或读败:${path.basename(A.VERIFY_SURVIVORS)}`);
  fs.writeFileSync(path.join(dir, A.VERIFY_SURVIVORS), JSON.stringify({}));
  assert.equal(detailOf("VERIFY", dir), null);
  fs.rmSync(dir, { recursive: true, force: true });
});

test("RETRO 完成行回算:两级上跳取 opsRoot/retro/<id>.json,候选数如实(二审 B-1 求证面:dir=<opsRoot>/rounds/<id>,两级上跳恰好落在 opsRoot/retro,勿减为一级)", () => {
  const root = tmpDir();
  const id = "2026-12-18-0000-health";
  fs.mkdirSync(path.join(root, "retro"), { recursive: true });
  const dir = path.join(root, "rounds", id);
  fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(path.join(root, "retro", id + ".json"), JSON.stringify({ candidates: [1, 2] }));
  assert.equal(detailOf("RETRO", dir), "候选 2 条");
  // 缺席族同 P2-4 分立:retro 件不在 → 显式缺席句(非 ? 非 null)
  assert.equal(detailOf("RETRO", path.join(root, "rounds", "id-absent")), `工件缺席或读败:id-absent.json`);
  fs.rmSync(root, { recursive: true, force: true });
});

test("logDeepSpawn→logDeepVerdict 相减补 <耗时>s;未 spawn(恢复重入)不拼(评审 P2-3)", async (t) => {
  const lines1 = capture((write) => logDeepVerdict({ prefix: "[t]", write, k: 1, n: 1, hid: "never-spawned", verdict: "confirmed" }));
  assert.doesNotMatch(lines1[0], /\d+\.\ds/, "无 spawn 时点(恢复重入)不拼耗时——宁少说不编数;证红=旧码恒不拼,本断言本就绿,负证面在下一组");
  const lines2 = capture((write) => {
    logDeepSpawn({ prefix: "[t]", write, k: 1, n: 1, hid: "h1" });
  });
  assert.match(lines2[0], /\[t\] 深查 1\/1:h1\n$/);
  await new Promise((r) => setTimeout(r, 20));
  const lines3 = capture((write) => logDeepVerdict({ prefix: "[t]", write, k: 1, n: 1, hid: "h1", verdict: "refuted" }));
  assert.match(lines3[0], /\[t\] 深查 1\/1:h1 → refuted,\d+\.\ds\n$/, "spawn→verdict 相减出耗时;证红=去掉 phase-log 的 deepSpawnAt 记时,耗时尾巴缺席本断言红");
});
