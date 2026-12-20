// anchor-conflict-items.test.mjs — #1593 锚冲突待办同步面单元测试。
// 钉四点:①conflict=true 锚逐 IP 产 human_ruling 条目(走 createOpsItem
// 现有通道,dedup 全签 = anchor_sweep|anchor_conflict|<ip>);
// ②同 IP 下轮仍冲突 → dedup 零写(在飞不双开);③事件恢复 → 在飞条目
// status 改 done(只动字面行,正文不动);④replay 轮零写(审计重放不改
// 生产条目面)。写面失败降级由 ANCHOR_SWEEP 步兜(不在本件)。
import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { syncAnchorConflictItems, parseItem } from "../../pipeline-core/pipeline/ops-items.mjs";

const tmp = () => fs.mkdtempSync(path.join(os.tmpdir(), "1593-items-"));

const CONFLICT_ROW = (ip, extra = {}) => ({
  ip, expect: "clean", ok: false, reason: "expected clean, got malicious",
  verdict: "malicious", confidence: 65,
  accusers: [{ source: "reportedip", first_seen: null, ref: null }],
  conflict: true, benign_sources: ["infra_services"], ...extra,
});

test("conflict=true 锚逐 IP 产条,非冲突锚零条", () => {
  const dir = tmp();
  const r = syncAnchorConflictItems(dir, [
    CONFLICT_ROW("8.8.8.8"), CONFLICT_ROW("223.5.5.5"),
    { ip: "1.1.1.1", conflict: false },
  ], "r1");
  assert.equal(r.items.length, 2);
  assert.ok(r.items.every((x) => x.outcome === "created"));
  const it = parseItem(fs.readFileSync(path.join(dir, `${r.items[0].item}.md`), "utf8"), `${r.items[0].item}.md`);
  assert.equal(it.dedup_key.source, "anchor_sweep");
  assert.equal(it.dedup_key.probe_class, "anchor_conflict");
  assert.equal(it.dedup_key.error_signature, "8.8.8.8"); // 逐 IP 分立
  assert.equal(it.status, "active");
  assert.equal(it.round_id, "r1");
});

test("同 IP 下轮仍冲突 → dedup 零写;恢复轮 → 标 done", () => {
  const dir = tmp();
  syncAnchorConflictItems(dir, [CONFLICT_ROW("8.8.8.8")], "r1");
  const dup = syncAnchorConflictItems(dir, [CONFLICT_ROW("8.8.8.8")], "r2");
  assert.equal(dup.items[0].outcome, "deduped"); // 在飞不双开
  const rec = syncAnchorConflictItems(dir, [
    { ip: "8.8.8.8", conflict: false }], "r3");
  assert.equal(rec.recovered.length, 1);
  const file = path.join(dir, `${rec.recovered[0]}.md`);
  const text = fs.readFileSync(file, "utf8");
  assert.match(text, /^status: done$/m);   // 只动字面行
  assert.ok(text.includes("锚冲突待人裁")); // 正文一字不动(哲学①)
  // 再犯 → 终态复开(链指)
  const back = syncAnchorConflictItems(dir, [CONFLICT_ROW("8.8.8.8")], "r4");
  assert.equal(back.items[0].outcome, "reopened");
  assert.equal(back.items[0].supersedes, rec.recovered[0]);
});

test("replay 轮零写(不产新条也不标恢复)", () => {
  const dir = tmp();
  const first = syncAnchorConflictItems(dir, [CONFLICT_ROW("8.8.8.8")], "r1");
  const before = fs.readdirSync(dir).sort().join(",");
  const replay = syncAnchorConflictItems(dir, [
    { ip: "8.8.8.8", conflict: false }], "rX", { replayOf: "r1" });
  assert.equal(replay.items.length, 0);
  assert.equal(replay.recovered.length, 0); // 原轮产物回声防线
  assert.equal(fs.readdirSync(dir).sort().join(","), before);
});

test("replay 轮零写:更早轮次的在飞条目也不被标 done(评审 P1-3)", () => {
  // 回放轮 replayOf 指向本轮 r2,r1 留下的在飞条目不在回声防线内——
  // 修前恢复循环会把它改成 done;修后整段跳过,目录字节不变。
  const dir = tmp();
  const first = syncAnchorConflictItems(dir, [CONFLICT_ROW("8.8.8.8")], "r1");
  const file = path.join(dir, `${first.items[0].item}.md`);
  const before = fs.readFileSync(file, "utf8");
  const replay = syncAnchorConflictItems(dir, [
    { ip: "8.8.8.8", conflict: false }], "r2", { replayOf: "r2" });
  assert.deepEqual(replay, { items: [], recovered: [] });
  assert.equal(fs.readFileSync(file, "utf8"), before); // 字节不变,仍 active
});

test("benign_sources 缺席(旧载荷)传 null 不猜", () => {
  const dir = tmp();
  const row = CONFLICT_ROW("193.0.14.129");
  delete row.benign_sources;
  row.accusers = ["dataplane"]; // 旧形纯源名字符串
  syncAnchorConflictItems(dir, [row], "r1");
  const md = fs.readFileSync(path.join(dir, fs.readdirSync(dir)[0]), "utf8");
  assert.ok(md.includes("benign_sources: null"));
  assert.ok(md.includes("dataplane"));
});
