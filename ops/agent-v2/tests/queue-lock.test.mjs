// queue-lock.test.mjs — queue.md 跨进程互斥基建(#139 挂账②;#607 票 A 单测迁移:
// 原面只在 selftest-t4/orchestrated 面里被顺带覆盖,无独立单测)。三面:①锁路径契约
// (queueFile+.lock,与 python QUEUE_LOCK_NAME 同语义);②临界段本体(表头惰性首建/
// action+source 判重/冻结行模板);③真 flock 子进程(两子进程并发写零丢行;
// 失败面 fail-closed={ok:false,code:"io_error"} 绝不无锁写)。
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

const HERE = import.meta.dirname;
const { appendQueueRowCore, appendQueueRowLocked, queueLockPath, QUEUE_LOCK_SUFFIX, LOCK_WAIT_S } =
  await import(path.join(HERE, "../../pipeline-core/tools/queue-lock.mjs"));

const ev = (v = 1) => [{ call_id: "test", field: "k", value: v }];
const HEADER_FIRST_LINE = "# 源生命周期动作队列(三写口:ops 轮 queue_action · 发现轮 ENQUEUE 候选行 · 发现轮候选卡 appendCandidateCard;后两路 action=PROPOSE 一词一拼;行由 host 模板渲染,rationale 只落工件)";

test("queueLockPath:queueFile 同目录同名 + .lock(与 python 侧对称)", () => {
  assert.equal(QUEUE_LOCK_SUFFIX, ".lock");
  assert.equal(queueLockPath("/x/y/queue.md"), "/x/y/queue.md.lock");
  assert.equal(LOCK_WAIT_S, 30);
});

test("appendQueueRowCore:表头惰性首建(幂等)+ 判重 + 行模板冻结形", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "v2-qlock-"));
  try {
    const qf = path.join(dir, "queue.md");
    const r1 = appendQueueRowCore({ queueFile: qf, action: "ENQUEUE", source: "example_com_abc123", round: "2026-06-01-0900-discover", evidence: ev() });
    assert.deepEqual(r1, { ok: true, appended: true, dedup: false });
    const t1 = fs.readFileSync(qf, "utf8");
    assert.ok(t1.startsWith(HEADER_FIRST_LINE), "首行=三写口如实句(#217 T3.5)");
    assert.match(t1, /\| 日期 \| 轮次 \| action \| source \| predicate \| evidence \| vetoable \|/m);
    assert.match(t1, /\| 2026-\d\d-\d\d \| 2026-06-01-0900-discover \| ENQUEUE \| example_com_abc123 \| — \| test:k=1 \| 是\(否决=删除本行\) \|/);
    // 同 action+source 判重(判式钉日期|轮|action|source 行头四元组)
    const r2 = appendQueueRowCore({ queueFile: qf, action: "ENQUEUE", source: "example_com_abc123", round: "2026-06-01-0900-discover", evidence: ev(2) });
    assert.deepEqual(r2, { ok: true, appended: false, dedup: true });
    assert.equal(fs.readFileSync(qf, "utf8"), t1, "判重命中零写");
    // 同 source 异 action 不互撞
    const r3 = appendQueueRowCore({ queueFile: qf, action: "REJECT", source: "example_com_abc123", round: "2026-06-01-0900-discover", evidence: ev() });
    assert.equal(r3.appended, true);
    assert.equal(fs.readFileSync(qf, "utf8").split("\n").filter((l) => l.startsWith("| 20")).length, 2);
    // predicate 覆盖面
    const r4 = appendQueueRowCore({ queueFile: qf, action: "ENQUEUE", source: "other_org_def456", round: "r2", predicate: "exclusive_rate", evidence: ev({ a: [1] }) });
    assert.equal(r4.appended, true);
    assert.match(fs.readFileSync(qf, "utf8"), /\| other_org_def456 \| exclusive_rate \| test:k=\{"a":\[1\]\} \|/);
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test("appendQueueRowLocked:真 flock 子进程写行,CLI 回传单行 JSON 被解析", async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "v2-qlock-locked-"));
  try {
    const qf = path.join(dir, "queue.md");
    const r = await appendQueueRowLocked({ queueFile: qf, action: "ENQUEUE", source: "flock_test_src", round: "r", evidence: ev() });
    assert.deepEqual(r, { ok: true, appended: true, dedup: false });
    assert.match(fs.readFileSync(qf, "utf8"), /\| ENQUEUE \| flock_test_src \|/);
    const r2 = await appendQueueRowLocked({ queueFile: qf, action: "ENQUEUE", source: "flock_test_src", round: "r", evidence: ev() });
    assert.equal(r2.dedup, true, "锁路径下判重同效");
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test("appendQueueRowLocked:两子进程并发 flock 互斥,10 行全落零丢(#139 竞态窗)", async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "v2-qlock-race-"));
  try {
    const qf = path.join(dir, "queue.md");
    const jobs = Array.from({ length: 10 }, (_, i) =>
      appendQueueRowLocked({ queueFile: qf, action: "ENQUEUE", source: `race_src_${i}`, round: "r", evidence: ev(i) }));
    const results = await Promise.all(jobs);
    assert.ok(results.every((r) => r.ok && r.appended), "每子进程都成功且都追加");
    const rows = fs.readFileSync(qf, "utf8").split("\n").filter((l) => l.startsWith("| 20"));
    assert.equal(rows.length, 10, `并发 10 写 10 行全在(修前丢行近半):实得 ${rows.length}`);
    for (let i = 0; i < 10; i++) assert.ok(rows.some((l) => l.includes(`race_src_${i}`)));
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test("appendQueueRowLocked:失败面 fail-closed io_error(绝不无锁写)", async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "v2-qlock-fail-"));
  try {
    const qf = path.join(dir, "queue.md");
    // opts.env 走通面:锁文件目录被换成不可写不可达路径 → 临界段子进程崩 → io_error
    const bad = await appendQueueRowLocked({ queueFile: path.join(dir, "no_such_dir", "queue.md"), action: "ENQUEUE", source: "s", round: "r", evidence: ev() });
    assert.equal(bad.ok, false);
    assert.equal(bad.code, "io_error");
    assert.match(bad.reason, /临界段子进程失败|不可用|超时/);
    assert.equal(fs.existsSync(path.join(dir, "queue.md")), false, "失败面零写");
    // 空目录 queueFile 可建(对照:正常路径在本机 flock 在位)
    const good = await appendQueueRowLocked({ queueFile: qf, action: "ENQUEUE", source: "ok_src", round: "r", evidence: ev() });
    assert.equal(good.ok, true);
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});
