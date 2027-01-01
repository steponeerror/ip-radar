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
const { opsRootOf } = await import(path.join(HERE, "../round-ctx.mjs"));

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
    assert.match(t1, /\| \d{4}-\d\d-\d\d \| 2026-06-01-0900-discover \| ENQUEUE \| example_com_abc123 \| — \| test:k=1 \| 是\(否决=删除本行\) \|/); // 日期列=写入当日(date.today),不钉年份(#2297 日期炸弹)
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

// ── #772:JS↔Python queue 落位路径对拍哨(#559 票 A 删 selftest-contract 时一并退役
// 的对拍哨复刻,适配 v2 落位链 opsRootOf(round-ctx.mjs:14);形制沿旧哨=python 文本
// 解析抽字面量 ↔ JS 实跑,CI frontend job 无 backend python 依赖,不 import ipdb)。
// 两侧各自推导 queue.md/锁路径会漂移 = 双边锁开窗互不互认(#139 挂账②),同址链:
// python ops_root()/queue.md(+锁名 QUEUE_LOCK_NAME)↔ 桥 _ops_rounds._round_env 注入
// DOCS_ROOT=ops_root().parent ↔ node opsRootOf = DOCS_ROOT/ops ≡ python ops_root()。
test("queue 落位对拍:python ops_root()/queue.md+QUEUE_LOCK_NAME ↔ node opsRootOf/queueLockPath 同址同文件", () => {
  const pyStore = fs.readFileSync(path.join(HERE, "..", "..", "..", "backend", "ipdb", "_ops_store.py"), "utf8");
  const m = pyStore.match(/^QUEUE_LOCK_NAME = "([^"]+)"/m);
  assert.ok(m, "_ops_store.py 缺 QUEUE_LOCK_NAME 字面量(锁路径契约漂移)");
  assert.equal(m[1], "queue.md.lock", "python 锁名漂移(须 = queue.md+'.lock')");
  assert.ok(pyStore.includes('ops_root() / "queue.md"'),
    "python queue.md 落位必须 = ops_root()/queue.md(_ops_store.append_queue)");
  assert.ok(pyStore.includes("ops_root() / QUEUE_LOCK_NAME"),
    "queue_lock_path 必须 = ops_root()/QUEUE_LOCK_NAME(与 queue.md 同目录)");
  // 同址链桥钉死:桥不注入 DOCS_ROOT=ops_root().parent → node 侧落位失锚
  const pyRounds = fs.readFileSync(path.join(HERE, "..", "..", "..", "backend", "ipdb", "_ops_rounds.py"), "utf8");
  assert.match(pyRounds, /"DOCS_ROOT": str\(root\.parent\)/,
    "桥 _round_env 未注入 DOCS_ROOT=ops_root().parent(JS↔Python 同址链断)");
  // root 绑定钉死(#784 评审 S-1):root 被改绑(不再 = python ops_root())时同址链断而上一行照绿
  assert.match(pyRounds, /root = _ops_store\.ops_root\(\)/,
    "_round_env 的 root 必须绑定 python ops_root()(改绑 = 同址链断)");
  // JS 侧实跑:opsRootOf({DOCS_ROOT}) → queue.md → 锁路径,与 python 字面量同址
  const docs = fs.mkdtempSync(path.join(os.tmpdir(), "v2-qpath-"));
  try {
    const opsRoot = opsRootOf({ DOCS_ROOT: docs });
    assert.equal(opsRoot, path.join(docs, "ops"), "node ops 树落位漂移(须 = DOCS_ROOT/ops)");
    assert.equal(queueLockPath(path.join(opsRoot, "queue.md")), path.join(docs, "ops", m[1]),
      "node 锁路径 = queue.md 同目录同名+.lock,须与 python ops_root()/QUEUE_LOCK_NAME 同址");
  } finally { fs.rmSync(docs, { recursive: true, force: true }); }
  // v2 写口接线钉死:ENQUEUE 步(steps.mjs)与候选卡(discover-candidate.mjs)两写口
  // 真 import 锁封装(#784 评审 S-2:includes 会被文件头注释骗过,钉 import 语句本身;
  // 绕开 = queue_action 竞态窗复活)
  for (const f of ["pipeline/steps.mjs", "pipeline/discover-candidate.mjs"]) {
    const src = fs.readFileSync(path.join(HERE, "../../pipeline-core", f), "utf8");
    assert.match(src, /import \{ appendQueueRowLocked \} from "\.\.\/tools\/queue-lock\.mjs"/,
      `${f} 未从 queue-lock.mjs import appendQueueRowLocked(竞态窗复活)`);
  }
});
