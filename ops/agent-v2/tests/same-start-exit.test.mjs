// same-start-exit.test.mjs — #479 乙定时同起点审计面单元测试(出口=判断面,门只防工件漂移)。
// 钉三面:①parseAuditStdout 行形闭集(脚本打印面逐行;明细缩进行/表头零消费=宁少算);
// ②开票判据 auditNeedsTicket(有碰撞或 rc≠0 → 开;超阈降级不 = 只落日志不开票票面);
// ③runSameStartExits 编排(有碰撞→dry-run 开票留痕全稿/无碰撞→不开/replay 零外发/emit 守卫)。
// 步面钉:disabled 路径(缺省关)双工件 skip 留痕 + 门旁路返回(selftest 名表闭包同面)。
import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { parseAuditStdout, auditNeedsTicket, auditIssueDraft, runSameStartExits, ghSearchOpenSameStartIssues } from "../../pipeline-core/pipeline/same-start-exit.mjs";
import { runStage, sameStartAuditArtifact } from "../../pipeline-core/pipeline/steps.mjs";
import { evalStageGate } from "../../pipeline-core/pipeline/gates.mjs";

const AUDIT_DEF = { name: "SAME_START_AUDIT", kind: "script", gate: "G_SAME_START_AUDIT",
  out: ["08b-same-start-audit.json", "08b-same-start-audit-exits.json"] };

// ── ① parseAuditStdout ──────────────────────────────────────────────
test("parseAuditStdout:脚本打印行形闭集——audited/immune/no_raw/oversize/error 各档归位,缩进明细与表头零消费", () => {
  const stdout = [
    "auditing 3 enabled sources under /data (2 disabled skipped: a,b)",
    "src_a: rows=120 keys=100 SAME_START_GROUPS=2",
    "    203.0.113.0/24 vs 203.0.113.0/25", // 组明细缩进行=零消费(宁少算)
    "src_b: rows=50 keys=50 NO_SAME_START_GROUPS",
    "src_c: IMMUNE no records flow (no LMDB per-IP face)",
    "src_d: SKIPPED no raw file (src_d.txt)",
    "src_e: SKIPPED not audited: 1073741825 > 1073741824 bytes",
    "src_f: ERROR IsADirectoryError: ... FAIL",
    "--- summary: 8 enabled sources, informational census (#575 step 2): same-start groups listed above, 1 errored, 0 not audited",
  ].join("\n");
  const p = parseAuditStdout(stdout);
  assert.equal(p.ok, true);
  assert.deepEqual(p.sources, [
    { name: "src_a", rows: 120, keys: 100, same_start_groups: 2, status: "audited" },
    { name: "src_b", rows: 50, keys: 50, same_start_groups: 0, status: "audited" },
    { name: "src_c", status: "immune" },
    { name: "src_d", status: "no_raw", file: "src_d.txt" },
    { name: "src_e", status: "oversize", bytes: 1073741825, max: 1073741824 },
    { name: "src_f", status: "error", detail: "IsADirectoryError: ... FAIL" },
  ]);
});

test("parseAuditStdout:零逐源行=ok:false(形状漂移,出口不动作)", () => {
  assert.equal(parseAuditStdout("auditing 0 enabled sources\n--- summary").ok, false);
  assert.equal(parseAuditStdout("").ok, false);
  assert.equal(parseAuditStdout(null).ok, false);
});

// ── ② 开票判据 ──────────────────────────────────────────────────────
test("auditNeedsTicket:有碰撞→开;rc≠0→开;rc=0 零碰撞/纯超阈降级→不开(#479 乙票面)", () => {
  const p = parseAuditStdout("src_a: rows=2 keys=1 SAME_START_GROUPS=1\nsrc_e: SKIPPED not audited: 9 > 4 bytes");
  assert.equal(auditNeedsTicket({ rc: 0, sources: p.sources }).need, true); // 有碰撞
  assert.equal(auditNeedsTicket({ rc: 2, sources: [{ name: "x", status: "error", detail: "boom" }] }).need, true); // 审计面报错
  const clean = parseAuditStdout("src_b: rows=5 keys=5 NO_SAME_START_GROUPS\nsrc_e: SKIPPED not audited: 9 > 4 bytes");
  assert.deepEqual(auditNeedsTicket({ rc: 0, sources: clean.sources }), { need: false, collisions: [] }); // 纯超阈=不开
});

test("auditIssueDraft:票面四件(来源步/碰撞源/报错档/证据指针)+needs-triage 标签", () => {
  const p = parseAuditStdout("src_a: rows=2 keys=1 SAME_START_GROUPS=1\nsrc_x: ERROR IsADirectoryError: boom FAIL\nsrc_e: SKIPPED not audited: 9 > 4 bytes");
  const v = auditNeedsTicket({ rc: 2, sources: p.sources });
  const d = auditIssueDraft({ roundId: "2026-12-01-0400-health", rc: 2, sources: p.sources, collisions: v.collisions, oversizeN: 1 });
  assert.deepEqual(d.labels, ["needs-triage"]);
  assert.match(d.title, /\[same-start-audit\] 1 碰撞源\(2026-12-01-0400-health\)/);
  assert.match(d.body, /SAME_START_AUDIT/);
  assert.match(d.body, /src_a: same_start_groups=1/);
  assert.match(d.body, /src_x: IsADirectoryError: boom FAIL/);
  assert.match(d.body, /08b-same-start-audit\.json/);
  assert.match(d.body, /超阈只落日志不开票的有 1 源/);
});

// ── ③ runSameStartExits 编排 ────────────────────────────────────────
function tmpDir() { return fs.mkdtempSync(path.join(os.tmpdir(), "sse-")); }

test("runSameStartExits:有碰撞→开票(dry-run 留痕全稿,exits 工件 phase=emitted)", async () => {
  const dir = tmpDir();
  try {
    const audit = { ok: true, rc: 0, stdout: "src_a: rows=2 keys=1 SAME_START_GROUPS=1\nsrc_b: rows=5 keys=5 NO_SAME_START_GROUPS" };
    const rec = await runSameStartExits({ roundId: "2026-12-01-0400-health", audit, dir, env: { OPS_SWEEP_DRY_RUN: "1", OPS_GH_REPO: "o/r" } });
    assert.equal(rec.triggered, true);
    assert.equal(rec.n_collision_sources, 1);
    assert.equal(rec.gh_issue.status, "dry_run");
    assert.equal(rec.gh_issue.labels[0], "needs-triage");
    const artifact = JSON.parse(fs.readFileSync(path.join(dir, "08b-same-start-audit-exits.json"), "utf8"));
    assert.equal(artifact.phase, "emitted");
    assert.match(artifact.issue.body, /src_a: same_start_groups=1/);
    assert.equal(artifact.issue.labels[0], "needs-triage");
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test("runSameStartExits:无碰撞(rc=0 纯超阈降级)→不开票,exits 工件 phase=skip", async () => {
  const dir = tmpDir();
  try {
    const audit = { ok: true, rc: 0, stdout: "src_b: rows=5 keys=5 NO_SAME_START_GROUPS\nsrc_e: SKIPPED not audited: 9 > 4 bytes" };
    const rec = await runSameStartExits({ roundId: "2026-12-01-0400-health", audit, dir, env: {} });
    assert.equal(rec.triggered, false);
    assert.equal(rec.reason.includes("不开票"), true, `reason=${rec.reason}`);
    assert.equal(rec.n_oversize, 1);
    const artifact = JSON.parse(fs.readFileSync(path.join(dir, "08b-same-start-audit-exits.json"), "utf8"));
    assert.equal(artifact.phase, "skip");
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test("runSameStartExits:replay 重放零外发;审计面死(audit=null)降级 skip 不动作", async () => {
  const dir = tmpDir();
  try {
    const audit = { ok: true, rc: 0, stdout: "src_a: rows=2 keys=1 SAME_START_GROUPS=1" };
    const rec = await runSameStartExits({ roundId: "r", audit, dir, env: {}, replayOf: "r" });
    assert.equal(rec.triggered, false);
    assert.match(rec.reason, /replay_zero_emit/);
    const rec2 = await runSameStartExits({ roundId: "r2", audit: null, dir, env: {} });
    assert.equal(rec2.triggered, false);
    assert.match(rec2.reason, /same_start_audit_degraded/);
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test("runSameStartExits:emit 守卫——同轮 exits 工件已记 emitting → 不重发且不重写工件(全稿存活)", async () => {
  const dir = tmpDir();
  const p = path.join(dir, "08b-same-start-audit-exits.json");
  try {
    fs.writeFileSync(p, JSON.stringify({ phase: "emitting", round_id: "r" }, null, 2));
    const audit = { ok: true, rc: 0, stdout: "src_a: rows=2 keys=1 SAME_START_GROUPS=1" };
    const rec = await runSameStartExits({ roundId: "r", audit, dir, env: {} });
    assert.equal(rec.triggered, false);
    assert.match(rec.reason, /emit_guard/);
    assert.equal(JSON.parse(fs.readFileSync(p, "utf8")).phase, "emitting"); // 守卫不改写工件(终审修单 M4)
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

// ── ④ 步面:缺省关 = 双工件 skip 留痕 + 门旁路(名表闭包/selftest 同面)─────────
test("SAME_START_AUDIT 步缺省关:双工件 skip 留痕 + skipped(非 degraded)门旁路,零 spawn 零成本(#1127)", async () => {
  const dir = tmpDir();
  try {
    const ctx = { dir, roundId: "2026-12-01-0400-health", env: {}, state: {} }; // IP_RADAR_SAME_START_AUDIT 未设
    const r = await runStage(AUDIT_DEF, ctx);
    assert.match(r.skipped, /same_start_audit_disabled/); // #1127:开关未设=中性 skipped,不冒充 degraded
    assert.equal(r.degraded, undefined);
    assert.equal(r.skipGate, true);
    const audit = JSON.parse(fs.readFileSync(path.join(dir, "08b-same-start-audit.json"), "utf8"));
    assert.equal(audit.status, "skip");
    assert.match(audit.reason, /IP_RADAR_SAME_START_AUDIT 未设/);
    const exits = JSON.parse(fs.readFileSync(path.join(dir, "08b-same-start-audit-exits.json"), "utf8"));
    assert.equal(exits.phase, "skip");
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

// ── ⑤ 修批(评审必改 1/2 + 建议 2):开启路径产物 → 门必过;解析失败不持门;开票跨轮去重 ──
const AUDIT_DUR_MS = 1_195_000; // 开启路径计时面(实测 19:55 同量级;门只验数字不验值)

test("sameStartAuditArtifact:开启路径产物 → evalStageGate 必过;计数回算自洽;缺 dur_ms 即红(修批评审必改 1)", async () => {
  const dir = tmpDir();
  try {
    const stdout = "src_a: rows=2 keys=1 SAME_START_GROUPS=1\nsrc_b: rows=5 keys=5 NO_SAME_START_GROUPS\nsrc_e: SKIPPED not audited: 9 > 4 bytes";
    const { sources } = parseAuditStdout(stdout);
    const art = sameStartAuditArtifact({ roundId: "2026-12-01-0400-health", rc: 0, cmd: "nice -n 10 python scripts/audit_same_start.py", durMs: AUDIT_DUR_MS, sources });
    fs.writeFileSync(path.join(dir, "08b-same-start-audit.json"), JSON.stringify(art, null, 2));
    const rec = evalStageGate(AUDIT_DEF, { dir, roundId: "2026-12-01-0400-health" });
    assert.equal(rec.pass, true, `reason=${rec.reason}`); // 开启路径(审计真跑完)不再恒 infra 红
    assert.match(rec.reason, /rc=0/); // 门 reason 不再走恒真三元(dur_ms>=0 ? …),直接回显 rc
    // 计数回算哨顺手钉面:1 碰撞源 + 1 超阈降级
    assert.equal(art.n_collision_sources, 1);
    assert.equal(art.n_oversize, 1);
    // 变异面:去掉 dur_ms 写入 → 门红(同修前缺陷形状)
    const { dur_ms: _dropped, ...withoutDur } = art;
    fs.writeFileSync(path.join(dir, "08b-same-start-audit.json"), JSON.stringify(withoutDur, null, 2));
    const red = evalStageGate(AUDIT_DEF, { dir, roundId: "2026-12-01-0400-health" });
    assert.equal(red.pass, false);
    assert.match(red.reason, /rc\/dur_ms 缺席或非数字/);
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test("sameStartAuditArtifact:parse_reason 在场 → 门红不持门(修批评审必改 2:解析失败零碰撞不可当盘点全绿)", async () => {
  const dir = tmpDir();
  try {
    const art = sameStartAuditArtifact({ roundId: "r", rc: 0, cmd: "c", durMs: 1, sources: [], parseReason: "审计 stdout 零逐源行(形状漂移?),出口不动作" });
    assert.equal(art.parse_reason, "审计 stdout 零逐源行(形状漂移?),出口不动作");
    fs.writeFileSync(path.join(dir, "08b-same-start-audit.json"), JSON.stringify(art, null, 2));
    const rec = evalStageGate(AUDIT_DEF, { dir, roundId: "r" });
    assert.equal(rec.pass, false);
    assert.match(rec.reason, /解析失败/);
    // 对照:parseReason 缺省 null 不写键,同形状过门
    const ok = sameStartAuditArtifact({ roundId: "r", rc: 0, cmd: "c", durMs: 1, sources: [{ name: "s", rows: 1, keys: 1, same_start_groups: 0, status: "audited" }] });
    assert.ok(!("parse_reason" in ok));
    fs.writeFileSync(path.join(dir, "08b-same-start-audit.json"), JSON.stringify(ok, null, 2));
    assert.equal(evalStageGate(AUDIT_DEF, { dir, roundId: "r" }).pass, true);
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test("runSameStartExits:已有 open 同题工单 → 不建票,dedup_against 记 URL(修批评审建议 2·主裁①)", async () => {
  const dir = tmpDir();
  try {
    const calls = [];
    const exec = async (_cmd, argv) => {
      calls.push(argv);
      if (argv[0] === "search")
        return { stdout: JSON.stringify([{ number: 9, title: "[same-start-audit] 8 碰撞源(上轮)", url: "https://github.com/o/r/issues/9" }]) };
      throw new Error("ghIssueCreate 不该被调(去重命中即不外发)");
    };
    const audit = { ok: true, rc: 0, stdout: "src_a: rows=2 keys=1 SAME_START_GROUPS=1" };
    const rec = await runSameStartExits({ roundId: "r", audit, dir, env: { OPS_SWEEP_DRY_RUN: "" }, exec });
    assert.equal(rec.triggered, false);
    assert.equal(rec.dedup_against, "https://github.com/o/r/issues/9");
    assert.equal(rec.gh_issue.status, "skip");
    assert.match(rec.reason, /dedup_against/);
    assert.equal(calls.length, 1, "只有 search 一次,无 create");
    const artifact = JSON.parse(fs.readFileSync(path.join(dir, "08b-same-start-audit-exits.json"), "utf8"));
    assert.equal(artifact.phase, "skip");
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test("runSameStartExits:无 open 同题工单 → 照常开票(去重查询先行,create 在后);查询败=不知有无照旧开", async () => {
  const dir = tmpDir();
  try {
    const order = [];
    const exec = async (_cmd, argv) => {
      order.push(argv[0]);
      if (argv[0] === "search") return { stdout: "[]" };
      return { stdout: "https://github.com/o/r/issues/10\n" }; // ghIssueCreate 末行 URL 同形
    };
    const audit = { ok: true, rc: 0, stdout: "src_a: rows=2 keys=1 SAME_START_GROUPS=1" };
    const rec = await runSameStartExits({ roundId: "r", audit, dir, env: { OPS_SWEEP_DRY_RUN: "", OPS_GH_REPO: "o/r" }, exec });
    assert.equal(rec.triggered, true);
    assert.deepEqual(order, ["search", "issue"]); // ghIssueCreate argv[0]="issue"(argv=["issue","create",…])
    assert.equal(rec.gh_issue.status, "created");
    assert.equal(rec.gh_issue.issue_url, "https://github.com/o/r/issues/10");
    // 查询败(gh 缺席/限流抛错)→ 不知有无,照旧开(票面语义不破)
    const order2 = [];
    const execFail = async (_cmd, argv) => {
      order2.push(argv[0]);
      if (argv[0] === "search") { const e = new Error("gh: command not found"); e.code = 127; throw e; }
      return { stdout: "https://github.com/o/r/issues/11\n" };
    };
    const rec2 = await runSameStartExits({ roundId: "r2", audit, dir, env: { OPS_SWEEP_DRY_RUN: "" }, exec: execFail });
    assert.equal(rec2.triggered, true);
    assert.equal(rec2.gh_issue.status, "created");
    assert.deepEqual(order2, ["search", "issue"]);
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test("ghSearchOpenSameStartIssues:标题前缀过滤(命中 [same-start-audit] 前缀,其他 open 票不算)", async () => {
  const exec = async () => ({ stdout: JSON.stringify([
    { number: 3, title: "别的票", url: "https://github.com/o/r/issues/3" },
    { number: 5, title: "[same-start-audit] 1 碰撞源(x)", url: "https://github.com/o/r/issues/5" },
  ]) });
  const r = await ghSearchOpenSameStartIssues({ repo: "o/r", exec });
  assert.equal(r.url, "https://github.com/o/r/issues/5");
  const r2 = await ghSearchOpenSameStartIssues({ repo: "o/r", exec: async () => ({ stdout: "[]" }) });
  assert.equal(r2.url, null);
});
