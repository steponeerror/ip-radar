// test_daily_digest.mjs — daily-digest.mjs 纯函数面单测(#368;CI 面=ci.yml 单行,
// 同 scripts/test_*.mjs 律)。钉:信封解析/红项判定/两源合并/空数据日/行数帽/
// 双渲染(P1-2)/48h 终局补报带(P1-3)/缺 gates 红(P2-1)/push 退出码(P2-3)。
// 只测纯函数:ssh/文件 IO 面由装机冒烟(票面「手动触发一次真收 lark」)覆盖。
import test from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import {
  roundIdMs,
  inWindow,
  summarizeServerRound,
  parseLedgerRows,
  ledgerReadings,
  shadowNewRounds,
  summarizeEvolveRound,
  summarizeAddRound,
  collectRedItems,
  renderDigest,
  renderDigestPush,
  summarizeCadence,
  HEARTBEAT_RED_H,
  QUALITY_RED_H,
  pushExitCode,
  pushLark,
  splitScanBands,
  overdueRoundLines,
  plainClock,
  plainRedItem,
  discoverConversion,
  discoverConversionLine,
  candidateIssueFace,
  discoverCandidatesLines,
  discoverUnhandledCount,
  searchUnavailableStreak,
  parseSshSections,
  qualityMonthlyDirs,
  readQualityFace,
} from "./daily-digest.mjs";

// —— 轮 id 钟面与 24h 窗 ——

test("roundIdMs:服务器 id 按 UTC,本机 id 按 CST(-8h);坏形状 null", () => {
  assert.equal(roundIdMs("2026-11-20-1219-health"), Date.UTC(2026, 10, 20, 12, 19));
  assert.equal(roundIdMs("2026-11-20-1914-evolve", 480), Date.UTC(2026, 10, 20, 11, 14));
  assert.equal(roundIdMs("garbage"), null);
  assert.equal(roundIdMs(""), null);
});

test("inWindow:滚动 24h 边界(开区闭区)+ 时区偏移", () => {
  const now = Date.UTC(2026, 10, 20, 13, 0); // 21:00 CST
  assert.equal(inWindow("2026-11-20-0300-health", now), true); // 11:00 CST 今日
  assert.equal(inWindow("2026-11-19-2200-discover", now), true); // 06:00 CST 今日
  assert.equal(inWindow("2026-11-19-1200-health", now), false); // 昨午,窗外
  assert.equal(inWindow("2026-11-19-1301-health", now), true); // 恰窗内缘(now-24h+1min)
  assert.equal(inWindow("2026-11-19-1259-health", now), false);
  assert.equal(inWindow("2026-11-20-1914-evolve", now, { utcOffsetMin: 480 }), true); // 本机轮按 CST 面
  assert.equal(inWindow("2026-11-19-2159-evolve", now, { utcOffsetMin: 480 }), true); // 昨 21:59 CST(窗内缘=昨 21:00 CST)
  assert.equal(inWindow("2026-11-19-2059-evolve", now, { utcOffsetMin: 480 }), false); // 昨 20:59 CST=窗外
});

// —— 服务器轮信封(gates+exits)——

const gatesOk = { records: [{ name: "G_PROBE", pass: true }, { name: "G_VERIFY", pass: true }] };
const gatesFail = { records: [{ name: "G_PROBE", pass: true }, { name: "G_VERIFY", pass: false }] };
const exitsGreen = { triggered: false, findings_n: 0 };
const exitsRed = { triggered: true, findings_n: 2 };

test("summarizeServerRound:gates 全过=ok;败闸留名;缺 gates=null 不猜", () => {
  assert.deepEqual(summarizeServerRound("r1-health", gatesOk, exitsGreen, null, {}, { status: "done" }).ok, true); // #475:state 缺省不猜绿,须给终态
  const bad = summarizeServerRound("r2-health", gatesFail, null);
  assert.equal(bad.ok, false);
  assert.deepEqual(bad.failed_gates, ["G_VERIFY"]);
  const noGates = summarizeServerRound("r3-discover", null, null);
  assert.equal(noGates.ok, null);
  assert.equal(noGates.exits_triggered, false);
  assert.equal(summarizeServerRound("r4-health", gatesOk, exitsRed).findings_n, 2);
  assert.equal(summarizeServerRound("r4-health", gatesOk, exitsRed).exits_triggered, true);
});

// —— 台账行 ——

test("summarizeServerRound:中止且门全绿不算绿(#475);日报里是注记行不入红项(#430 同律)", () => {
  const r = summarizeServerRound("2026-11-20-0300-health", gatesOk, exitsGreen, null, {}, { status: "aborted" });
  assert.equal(r.ok, false, "中止且门全绿 ≠ 绿(#475 票面病)");
  assert.equal(r.status, "aborted");
  assert.equal(summarizeServerRound("r2", gatesFail, exitsGreen, null, {}, { status: "aborted" }).ok, false, "败闸的中止轮照旧 !ok");
  // 呈现面:不进红项(人为停非失败证据),摘要里单列「中止」注记行,不入绿账(分母同步排除)
  const server = { ...greenServer(), rounds: [{ round_id: "2026-11-20-0300-health", ok: false, status: "aborted", failed_gates: [], exits_triggered: false, findings_n: 0 }] };
  const reds = collectRedItems({ server, local: greenLocal() });
  assert.ok(!reds.some((x) => String(x).includes("2026-11-20-0300-health")), "门全绿的中止轮不进红项");
  const { body } = renderDigest({ dateLabel: "2026-11-20", server, local: greenLocal(), reds });
  assert.match(body, /- 服务器中止 1 轮:0300\(没跑完就被停了;不算绿/);
  assert.ok(!/- 健康 \d+\/1 /.test(body), "中止轮不入绿账(分母同步排除)");
  const push = renderDigestPush({ dateLabel: "2026-11-20", server, local: greenLocal(), reds });
  assert.match(push.body, /有 1 轮没跑完就被停了\(11-20 凌晨 03:00\(服务器时间\);不算正常/, "推送版中止行同标「(服务器时间)」(#475 返工建议 3)");
  // #475 返工(评审必须改 2):窗内轮全中止时「无轮」判在未过滤集合上,不出自相矛盾的无轮行
  assert.ok(!body.includes("当日无轮"), "窗内轮全中止≠当日无轮");
  assert.ok(!push.body.includes("今天没有轮跑"), "推送面同律:窗内轮全中止≠今天没有轮跑");
});

test("summarizeServerRound:门全绿但缺状态文件=ok null(#475 无证据不猜绿也不猜红);done 轮读数不变", () => {
  assert.equal(summarizeServerRound("r1-health", gatesOk, exitsGreen, null, {}, null).ok, null, "缺状态文件不猜绿");
  assert.equal(summarizeServerRound("r2-health", gatesOk, exitsGreen, null, {}, { status: "done" }).ok, true, "门全绿的 done 轮读数不变");
  assert.equal(summarizeServerRound("r3-health", gatesFail, exitsGreen, null, {}, null).ok, false, "缺状态文件不掩盖红门(失败证据不灭失)");
  assert.equal(summarizeServerRound("r4-health", null, exitsGreen, null, {}, { status: "done" }).ok, null, "缺 gates 照旧 null 不猜");
  assert.equal(summarizeServerRound("r5-health", gatesOk, exitsGreen, null, {}, { status: "failed" }).ok, false, "failed 终态不算绿");
  // #475 返工(评审必须改 1):gates_missing 区分「缺 gates」与「门全绿缺 state」——红项只收前者
  assert.equal(summarizeServerRound("r4b-health", null, exitsGreen).gates_missing, true, "缺 gates=gates_missing");
  assert.equal(summarizeServerRound("r1b-health", gatesOk, exitsGreen, null, {}, null).gates_missing, false, "门全绿缺 state≠gates_missing");
  // 红项层:门全绿缺 state(gates_missing=false)不进红项(不猜红);技术面以 ? 显形
  const gServer = { rounds: [{ round_id: "2026-11-20-0300-health", ok: null, status: null, failed_gates: [], gates_missing: false, exits_triggered: false, findings_n: 0 }] };
  const gReds = collectRedItems({ server: gServer, local: greenLocal() });
  assert.equal(gReds.length, 0, "门全绿缺 state 无证据,不进红项");
  const gDigest = renderDigest({ dateLabel: "2026-11-20", server: gServer, local: greenLocal(), reds: gReds });
  assert.match(gDigest.body, /- 健康 0\/1 绿:0300\?/, "缺 state 轮健康行 ? 显形");
});

const LEDGER = [
  "# 注释行不入",
  "| 日期 | 轮型 | model | 用量 | 备注 |",
  "|---|---|---|---|---|",
  "| 2026-11-20 | health | pipeline-real | in=8357 out=747 total=9104 cost=0.00162705 | pipeline:2026-11-20-0300-health |",
  "| 2026-11-20 | health | — | — | memory_peak_bytes=774287360(=轮始基线) |",
  "| 2026-11-20 | health | — | — | budget_monthly refused est=0.05 cap=30 |",
  "| 2026-11-19 | health | pipeline-real | in=1 out=1 cost=0.5 | pipeline:2026-11-19-2200-discover |",
].join("\n");

test("parseLedgerRows:cost/round_id 提取;memory 行两字段 null;拒跑留痕行标记", () => {
  const rows = parseLedgerRows(LEDGER);
  assert.equal(rows.length, 4); // 表头/分隔线 cells<5 或无 round 数据被滤
  const cost = rows.find((r) => r.round_id === "2026-11-20-0300-health");
  assert.equal(cost.cost_cny, 0.00162705);
  const mem = rows.find((r) => r.raw.includes("memory_peak"));
  assert.equal(mem.cost_cny, null);
  assert.equal(mem.round_id, null);
  const refused = rows.find((r) => r.refused);
  assert.equal(refused.date, "2026-11-20");
});

test("ledgerReadings:窗内按轮 id 集合;当月按日期列;拒跑按窗 UTC 日期", () => {
  const rows = parseLedgerRows(LEDGER);
  const rd = ledgerReadings(rows, {
    windowRoundIds: new Set(["2026-11-20-0300-health"]),
    windowDates: ["2026-11-20", "2026-11-19"],
    month: "2026-11",
  });
  assert.equal(rd.window_cost_cny, 0.00162705);
  assert.equal(rd.window_rows_n, 1);
  assert.equal(rd.month_cost_cny, 0.50162705); // 0.00162705+0.5(memory/拒跑行无 cost 不计)
  assert.equal(rd.refusals.length, 1);
  const rdOtherMonth = ledgerReadings(rows, {
    windowRoundIds: new Set(),
    windowDates: [],
    month: "2026-10",
  });
  assert.equal(rdOtherMonth.month_cost_cny, 0);
  assert.equal(rdOtherMonth.refusals.length, 0);
});

// —— #1653:日报区分「查重命中零外发」与「真没开票」+ 清单截断 ⚠ 同行透出 ——
test("summarizeServerRound:enqueue list_truncated 透传(#1653)", () => {
  assert.equal(summarizeServerRound("r1", { records: [] }, null, { issues_opened: 0, issues: [], list_truncated: true }).list_truncated, true);
  assert.equal(summarizeServerRound("r2", { records: [] }, null, { issues_opened: 0, issues: [] }).list_truncated, false);
  assert.equal(summarizeServerRound("r3", { records: [] }, null, null).list_truncated, false, "缺工件 = false 不猜");
});

test("renderDigest:查重命中零外发轮在日报里与零候选轮区分(#1653 ③);截断 ⚠ 同行透出(#1653 ②)", () => {
  const base = greenServerNoIssues();
  // 查重命中轮:issues_opened=0 但 issue_rows 有 exists/exists_closed 行
  const dedup = greenServerNoIssues({
    rounds: base.rounds.map((r) => r.round_id.endsWith("-discover")
      ? { ...r, issue_rows: [
          { candidate: "rdns", status: "exists" },
          { candidate: "old_one", status: "exists_closed" },
          { candidate: "net_err", status: "failed", title: "t", code: "gh_error", reason: "rate limit" },
          { candidate: "roster_hit", status: "rejected_roster", title: "t", issue_number: 1435 }, // review-1681 P2:排除面钉住——failed / rejected_roster 不算查重命中(票面只裁 exists / exists_closed)
        ] }
      : r),
  });
  const reds = collectRedItems({ server: dedup, local: greenLocal() });
  const { body } = renderDigest({ dateLabel: "2026-11-20", server: dedup, local: greenLocal(), reds });
  assert.match(body, /发现轮 issue 0 张\(查重命中 2 条:已有票\/此前裁过,未重开\)/, "技术面区分查重命中");
  // 大白话面在 renderDigestPush(#690 起两形;technical = renderDigest)
  const { body: push } = renderDigestPush({ dateLabel: "2026-11-20", server: dedup, local: greenLocal(), reds });
  assert.match(push, /查重命中 2 条:这些候选已有票或此前裁过/, "大白话面区分查重命中");
  // 截断告警:issue_rows 同样在场 + list_truncated
  const trunc = greenServerNoIssues({
    rounds: base.rounds.map((r) => r.round_id.endsWith("-discover")
      ? { ...r, list_truncated: true, issue_rows: [{ candidate: "rdns", status: "exists" }] } : r),
  });
  const { body: body2 } = renderDigest({ dateLabel: "2026-11-20", server: trunc, local: greenLocal(), reds });
  const { body: push2 } = renderDigestPush({ dateLabel: "2026-11-20", server: trunc, local: greenLocal(), reds });
  assert.match(body2, /查重清单分页到上限被截断/, "技术面截断 ⚠");
  assert.match(push2, /查重时票清单被截断/, "大白话面截断 ⚠");
  // 对照:零候选轮(无 issue_rows)仍出旧词面,不带查重措辞
  const { body: body3 } = renderDigest({ dateLabel: "2026-11-20", server: base, local: greenLocal(), reds });
  assert.match(body3, /发现轮 issue 0 张(?!.*查重命中)/);
});

// —— 发现轮 issue 开票读数(#384;enqueue-issues.json 直读,字段名与轮信封 issues_opened 同名) ——

test("summarizeServerRound:enqueue 工件读 issues_opened/issues_failed/候选名单;缺工件(健康轮/旧发现轮)=0", () => {
  const enqueue = { issues_opened: 2, issues_failed: 1,
    issues: [{ candidate: "rdns", status: "created", issue_url: "https://github.com/x/1" }, { candidate: "quality_cand", status: "created" }, { candidate: "dead_cand", status: "failed", code: "gh_error", reason: "…" }] };
  const r = summarizeServerRound("2026-11-22-2200-discover", { records: [] }, null, enqueue, {}, { status: "done" });
  assert.equal(r.ok, true);
  assert.equal(r.issues_opened, 2);
  assert.equal(r.issues_failed, 1);
  assert.deepEqual(r.issue_candidates, ["rdns", "quality_cand"], "只计 created 面(failed 不入名单)");
  const h = summarizeServerRound("2026-11-22-0300-health", { records: [] }, null, null);
  assert.equal(h.issues_opened, 0);
  assert.deepEqual(h.issue_candidates, []);
});

// —— #528:发现轮转化四数 + needs 面留痕 ——

const convArtifacts = {
  scan: { round_id: "d", needs_file: "missing (/app/doc/NEEDS.md)", sources_dir: "missing (/app/backend/ipdb/_sources)", candidates: [] },
  shortlist: { candidates: [{ name: "a" }, { name: "b" }] },
  d4: { n_enqueued: 1, n_skipped: 2 },
  budget: { readings: { discover_channels: { channels: {
    web_search: { calls: 6, ok: 5, failed: 1, blocked: 0 },
    web_read: { calls: 8, ok: 7, failed: 1, blocked: 0 },
  }, calls_total: 14, blocked_total: 0 } } },
};

test("discoverConversion:四数真源(通道计数/入围/入队)+ needs 留痕透传+缺件名单(#528)", () => {
  const c = discoverConversion(convArtifacts);
  assert.deepEqual([c.search, c.reads, c.candidates, c.enqueued], [6, 8, 2, 1]);
  assert.equal(c.needs_file_missing, "missing (/app/doc/NEEDS.md)");
  assert.equal(c.sources_dir_missing, "missing (/app/backend/ipdb/_sources)", "#584:registry 面缺目录透传");
  assert.deepEqual(c.missing, [], "三件齐=缺件名单空");
  const empty = discoverConversion({});
  assert.deepEqual([empty.search, empty.reads, empty.candidates, empty.enqueued], [0, 0, 0, 0], "缺工件数值面退零(渲染面不写四个 0,见行测试)");
  assert.deepEqual(empty.missing, ["09-budget.json", "d2-shortlist.json", "d4-enqueue.json"], "缺件名单逐件点名(#528 返工评审建议 1)");
  const partial = discoverConversion({ shortlist: { candidates: [] }, d4: { n_enqueued: 0 } });
  assert.deepEqual(partial.missing, ["09-budget.json"], "缺通道真源单件点名(旧轮无 discover_channels 形同判缺)");
  assert.equal(empty.needs_file_missing, null);
  assert.equal(empty.sources_dir_missing, null, "#584:面在场/缺席时 registry 留痕=null");
});

test("summarizeServerRound:发现轮挂 discover_conv;健康轮不挂;旧发现轮缺工件=零面(#528)", () => {
  const d = summarizeServerRound("2026-11-22-2200-discover", { records: [] }, null, null, convArtifacts);
  assert.equal(d.discover_conv.search, 6);
  const h = summarizeServerRound("2026-11-22-0300-health", { records: [] }, null, null, convArtifacts);
  assert.equal(h.discover_conv, undefined, "健康轮不挂转化面");
  const old = summarizeServerRound("2026-11-22-2200-discover", { records: [] }, null, null);
  assert.deepEqual(old.discover_conv, { search: 0, reads: 0, candidates: 0, enqueued: 0, missing: ["09-budget.json", "d2-shortlist.json", "d4-enqueue.json"], needs_file_missing: null, sources_dir_missing: null });
});

test("discoverConversionLine:四数行+needs ⚠ 同行;零候选照实「候选 0」;缺件=⚠ 不写四数;健康轮=null(#528+返工)", () => {
  const r = summarizeServerRound("2026-11-22-2200-discover", { records: [] }, null, null, convArtifacts);
  assert.equal(discoverConversionLine(r),
    "搜 6 次,读 8 页,候选 2 条,入队 1 条;⚠ NEEDS.md 读不到(/app/doc/NEEDS.md);⚠ 已接源目录读不到(/app/backend/ipdb/_sources)"); // 返工建议 4:去 missing 前缀不套括号;#584:registry 缺目录同行留痕
  const zero = discoverConversionLine(summarizeServerRound("2026-11-22-2200-discover", { records: [] }, null, null,
    { budget: { readings: { discover_channels: { channels: { web_search: { calls: 3, ok: 3, failed: 0, blocked: 0 } } } } }, shortlist: { candidates: [] }, d4: { n_enqueued: 0 } }));
  assert.match(zero, /搜 3 次,读 0 页,候选 0 条/);
  assert.ok(!zero.includes("⚠"), "无留痕不带 ⚠");
  const missingArt = discoverConversionLine(summarizeServerRound("2026-11-22-2200-discover", { records: [] }, null, null, {}));
  assert.match(missingArt, /⚠ 转化读数读不到\(缺 09-budget\.json、d2-shortlist\.json、d4-enqueue\.json;轮没跑完或采集出错\)/, "缺件行不写四 0(返工建议 1)");
  assert.ok(!missingArt.includes("搜 0 次"), "缺件行不得出现四个 0");
  assert.equal(discoverConversionLine(summarizeServerRound("2026-11-22-0300-health", { records: [] }, null, null, convArtifacts)), null);
  assert.equal(discoverConversionLine(null), null);
});

// —— #563 发现轮候选节 ——

const candFixture = { candidates: [
  { candidate: "rdns", name: "rDNS 主机名", url: "https://ip.thc.org", source_channel: "needs", quote: "q", evidence_ptr: "NEEDS.md:L14",
    exclusivity_estimate: 0.42, notes: "缺口:反解析维度无本地源", classification: "enqueued", reasons: [],
    gates: { exclusivity: { verdict: "pass", detail: "估值 0.42 ≥ 0.25" }, stale: { verdict: "unmeasured", detail: "发现轮不下载" },
      publisher: { verdict: "pass", detail: "无重合" }, echo: { verdict: "flag", detail: "同上游根:ip.thc.org(名册源 x)" } } },
  { candidate: "carrier", name: "carrier / is_isp", url: null, source_channel: "needs", quote: null, evidence_ptr: "NEEDS.md:L17",
    exclusivity_estimate: null, notes: "无 URL", classification: "flagged", reasons: ["exclusivity"], gates: null },
] };

test("discoverCandidatesLines 有候选:名称+链接+独占率+四道门门果+逐条状态+点头办法适用范围;renderDigest 出节(#563;#960 修批 P1-3)", () => {
  const r = summarizeServerRound("2026-11-22-2200-discover", { records: [] }, null, null, { ...convArtifacts, cands: candFixture });
  assert.equal(r.discover_candidates.length, 2, "清单件直传面挂 discover_candidates");
  const lines = discoverCandidatesLines(r);
  assert.match(lines[0], /发现轮候选\(最近一轮 2200\):2 条/, "头行去「待所有者筛」(#958 起入队即自动开工单)");
  assert.ok(lines.some((l) => l.includes("rDNS 主机名") && l.includes("https://ip.thc.org") && l.includes("独占率 0.42")), "名称+链接+独占率");
  assert.ok(lines.some((l) => l.includes("独占率 PASS") && l.includes("停更 未量") && l.includes("回声 FLAG")), "四道门门果入行");
  assert.ok(lines.some((l) => l.includes("(FLAG 面)")), "#358 FLAG 面标注");
  assert.ok(lines.some((l) => l.includes("点头办法(只为旧轮补开/开关 OPS_DISCOVER_AUTO_ISSUE=0 关闭时)") && l.includes("selected.txt") && l.includes("SHADOW-RUNBOOK")), "点头办法行带适用范围+选中文件路径(#960 修批 P1-3)");
  const server = { ...greenServer(), rounds: [r] };
  const { body } = renderDigest({ dateLabel: "2026-11-22", server, local: greenLocal(), reds: [] });
  assert.match(body, /发现轮候选\(最近一轮 2200\):2 条/, "日报出候选节");
  assert.match(body, /selected\.txt/);
  const push = renderDigestPush({ dateLabel: "2026-11-22", server, local: greenLocal(), reds: [] });
  assert.match(push.body, /发现轮有 2 条候选,入队即自动开工单:rDNS 主机名、carrier \/ is_isp/, "推送面大白话一行(#960 修批 P1-3)");
  assert.match(push.body, /selected\.txt 点头只为旧轮补开或关闭自动开票时有效/, "推送面点头办法适用范围");
});

test("#960 修批 P1-3 候选逐条状态(created/exists/exists_closed/failed 带链接或原因)+未处理轮数真口径", () => {
  const enqueue = { issues_opened: 1, issues_failed: 1, issues: [
    { candidate: "rdns", status: "created", issue_url: "https://github.com/steponeerror/ip-radar/issues/21" },
    { candidate: "carrier", status: "failed", reason: "gh: rate limit", code: "gh_error" },
  ] };
  const r = summarizeServerRound("2026-11-22-2200-discover", { records: [] }, null, enqueue, { ...convArtifacts, cands: candFixture });
  const lines = discoverCandidatesLines(r);
  assert.ok(lines.some((l) => l.includes("rDNS 主机名") && l.includes("已开工单 https://github.com/steponeerror/ip-radar/issues/21")), "created 带链接");
  assert.ok(lines.some((l) => l.includes("carrier / is_isp") && l.includes("开败(原因:gh: rate limit)")), "failed 带原因");
  // exists / exists_closed 两态各一行
  const rows2 = [
    { candidate: "rdns", status: "exists", issue_url: "https://github.com/steponeerror/ip-radar/issues/9" },
    { candidate: "carrier", status: "exists_closed", issue_url: "https://github.com/steponeerror/ip-radar/issues/5", state: "closed" },
  ];
  const lines2 = discoverCandidatesLines({ ...r, issue_rows: rows2 });
  assert.ok(lines2.some((l) => l.includes("已有未关票 https://github.com/steponeerror/ip-radar/issues/9")), "exists 带链接");
  assert.ok(lines2.some((l) => l.includes("此前裁过(已关票)https://github.com/steponeerror/ip-radar/issues/5")), "exists_closed 带链接(此前裁过)");
  // 未处理候选数:created/exists/exists_closed 算已处理;failed 算待处理
  assert.equal(discoverUnhandledCount(r), 1, "carrier failed = 未处理 1");
  assert.equal(discoverUnhandledCount({ ...r, issue_rows: rows2 }), 0, "exists/exists_closed 均已处理,归零(不再每天 +1)");
  assert.equal(discoverUnhandledCount({ ...r, issue_rows: [] }), 2, "旧轮无 issues 行=全部未处理(如实待筛)");
});

test("discoverCandidatesLines 无候选/缺清单件/健康轮:如实「本轮无候选」;健康轮不出节(#563)", () => {
  // 旧发现轮缺 candidates.json(cands=null)→ 空数组 → 本轮无候选
  const old = summarizeServerRound("2026-11-22-2200-discover", { records: [] }, null, null, convArtifacts);
  assert.deepEqual(old.discover_candidates, []);
  assert.match(discoverCandidatesLines(old)[0], /本轮无候选/);
  const { body } = renderDigest({ dateLabel: "2026-11-22", server: { ...greenServer(), rounds: [old] }, local: greenLocal(), reds: [] });
  assert.match(body, /本轮无候选/);
  // 健康轮:不出节(discover_candidates 不挂)
  const h = summarizeServerRound("2026-11-22-0300-health", { records: [] }, null, null, { cands: candFixture });
  assert.equal(h.discover_candidates, undefined);
  assert.deepEqual(discoverCandidatesLines(h), []);
  assert.ok(!renderDigest({ dateLabel: "2026-11-22", server: { ...greenServer(), rounds: [h] }, local: greenLocal(), reds: [] }).body.includes("发现轮候选"));
});

// —— 影子零增轮 ——

test("shadowNewRounds:cutoff 后增轮被抓,恰 cutoff 与更早不算", () => {
  const ids = ["2026-11-19-1940-health", "2026-11-20-1140-health", "2026-11-20-1219-health"];
  assert.deepEqual(shadowNewRounds(ids), ["2026-11-20-1219-health"]);
  assert.deepEqual(shadowNewRounds(["2026-11-20-0340-health"]), []);
  assert.deepEqual(shadowNewRounds([]), []);
});

// —— 演化/fleet 轮 ——

test("summarizeEvolveRound:ok/error.code;无信封=null", () => {
  assert.equal(summarizeEvolveRound({ ok: true, round_id: "r" }).ok, true);
  const bad = summarizeEvolveRound({ ok: false, round_id: "r", error: { code: "cards_missing" } });
  assert.equal(bad.ok, false);
  assert.equal(bad.code, "cards_missing");
  assert.equal(summarizeEvolveRound(null).ok, null);
  // 在跑轮占位对象(仅 round_id,无 ok 键)=未收口,不算红(readLocalFace 路径)
  const inFlight = summarizeEvolveRound({ round_id: "2026-11-20-1914-evolve" });
  assert.equal(inFlight.ok, null);
  assert.equal(inFlight.round_id, "2026-11-20-1914-evolve");
});

test("summarizeAddRound:failed 态或败闸=!ok;running+全过=ok;缺 gates=null", () => {
  assert.equal(summarizeAddRound("a-add", { status: "failed" }, gatesOk).ok, false);
  assert.equal(summarizeAddRound("a-add", { status: "running" }, gatesFail).ok, false);
  assert.equal(summarizeAddRound("a-add", { status: "running" }, gatesOk).ok, true);
  assert.equal(summarizeAddRound("a-add", null, null).ok, null);
  const adm = { status: "running", monthly_admission: { ok: false, spend: 29.96, est: 0.05, cap: 30 } };
  assert.equal(summarizeAddRound("a-add", adm, gatesOk).monthly_admission.ok, false);
});

// #430 口径(监督者定,用户可推翻):中止不算 ok——门全绿的中止轮此前被算绿(票面病);
// ok=false 且由 renderDigest/collectRedItems 单列「中止」行呈现(不判红:中止=人为停,
// 非失败证据;败闸照旧红,闸红是失败证据不因中止灭失)。
test("summarizeAddRound:aborted 不算 ok(#430)", () => {
  assert.equal(summarizeAddRound("a-add", { status: "aborted" }, gatesOk).ok, false);
  assert.equal(summarizeAddRound("a-add", { status: "aborted" }, gatesFail).ok, false, "败闸的中止轮照旧 !ok");
});

test("renderDigest/collectRedItems/renderDigestPush:中止轮单列「中止」行,不入绿账不判红(#430)", () => {
  const mk = (id, status, gates, ok) => ({ round_id: id, ok, status, failed_gates: gates, monthly_admission: null });
  const local = greenLocal({ add_rounds: [
    mk("2026-11-20-1000-add", "done", [], true),
    mk("2026-11-20-1100-add", "aborted", [], false),
  ] });
  const server = greenServer();
  const reds = collectRedItems({ server, local });
  assert.equal(reds.length, 0, "中止(gates 全绿)不判红——单列行呈现,不进 ⚠ 计数");
  const { body } = renderDigest({ dateLabel: "2026-11-20", server, local, reds });
  assert.match(body, /fleet add 1\/1 绿:1000✓/, "绿账分母不含中止轮");
  assert.match(body, /fleet add 中止 1 轮:1100/, "中止单列一行(#430)");
  assert.ok(!body.includes("1100✗") && !body.includes("1100?"), "中止轮不入绿行标记列");
  const push = renderDigestPush({ dateLabel: "2026-11-20", server, local, reds });
  assert.match(push.body, /自动加源 1\/1 成功:10:00✓/);
  assert.match(push.body, /有 1 轮没跑完就被停了/, "推送版同面单列(大白话)");
  // 败闸的中止轮仍红(证据面:闸红不因中止灭失)
  const local2 = greenLocal({ add_rounds: [mk("2026-11-20-1200-add", "aborted", ["G_VERIFY"], false)] });
  const reds2 = collectRedItems({ server: greenServer(), local: local2 });
  assert.equal(reds2.length, 1);
  assert.match(reds2[0], /fleet 2026-11-20-1200-add !ok\(status=aborted;闸败:G_VERIFY\)/);
  // 跨窗旧带同律(评审 P1-1:改前门全绿的中止轮次日会出一条假红项,推送文案还说成「失败」)
  const od = overdueRoundLines("fleet", [
    mk("2026-11-19-1100-add", "aborted", [], false),
    mk("2026-11-19-1200-add", "aborted", ["G_VERIFY"], false),
    mk("2026-11-19-1300-add", "failed", [], false),
  ]);
  assert.deepEqual(od.reds, [
    "fleet 2026-11-19-1200-add 终局 !ok(G_VERIFY)(跨窗补报)",
    "fleet 2026-11-19-1300-add 终局 !ok(status=failed)(跨窗补报)",
  ], "门全绿的中止轮不进红项;有没过的门的中止轮和失败轮照旧红");
  assert.equal(od.notes.length, 1);
  assert.match(od.notes[0], /fleet 2026-11-19-1100-add 已中止/);
});

// —— 红项判定(两源合并)——

test("collectRedItems:票面四类+影子+读取失败,逐条留轮 id;全绿为空", () => {
  const reds = collectRedItems({
    server: {
      error: "ssh: connect timed out",
      rounds: [
        { round_id: "2026-11-20-0300-health", ok: false, failed_gates: ["G_VERIFY"], exits_triggered: false, findings_n: 0 },
        { round_id: "2026-11-20-1100-health", ok: true, failed_gates: [], exits_triggered: true, findings_n: 3 },
      ],
      refusals: [{ date: "2026-11-20", raw: "| 2026-11-20 | health | — | — | budget_monthly refused est=0.05 cap=30 |" }],
      shadow_new: ["2026-11-20-1219-health"],
    },
    local: {
      evolve: {
        halted: true,
        stall_rounds: 1,
        last_round_id: "2026-11-19-1915-evolve",
        spend_total_cny: 26.19,
        rounds: [{ round_id: "2026-11-20-1914-evolve", ok: false, code: "cards_missing" }],
      },
      add_rounds: [
        { round_id: "2026-11-20-1000-add", ok: false, status: "failed", failed_gates: ["G_VERIFY"], monthly_admission: null },
        { round_id: "2026-11-20-1100-add", ok: true, status: "running", failed_gates: [], monthly_admission: { ok: false, spend: 29.96, est: 0.05, cap: 30 } },
      ],
    },
  });
  const joined = reds.join("\n");
  assert.match(joined, /服务器面读取失败/);
  assert.match(joined, /2026-11-20-0300-health 信封 !ok/);
  assert.match(joined, /finding 出口触发\(findings=3\)/);
  assert.match(joined, /拒启触帽留痕/);
  assert.match(joined, /影子树增轮/);
  assert.match(joined, /演化已熄火/);
  assert.match(joined, /演化轮 2026-11-20-1914-evolve !ok\(cards_missing\)/);
  assert.match(joined, /fleet 2026-11-20-1000-add !ok/);
  assert.match(joined, /fleet 月帽拒启/);
  assert.equal(collectRedItems({ server: { rounds: [] }, local: { evolve: { rounds: [] }, add_rounds: [] } }).length, 0);
});

test("collectRedItems:演化花费超帽(缺省帽 200)", () => {
  const reds = collectRedItems({
    server: {},
    local: { evolve: { spend_total_cny: 261.86, rounds: [] }, add_rounds: [] },
  });
  assert.equal(reds.length, 1);
  assert.match(reds[0], /超月帽 ¥200/);
});

// —— 渲染:两源合并 / 空数据日 / 行数帽 ——

const greenServer = (over = {}) => ({
  error: null,
  rounds: [
    { round_id: "2026-11-20-0300-health", ok: true, failed_gates: [], exits_triggered: false, findings_n: 0 },
    { round_id: "2026-11-20-1100-health", ok: true, failed_gates: [], exits_triggered: false, findings_n: 0 },
    { round_id: "2026-11-20-2200-discover", ok: true, failed_gates: [], exits_triggered: false, findings_n: 0, issues_opened: 1, issues_failed: 0, issue_candidates: ["gaoyifan_cn_ip"] },
  ],
  ledger: { window_cost_cny: 0.0032, month_cost_cny: 0.0049 },
  refusals: [],
  shadow_new: [],
  missed_note: null,
  ...over,
});
// #384 issue 0 张面(缺省夹具带 1 张,单独钉两态;旧 propose_rows 面退役)
const greenServerNoIssues = (over = {}) => greenServer({
  rounds: greenServer().rounds.map((r) => ({ ...r, issues_opened: 0, issues_failed: 0, issue_candidates: [] })),
  ...over,
});
const greenLocal = (over = {}) => ({
  evolve: {
    halted: false,
    stall_rounds: 1,
    last_round_id: "2026-11-19-1915-evolve",
    spend_total_cny: 26.19,
    rounds: [{ round_id: "2026-11-20-1914-evolve", ok: null, code: null }],
  },
  add_rounds: [
    {
      round_id: "2026-11-20-1000-add",
      ok: true,
      status: "running",
      failed_gates: [],
      monthly_admission: { ok: true, spend: 0.31, est: 0.05, cap: 30 },
    },
  ],
  ...over,
});

test("renderDigest:两源合并出稿,≤30 行,绿日标题无 ⚠", () => {
  const reds = collectRedItems({ server: greenServer(), local: greenLocal() });
  const { title, body } = renderDigest({ dateLabel: "2026-11-20", server: greenServer(), local: greenLocal(), reds });
  assert.equal(reds.length, 0);
  assert.equal(title, "ip-radar 日报 2026-11-20");
  assert.match(body, /健康 2\/2 绿:0300✓ 1100✓/);
  assert.match(body, /发现 1\/1 绿:2200✓/);
  assert.match(body, /发现轮 issue 1 张\(needs-triage\):gaoyifan_cn_ip/);
  assert.match(body, /影子树零增轮/);
  assert.match(body, /演化:未熄火\(stall=1\),当日轮 1914\(无信封,未收口\);花费 ¥26\.19\/¥200/);
  assert.match(body, /fleet add 1\/1 绿:1000✓;月帽 ¥0\.31\/¥30/);
  assert.ok(body.split("\n").length <= 30, `行数 ${body.split("\n").length}`);
});

test("renderDigest/renderDigestPush:发现轮转化行(最近一轮;技术面+大白话面;≤30 行)#528", () => {
  const server = greenServer();
  const dr = server.rounds.find((r) => r.round_id.endsWith("-discover"));
  Object.assign(dr, { discover_conv: { search: 6, reads: 8, candidates: 0, enqueued: 0, needs_file_missing: null } });
  const local = greenLocal();
  const reds = collectRedItems({ server, local });
  const { body } = renderDigest({ dateLabel: "2026-11-20", server, local, reds });
  assert.match(body, /- 发现轮转化\(最近一轮 2200\):搜 6 次,读 8 页,候选 0 条,入队 0 条/);
  assert.ok(body.split("\n").length <= 30, `行数 ${body.split("\n").length}`);
  const push = renderDigestPush({ dateLabel: "2026-11-20", server, local, reds });
  assert.match(push.body, /发现轮转化\(最近一轮 22:00[^)]*\):搜了 6 次网、读了 8 页,选出候选 0 条、入队 0 条/);
  // needs 缺文件留痕同行 ⚠(两渲染面;返工建议 4:只露路径,去 missing 前缀不括号套括号)
  Object.assign(dr, { discover_conv: { search: 0, reads: 0, candidates: 0, enqueued: 0, missing: [], needs_file_missing: "missing (/app/doc/NEEDS.md)" } });
  const reds2 = collectRedItems({ server, local });
  assert.ok(reds2.some((x) => x === "2026-11-20-2200-discover NEEDS.md 读不到(/app/doc/NEEDS.md)"), "needs 缺文件进红项(返工建议 2)");
  const tech = renderDigest({ dateLabel: "2026-11-20", server, local, reds: reds2 });
  assert.match(tech.body, /⚠ NEEDS\.md 读不到\(\/app\/doc\/NEEDS\.md\)/);
  const plain = renderDigestPush({ dateLabel: "2026-11-20", server, local, reds: reds2 });
  assert.match(plain.body, /需求清单\(NEEDS\.md\)读不到\(\/app\/doc\/NEEDS\.md\)/);
  assert.match(plain.body, /⚠ 需求清单[\s\S]*登服务器看 \/app\/doc\/NEEDS\.md 在不在/, "push 版红项两件套带下一步(返工建议 2)");
  // #584:registry 面缺目录=红项 + push 版大白话两件套(下一步查容器里 /app/backend/ipdb/_sources 在不在)
  Object.assign(dr, { discover_conv: { search: 0, reads: 0, candidates: 0, enqueued: 0, missing: [], needs_file_missing: null, sources_dir_missing: "missing (/app/backend/ipdb/_sources)" } });
  const reds3 = collectRedItems({ server, local });
  assert.ok(reds3.some((x) => x === "2026-11-20-2200-discover 已接源目录读不到(/app/backend/ipdb/_sources)"), "registry 缺目录进红项(#584)");
  const tech3 = renderDigest({ dateLabel: "2026-11-20", server, local, reds: reds3 });
  assert.match(tech3.body, /⚠ 已接源目录读不到\(\/app\/backend\/ipdb\/_sources\)/);
  const plain3 = renderDigestPush({ dateLabel: "2026-11-20", server, local, reds: reds3 });
  assert.match(plain3.body, /已接源目录读不到\(\/app\/backend\/ipdb\/_sources\)/, "叫法统一「已接源目录」(返工评审建议 1)");
  assert.match(plain3.body, /⚠ 已接源[\s\S]*查容器里 \/app\/backend\/ipdb\/_sources 在不在/, "push 版红项两件套带下一步(#584)");
});

test("#1632 评审 P2:NO-SEARCH ⚠ 行尾 + 连续轮数汇总 + GFLEDGER 解析", () => {
  assert.deepEqual(searchUnavailableStreak([]), 0);
  assert.deepEqual(searchUnavailableStreak([{ family: "pass" }, { family: "search_unavailable" }, { family: "search_unavailable" }]), 2, "尾部同族连续行(与轮写侧 tailStreak 同口径)");
  assert.deepEqual(searchUnavailableStreak([{ family: "search_unavailable" }, { family: "other" }]), 0);
  const sample = ["__ROUNDS__", "__GFLEDGER__", '{"rows":[{"round_id":"r","family":"search_unavailable"}]}', "__LEDGER__", ""].join("\n");
  const sec = parseSshSections(sample);
  assert.ok(Array.isArray(sec.get("GFLEDGER")) && JSON.parse(sec.get("GFLEDGER").join("\n")).rows.length === 1, "GFLEDGER 节解析");
  const server = greenServer();
  const dr = server.rounds.find((r) => r.round_id.endsWith("-discover"));
  Object.assign(dr, { discover_conv: { search: 0, reads: 0, candidates: 0, enqueued: 0, missing: [], needs_file_missing: null, sources_dir_missing: null, search_unavailable: true } });
  const local = greenLocal();
  const reds = collectRedItems({ server, local });
  // 单轮:只 ⚠ 行尾,不重复报数
  const one = renderDigest({ dateLabel: "2026-11-20", server, local, reds });
  assert.match(one.body, /⚠ 搜索全败\(NO-SEARCH,跳过 shortlist 模型调用\)/);
  assert.ok(!one.body.includes("已连续"), "streak<2 不出汇总行");
  // 连续 ≥2 轮:汇总行显形
  server.no_search_streak = 3;
  const multi = renderDigest({ dateLabel: "2026-11-20", server, local, reds });
  assert.match(multi.body, /已连续 3 轮 NO-SEARCH/);
});

test("plainRedItem:NEEDS.md 读不到红项大白话两件套(#528 返工建议 2)", () => {
  const plain = plainRedItem("2026-11-20-2200-discover NEEDS.md 读不到(/app/doc/NEEDS.md)", "2026-11-20");
  assert.match(plain, /需求清单 NEEDS\.md 读不到\(\/app\/doc\/NEEDS\.md\)/);
  assert.match(plain, /登服务器看 \/app\/doc\/NEEDS\.md 在不在/);
  assert.match(plain, /镜像没带进去/);
});

test("plainRedItem:已接源目录读不到红项大白话两件套(#584)", () => {
  const plain = plainRedItem("2026-11-20-2200-discover 已接源目录读不到(/app/backend/ipdb/_sources)", "2026-11-20");
  assert.match(plain, /已接源目录读不到\(\/app\/backend\/ipdb\/_sources\)/, "叫法统一「已接源目录」(返工评审建议 1)");
  assert.match(plain, /查容器里 \/app\/backend\/ipdb\/_sources 在不在/, "下一步=查容器里目录在不在(票面大白话)");
  assert.match(plain, /镜像没带进去/);
});

test("parseSshSections:手写 ssh 样本七标记逐节对号(#528 返工建议 7;#475 增 STATE,#563 增 CANDS)", () => {
  // 样本=SSH_INNER 协议形:节头(__ROUNDS__/__LEDGER__/__SHADOW__)+ 逐轮九内容标记
  // (ROUND/GATES/STATE/EXITS/ENQUEUE/D1/D2/D4/CANDS/BUDGET;健康轮四件=空串)。JSON 坋 tr -d "\n" 压单行。
  const sample = [
    "__ROUNDS__",
    "2026-11-19-2200-discover",
    "2026-11-20-0300-health",
    "__ROUND__2026-11-19-2200-discover",
    '__GATES__{"records":[{"name":"G_SCAN","pass":true}]}',
    '__STATE__{"status":"done"}',
    '__EXITS__{"triggered":false,"findings_n":0}',
    '__ENQUEUE__{"issues_opened":1,"issues":[{"candidate":"rdns","status":"created"}]}',
    '__D1__{"candidates":[],"needs_file":"missing (/app/doc/NEEDS.md)"}',
    '__D2__{"candidates":[{"name":"rdns"}]}',
    '__D4__{"n_enqueued":1,"n_skipped":0}',
    '__CANDS__{"n":1,"candidates":[{"candidate":"rdns","name":"rDNS 主机名"}]}',
    '__BUDGET__{"readings":{"discover_channels":{"channels":{"web_search":{"calls":6}}}}}',
    "__ROUND__2026-11-20-0300-health",
    '__GATES__{"records":[]}',
    "__STATE__",
    "__EXITS__",
    "__ENQUEUE__",
    "__D1__",
    "__D2__",
    "__D4__",
    "__CANDS__",
    "__BUDGET__",
    "__LEDGER__",
    "| 2026-11-20 | discover | m | cost=0.5 | pipeline:2026-11-19-2200-discover |",
    "__SHADOW__",
  ].join("\n");
  const sec = parseSshSections(sample);
  const d = sec.get("ROUND:2026-11-19-2200-discover");
  assert.equal(JSON.parse(d.gates).records[0].name, "G_SCAN", "GATES 标记");
  assert.equal(JSON.parse(d.state).status, "done", "STATE 标记(#475 终态真源)");
  assert.equal(JSON.parse(d.exits).findings_n, 0, "EXITS 标记");
  assert.equal(JSON.parse(d.enqueue).issues_opened, 1, "ENQUEUE 标记");
  assert.equal(JSON.parse(d.d1).needs_file, "missing (/app/doc/NEEDS.md)", "D1 标记");
  assert.equal(JSON.parse(d.d2).candidates.length, 1, "D2 标记");
  assert.equal(JSON.parse(d.d4).n_enqueued, 1, "D4 标记");
  assert.equal(JSON.parse(d.cands).n, 1, "CANDS 标记(#563 候选清单件)");
  assert.equal(JSON.parse(d.budget).readings.discover_channels.channels.web_search.calls, 6, "BUDGET 标记");
  const h = sec.get("ROUND:2026-11-20-0300-health");
  assert.equal(h.gates, '{"records":[]}', "健康轮 gates 照读");
  assert.equal(h.state, "", "健康轮 state 缺席=空串(#475:解析面 null 不猜)");
  assert.equal(h.d1, "", "健康轮四件缺席=空串");
  assert.equal(h.budget, "");
  assert.equal(h.cands, "", "健康轮 candidates.json 缺席=空串(#563)");
  assert.ok(sec.get("LEDGER").some((l) => l.includes("cost=0.5")), "LEDGER 节");
  assert.deepEqual(sec.get("SHADOW"), [], "SHADOW 节(样本无尾行=空清单;消费面 trim 过滤)");
});

test("renderDigest:空数据日=「当日无轮」且不发红", () => {
  const emptyServer = { error: null, rounds: [], ledger: { window_cost_cny: 0, month_cost_cny: 0 }, refusals: [], shadow_new: [], missed_note: null };
  const emptyLocal = { evolve: { halted: false, stall_rounds: 0, last_round_id: null, spend_total_cny: null, rounds: [] }, add_rounds: [] };
  const reds = collectRedItems({ server: emptyServer, local: emptyLocal });
  const { title, body } = renderDigest({ dateLabel: "2026-11-21", server: emptyServer, local: emptyLocal, reds });
  assert.equal(reds.length, 0);
  assert.ok(body.includes("当日无轮"), "空日须含「当日无轮」一行(票面验收)");
  assert.ok(body.split("\n").filter((l) => l.includes("当日无轮")).length >= 2); // 两面各一行
  assert.equal(title, "ip-radar 日报 2026-11-21");
});

test("renderDigest:红日标题带 ⚠(计数);红项超帽截断仍 ≤30 行", () => {
  const manyReds = Array.from({ length: 40 }, (_, i) => `红项${i}`);
  const { title, body } = renderDigest({ dateLabel: "2026-11-20", server: greenServer(), local: greenLocal(), reds: manyReds });
  assert.match(title, /⚠$/);
  assert.match(body.split("\n")[0], /⚠\(40 红项\)/);
  const n = body.split("\n").length;
  assert.ok(n <= 30, `行数 ${n}`);
  assert.match(body, /另 \d+ 条见 dev\/ops-digest\/2026-11-20\.md/);
});

// —— P1-2 双渲染:push 版截断,落盘版全量红项附录 ——

test("renderDigest:落盘版 fileBody 含全量红项附录;push 版截断不带余量(P1-2)", () => {
  const manyReds = Array.from({ length: 40 }, (_, i) => `红项${i}`);
  const { body, fileBody } = renderDigest({ dateLabel: "2026-11-20", server: greenServer(), local: greenLocal(), reds: manyReds });
  assert.ok(body.split("\n").length <= 30);
  assert.ok(!body.includes("红项39"), "push 版尾部余量应被截断");
  assert.match(fileBody, /## 红项附录\(全量 40 条/);
  assert.ok(fileBody.includes("- ⚠ 红项0") && fileBody.includes("- ⚠ 红项39"), "落盘附录全量不截断");
  assert.ok(fileBody.startsWith(body), "落盘版=push 版+附录(前缀保持)");
});

test("renderDigest:无红项日落盘版=push 版,无附录(P1-2)", () => {
  const server = greenServer();
  const local = greenLocal();
  const reds = collectRedItems({ server, local });
  assert.equal(reds.length, 0);
  const { body, fileBody } = renderDigest({ dateLabel: "2026-11-20", server, local, reds });
  assert.equal(fileBody, body);
});

// —— P1-3 跨窗终局补报带(48h 扫描)——

test("splitScanBands:窗内(≤24h)/旧带(24h<龄≤48h)/超带丢弃(P1-3)", () => {
  const now = Date.UTC(2026, 10, 20, 13, 0); // 21:00 CST 跑时
  const { window, overdue } = splitScanBands(
    [
      "2026-11-20-0300-health", // 窗内(11:00 CST)
      "2026-11-19-1301-health", // 恰 24h+1min 前 → 窗内
      "2026-11-19-1300-health", // 恰 24h 前 → 旧带(开区闭区同 inWindow)
      "2026-11-18-1301-health", // 47h59m 前 → 旧带
      "2026-11-18-1300-health", // 恰 48h 前 → 丢弃
      "garbage",                // 坏形状不猜
    ],
    now,
  );
  assert.deepEqual(window, ["2026-11-20-0300-health", "2026-11-19-1301-health"]);
  assert.deepEqual(overdue, ["2026-11-19-1300-health", "2026-11-18-1301-health"]);
  // 本机 CST 钟面同律:昨 21:00 CST 恰起跑的轮=评审活例(21:00 前起跑、窗后收口)
  const cst = splitScanBands(
    ["2026-11-19-2101-evolve", "2026-11-19-2100-evolve", "2026-11-19-2059-evolve"],
    now,
    { utcOffsetMin: 480 },
  );
  assert.deepEqual(cst.window, ["2026-11-19-2101-evolve"]);
  assert.deepEqual(cst.overdue, ["2026-11-19-2100-evolve", "2026-11-19-2059-evolve"]);
});

test("overdueRoundLines:ok:false=红、无信封=注记不红、ok:true 静默;why 链 code→闸→status(P1-3)", () => {
  const { reds, notes } = overdueRoundLines("演化轮", [
    { round_id: "2026-11-19-1914-evolve", ok: false, code: "cards_missing" },
    { round_id: "2026-11-19-1800-evolve", ok: null, code: null },
    { round_id: "2026-11-19-1700-evolve", ok: true, code: null },
  ]);
  assert.equal(reds.length, 1);
  assert.match(reds[0], /演化轮 2026-11-19-1914-evolve 终局 !ok\(cards_missing\)\(跨窗补报\)/);
  assert.equal(notes.length, 1);
  assert.match(notes[0], /2026-11-19-1800-evolve 跨窗无信封\(在跑或未收口,不判红\)/);
  const fl = overdueRoundLines("fleet", [
    { round_id: "2026-11-19-1000-add", ok: false, failed_gates: ["G_VERIFY"], status: "failed" },
    { round_id: "2026-11-19-1100-add", ok: false, failed_gates: [], status: "failed" },
  ]);
  assert.match(fl.reds[0], /终局 !ok\(G_VERIFY\)/);
  assert.match(fl.reds[1], /终局 !ok\(status=failed\)/);
  // #475 返工(评审建议 8):服务器路径(face="")直接钉,防以后按面拆分时漏掉
  const srv = overdueRoundLines("", [
    { round_id: "2026-11-19-0900-health", ok: false, failed_gates: [], status: "aborted" },
    { round_id: "2026-11-19-0930-health", ok: false, failed_gates: ["G_PROBE"], status: "aborted" },
    { round_id: "2026-11-19-1000-health", ok: false, failed_gates: [], status: "failed" },
  ]);
  assert.deepEqual(srv.reds, [
    "2026-11-19-0930-health 终局 !ok(G_PROBE)(跨窗补报)",
    "2026-11-19-1000-health 终局 !ok(status=failed)(跨窗补报)",
  ], "服务器路径:门全绿的中止轮注记,败闸中止与 failed 终态照旧红");
  assert.equal(srv.notes.length, 1);
  assert.match(srv.notes[0], /^2026-11-19-0900-health 已中止/);
});

test("collectRedItems:窗内服务器轮缺 gates=红(P2-1);跨窗旧轮终局入红(P1-3)", () => {
  const reds = collectRedItems({
    server: {
      rounds: [{ round_id: "2026-11-20-0300-health", ok: null, gates_missing: true, failed_gates: [], exits_triggered: false, findings_n: 0 }],
      overdue_rounds: [
        { round_id: "2026-11-19-1200-health", ok: false, failed_gates: ["G_VERIFY"] },
        { round_id: "2026-11-19-0400-health", ok: null }, // 无信封旧轮 → 注记,不红
        { round_id: "2026-11-19-0300-health", ok: true }, // 绿旧轮静默
      ],
    },
    local: {
      evolve: { rounds: [], overdue_rounds: [{ round_id: "2026-11-19-1915-evolve", ok: false, code: "cards_missing" }] },
      add_rounds: [],
      overdue_add_rounds: [],
    },
  });
  const joined = reds.join("\n");
  assert.match(joined, /2026-11-20-0300-health gates\.json 缺\(窗内龄>1h,无在跑解释\)/); // P2-1
  assert.match(joined, /2026-11-19-1200-health 终局 !ok\(G_VERIFY\)\(跨窗补报\)/); // P1-3 服务器面
  assert.match(joined, /演化轮 2026-11-19-1915-evolve 终局 !ok\(cards_missing\)\(跨窗补报\)/);
  assert.ok(!joined.includes("2026-11-19-0400-health"), "无信封旧轮不红");
  assert.ok(!joined.includes("2026-11-19-0300-health"), "绿旧轮静默");
  assert.equal(reds.length, 3);
});

test("renderDigest:跨窗无信封轮出「终局补报」注记行,不计红(P1-3)", () => {
  const server = greenServer({ overdue_rounds: [{ round_id: "2026-11-19-1200-health", ok: null }] });
  const local = greenLocal({
    evolve: {
      ...greenLocal().evolve,
      overdue_rounds: [{ round_id: "2026-11-19-1915-evolve", ok: false, code: "cards_missing" }],
    },
    overdue_add_rounds: [],
  });
  const reds = collectRedItems({ server, local });
  assert.equal(reds.length, 1); // 只有跨窗终局红
  const { body } = renderDigest({ dateLabel: "2026-11-20", server, local, reds });
  assert.match(body, /- 终局补报:2026-11-19-1200-health 跨窗无信封/);
  assert.match(body, /演化轮 2026-11-19-1915-evolve 终局 !ok\(cards_missing\)\(跨窗补报\)/);
  assert.ok(body.split("\n").length <= 30);
});

// —— #550 节拍两行(月轮心跳龄 + 质量契约上次运行)——

const H = 3_600_000;
const NOW = Date.UTC(2026, 11, 1, 13, 0); // 21:00 CST 固定锚

test("summarizeCadence:心跳新/旧/读不到三态;旧文件标红(写死龄 0 的变异在此红)", () => {
  // 新心跳(2h 前)绿行无红
  const fresh = summarizeCadence({ heartbeatMtimeMs: NOW - 2 * H, nowMs: NOW });
  assert.deepEqual(fresh.lines, ["- 月轮心跳龄 2h", "- ⚠ 质量契约:从没跑过"]);
  assert.equal(fresh.reds.length, 1); // quality 缺省 null = 从没跑过红
  // 旧心跳(>30 天)红——若实现把心跳龄写死成 0,此断言红(变异证据 ②);quality 给新的,
  // 隔离心跳腿的红项
  const stale = summarizeCadence({ heartbeatMtimeMs: NOW - (HEARTBEAT_RED_H + 5) * H, qualityMtimeMs: NOW - H, nowMs: NOW });
  assert.match(stale.lines[0], /⚠ 月轮心跳龄 725h/);
  assert.deepEqual(stale.reds, ["月轮心跳龄 725h 超 30 天"]);
  // 读不到(服务器无文件)红;ssh 整体失败(readError)只注记不双计红
  const missing = summarizeCadence({ heartbeatMtimeMs: null, qualityMtimeMs: NOW - H, nowMs: NOW });
  assert.deepEqual(missing.reds, ["月轮心跳读不到(服务器 eval-heartbeat 缺席)"]);
  const sshFail = summarizeCadence({ heartbeatMtimeMs: null, heartbeatReadError: true, nowMs: NOW });
  assert.equal(sshFail.reds.length, 1); // 只有 quality 腿的红
  assert.match(sshFail.lines[0], /读不到\(服务器读取失败/);
});

test("summarizeCadence:质量契约新文件/旧文件/没有文件/读不到四态(#550)", () => {
  // 新文件(1h 前)绿;心跳也给新的,全绿零红
  const fresh = summarizeCadence({ heartbeatMtimeMs: NOW - H, qualityMtimeMs: NOW - H, nowMs: NOW });
  assert.deepEqual(fresh.lines, ["- 月轮心跳龄 1h", "- 质量契约上次运行 1h 前"]);
  assert.deepEqual(fresh.reds, []);
  // 旧文件(>35 天)红
  const stale = summarizeCadence({ heartbeatMtimeMs: NOW - H, qualityMtimeMs: NOW - (QUALITY_RED_H + 3) * H, nowMs: NOW });
  assert.match(stale.lines[1], /⚠ 质量契约上次运行 843h 前\(超 35 天\)/);
  assert.deepEqual(stale.reds, ["质量契约上次运行 843h 前(超 35 天)"]);
  // 没有文件 = 从没跑过,红(2026-11-28 现状:一份 quality-report 都没有)
  const never = summarizeCadence({ heartbeatMtimeMs: NOW - H, qualityMtimeMs: null, nowMs: NOW });
  assert.match(never.lines[1], /⚠ 质量契约:从没跑过/);
  assert.match(never.reds[0], /从没跑过/);
  // 目录读不了 ≠ 从没跑过,单独显形同样红
  const unread = summarizeCadence({ heartbeatMtimeMs: NOW - H, qualityMtimeMs: null, qualityUnreadable: true, nowMs: NOW });
  assert.match(unread.lines[1], /⚠ 质量契约:读不到/);
  assert.deepEqual(unread.reds, ["质量契约上次运行读不到"]);
});

test("summarizeCadence:时钟步进回跳(mtime 在未来)不涌现负数龄", () => {
  const c = summarizeCadence({ heartbeatMtimeMs: NOW + 10 * H, qualityMtimeMs: NOW, nowMs: NOW });
  assert.match(c.lines[0], /月轮心跳龄 0h/);
});

test("renderDigest/renderDigestPush:cadence 传入时出「节拍」节两行;不传时字节同旧(#550)", () => {
  const server = greenServer();
  const local = greenLocal();
  const reds = collectRedItems({ server, local });
  const noCadence = renderDigest({ dateLabel: "2026-11-20", server, local, reds });
  assert.ok(!noCadence.body.includes("## 节拍"), "不带 cadence 不出节拍节(旧调用面字节不变)");
  const cadence = summarizeCadence({ heartbeatMtimeMs: Date.UTC(2026, 10, 20, 5, 0), qualityMtimeMs: null, nowMs: Date.UTC(2026, 11, 1, 13, 0) });
  const withCadence = renderDigest({ dateLabel: "2026-11-20", server, local, reds, cadence });
  assert.match(withCadence.body, /## 节拍\n- 月轮心跳龄 \d+h\n- ⚠ 质量契约:从没跑过/);
  assert.ok(withCadence.body.split("\n").length <= 30);
  const push = renderDigestPush({ dateLabel: "2026-11-20", server, local, reds: [...reds, ...cadence.reds], cadence });
  assert.match(push.body, /## 节拍/);
  assert.match(push.body, /从没跑过.*变异基线|变异自检\+事故回放从来没有跑过/);
  // 节拍红项走大白话规则(非兜底):两件套齐;补救命令带
  // IP_RADAR_EVAL_ENV=monthly(#550 评审必须改3:不带会落 dev/,红项不会消)
  const plain = plainRedItem(cadence.reds[0], "2026-11-20");
  assert.match(plain, /从来没有跑过/);
  assert.match(plain, /--quality-contract/);
  assert.match(plain, /IP_RADAR_EVAL_ENV=monthly/);
});

// —— #383 lark 推送面大白话版(标题/骨架同技术面;落盘面字节不变由上方既有断言钉)——

test("plainClock:轮 id → 「11-21 凌晨 01:00」时段词;坏形状原样返回", () => {
  assert.equal(plainClock("2026-11-21-0100-add"), "11-21 凌晨 01:00");
  assert.equal(plainClock("2026-11-20-1219-health"), "11-20 中午 12:19");
  assert.equal(plainClock("2026-11-20-1914-evolve"), "11-20 晚上 19:14");
  assert.equal(plainClock("garbage"), "garbage");
});

test("plainRedItem:票面样例口径——fleet G_VERIFY 红项两件套(#383 样例原文)", () => {
  const s = plainRedItem("fleet 2026-11-21-0100-add !ok(status=failed;闸败:G_VERIFY)", "2026-11-21");
  assert.equal(
    s,
    "fleet:11-21 凌晨 01:00 的加源轮失败——没跑完就断在验证门(G_VERIFY)。下一步:多半是本机时钟抖动,重放一次通常就过;同一源连败 2 次会自动跳过并另行告警。",
  );
});

test("plainRedItem:各已知类型两件套齐备;未知类型兜底不编造处置", () => {
  const cases = [
    // [技术红项, 必含片段 ×2(发生了什么 / 下一步)]
    ["2026-11-20-0300-health 信封 !ok(闸败:G_PROBE、G_VERIFY)", /服务器:11-20 凌晨 03:00\(服务器时间\)的健康轮失败/, /等下一轮自动重跑/],
    ["2026-11-20-0300-health 信封 !ok(终态 failed,门全绿)", /自己报了失败\(终态 failed\),但所有门都过了/, /等下一轮自动重跑/], // #475 返工(评审建议 4)
    ["2026-11-19-1000-health 终局 !ok(status=failed)(跨窗补报)", /原因 failed\(跨窗补报\)/, /等下一轮自动重跑/], // #475 返工(评审建议 4):status= 前缀已剥
    ["2026-11-20-0300-health gates.json 缺(窗内龄>1h,无在跑解释)", /没留下成绩单/, /第二天同一时间还缺再登服务器/],
    ["2026-11-20-1100-health finding 出口触发(findings=3)", /金标巡检发现 3 个异常\(finding\)/, /三选一处置/],
    ["2026-11-20-1100-health 终局 !ok(G_VERIFY)(跨窗补报)", /昨天还在跑,现在收口了:失败/, /等下一轮自动重跑/],
    ["演化轮 2026-11-19-1915-evolve 终局 !ok(cards_missing)(跨窗补报)", /演化轮.*收口.*考题卡文件缺失/, /不会自愈/],
    ["fleet 2026-11-19-1000-add 终局 !ok(status=failed)(跨窗补报)", /加源轮.*收口.*状态 failed/, /等下一拍自动重试/],    ["拒启触帽留痕(2026-11-20):| 2026-11-20 | health | — | — | budget_monthly refused est=0.05 cap=30 |", /因当月花费到帽被拒启动/, /预算护栏在正常工作/],
    ["影子树增轮:2026-11-20-1219-health(影子 cron 应已停)", /影子目录冒出了新轮/, /登服务器检查影子定时任务/],
    ["演化已熄火(halted;上轮 2026-11-19-1915-evolve)", /循环已自停/, /设计内的自动停机/],
    ["演化轮 2026-11-20-1914-evolve !ok(cards_missing)", /考题卡文件缺失/, /gen-exam-cards\.mjs/],
    ["演化轮 2026-11-20-1914-evolve !ok(brand_new_code)", /失败码 brand_new_code\(brand_new_code\)/, /无现成建议——看 dev\/evolution\/rounds\/2026-11-20-1914-evolve\/report\.md,交代理分诊/],
    ["演化花费 ¥261.86 超月帽 ¥200", /本月花费 ¥261\.86 已超自设月帽/, /EVOLVE_SPEND_CAP_CNY/],
    ["fleet 2026-11-20-1100-add !ok(status=running;闸败:G_DOSSIER)", /交接单门\(G_DOSSIER\)/, /等下一拍自动重试/],
    ["fleet 月帽拒启(2026-11-20-1100-add:spend ¥29.96 + est ¥0.05 > 帽 ¥30)", /本月加源花费到帽被拒启/, /OPS_PIPELINE_MONTHLY_CAP_CNY/],
    ["服务器面读取失败:ssh: connect timed out", /读不到今天的轮数据/, /连续几天失败再人工登服务器/],
    ["窗内轮未读到信封:2026-11-20-0300-health", /没读到它的信封/, /等下一轮/],
  ];
  for (const [red, whatRe, nextRe] of cases) {
    const s = plainRedItem(red, "2026-11-20");
    assert.match(s, whatRe, `${red} → 发生了什么面缺:${s}`);
    assert.match(s, nextRe, `${red} → 下一步面缺:${s}`);
  }
  // 未知形状(未来新增红项类型)→ 兜底:不编造处置,指路落盘附录
  const unknown = plainRedItem("某种崭新的红项 2077", "2026-11-20");
  assert.match(unknown, /无现成建议——看 dev\/ops-digest\/2026-11-20\.md 红项附录与对应轮工件,交代理分诊/);
});

test("renderDigestPush:绿日骨架大白话(术语换中文:issue 0 张→没有新候选源提案);≤30 行;标题同技术面", () => {
  const server = greenServerNoIssues(); // issue 0 张面(缺省夹具带 1 张,单独钉两态)
  const local = greenLocal();
  const reds = collectRedItems({ server, local });
  const { title, body } = renderDigestPush({ dateLabel: "2026-11-20", server, local, reds });
  assert.equal(title, "ip-radar 日报 2026-11-20");
  assert.match(body, /健康轮 2\/2 正常:03:00✓、11:00✓\(服务器时间\)/);
  assert.match(body, /没有新的候选源提案\(issue 0 张\)/); // 定案 3 术语映射(#384 口径)
  const withIssues = renderDigestPush({ dateLabel: "2026-11-20", server: greenServer(), local, reds: [] });
  assert.match(withIssues.body, /1 个候选源提案已开 GitHub 工单等人裁决:gaoyifan_cn_ip/);
  assert.match(body, /影子目录没有新轮,切流干净 ✓/);
  assert.match(body, /演化:还在跑\(连续没赚头 1\/3\),今天 11-20 晚上 19:14 的轮还没收口;本月花费 ¥26\.19\/帽 ¥200/);
  assert.match(body, /自动加源 1\/1 成功:10:00✓;本月加源花费 ¥0\.31\/帽 ¥30/);
  assert.ok(body.split("\n").length <= 30, `行数 ${body.split("\n").length}`);
  assert.ok(!body.includes("## 红项"), "绿日无红项段");
});

test("renderDigestPush:红日红项逐条大白话带下一步;超帽截断仍 ≤30 行;空数据日也有「今天没有轮」", () => {
  const server = greenServer({
    rounds: [
      { round_id: "2026-11-20-0300-health", ok: false, failed_gates: ["G_VERIFY"], exits_triggered: false, findings_n: 0 },
      { round_id: "2026-11-20-1100-health", ok: true, failed_gates: [], exits_triggered: true, findings_n: 2 },
    ],
    shadow_new: ["2026-11-20-1219-health"],
    missed_note: "窗内轮未读到信封:2026-11-20-0300-health",
  });
  const local = greenLocal({
    evolve: {
      ...greenLocal().evolve,
      halted: true,
      rounds: [{ round_id: "2026-11-20-1914-evolve", ok: false, code: "cards_missing" }],
      spend_total_cny: 26.19,
    },
    add_rounds: [
      { round_id: "2026-11-20-1000-add", ok: false, status: "failed", failed_gates: ["G_VERIFY"], monthly_admission: null },
      { round_id: "2026-11-20-1100-add", ok: false, status: "failed", failed_gates: ["G_DOSSIER"], monthly_admission: { ok: false, spend: 29.96, est: 0.05, cap: 30 } },
    ],
  });
  const reds = collectRedItems({ server, local });
  reds.push(server.missed_note);
  assert.ok(reds.length >= 6);
  const { title, body } = renderDigestPush({ dateLabel: "2026-11-20", server, local, reds });
  assert.match(title, /⚠$/);
  assert.match(body, /⚠ fleet:11-20 上午 10:00 的加源轮失败——没跑完就断在验证门\(G_VERIFY\)。下一步:多半是本机时钟抖动/);
  assert.match(body, /影子目录冒出了新轮/);
  assert.match(body, /演化:循环已自停/);
  assert.ok(body.split("\n").length <= 30, `行数 ${body.split("\n").length}`);
  // 空数据日:推送版也保留「今天没有轮」一行(验收:全空也发)
  const emptyServer = { error: null, rounds: [], ledger: { window_cost_cny: 0, month_cost_cny: 0 }, refusals: [], shadow_new: [], missed_note: null };
  const emptyLocal = { evolve: { halted: false, stall_rounds: 0, last_round_id: null, spend_total_cny: null, rounds: [] }, add_rounds: [] };
  const empty = renderDigestPush({ dateLabel: "2026-11-21", server: emptyServer, local: emptyLocal, reds: [] });
  assert.ok(empty.body.includes("今天没有轮跑") && empty.body.includes("自动加源:今天没有轮"));
  // 超帽截断:40 条未知红项 → 截断行指针落盘件
  const many = Array.from({ length: 40 }, (_, i) => `未知红项${i}`);
  const truncated = renderDigestPush({ dateLabel: "2026-11-20", server: greenServer(), local: greenLocal(), reds: many });
  assert.ok(truncated.body.split("\n").length <= 30);
  assert.match(truncated.body, /另 \d+ 条见 dev\/ops-digest\/2026-11-20\.md/);
});

// —— P2-3 push 退出码 ——

test("pushExitCode:failed/channel_missing=1(失败显形);posted/skip=0(P2-3)", () => {
  assert.equal(pushExitCode("failed"), 1);
  assert.equal(pushExitCode("channel_missing"), 1);
  assert.equal(pushExitCode("posted"), 0);
  assert.equal(pushExitCode("skip"), 0); // 静音律:env 未配置不算失败
});

// —— apprise 旗标面(装机目标 apprise v2.2.0 无 --body-file,2026-11-20 实测订正)——

test("pushLark:argv 形状=--body 直传且不含 --body-file;env 缺省=skip 不调 apprise", async () => {
  const calls = [];
  const stub = async (cmd, args) => {
    calls.push([cmd, args]);
    return { ok: true, stdout: "", stderr: "", error: null };
  };
  process.env.IP_RADAR_ALERT_URLS = "lark://fixture-token";
  try {
    const posted = await pushLark("标题", "正文⚠多行", () => {}, stub);
    assert.equal(posted.status, "posted");
    assert.equal(calls.length, 1);
    const args = calls[0][1];
    assert.ok(args.includes("--body"), "须含 --body(v2.2.0 兼容)");
    assert.ok(!args.includes("--body-file"), "禁用 --body-file(装机目标 apprise v2.2.0 无此旗标)");
    assert.ok(args.includes("--title") && args.includes("标题") && args.includes("正文⚠多行"));
    assert.ok(args.includes("lark://fixture-token"));
    delete process.env.IP_RADAR_ALERT_URLS;
    const skipped = await pushLark("t", "b", () => {}, stub);
    assert.equal(skipped.status, "skip"); // 静音律
    assert.equal(calls.length, 1); // 未再碰 apprise
  } finally {
    delete process.env.IP_RADAR_ALERT_URLS;
  }
});

// —— #752 ③ 修批评审建议6:月轮质量件目录 worktree 优先 ——
// 月轮自 dispatch(#752 ③)起在 .worktrees/monthly-eval 独立 worktree 跑,
// 质量件(quality-report-*.json)落 worktree;只读主检出会拿不再增长的
// 旧台本,35 天后「质量契约上次运行」假红。候选序:worktree 在场优先,
// 缺席退主检出(未建 worktree 的旧环境不假红)。

test("readQualityFace:worktree 在场优先读 worktree,主检出不混读(#752 ③修批建议6)", () => {
  const root = mkdtempSync(path.join(os.tmpdir(), "digest-quality-"));
  try {
    const wtModel = path.join(root, ".worktrees/monthly-eval/backend/data/eval/monthly/model");
    const mainModel = path.join(root, "backend/data/eval/monthly/model");
    // 两处都有:只取 worktree(第一可读候选定锚;主检出旧台本不混读,
    // 宁少算勿多算——mtime 取新会掩盖 worktree 断更)
    mkdirSync(wtModel, { recursive: true });
    mkdirSync(mainModel, { recursive: true });
    writeFileSync(path.join(wtModel, "quality-report-20261201-120000.json"), "{}");
    writeFileSync(path.join(mainModel, "quality-report-20261101-120000.json"), "{}");
    const face = readQualityFace(root);
    assert.equal(face.quality_unreadable, false);
    const wtOnly = readQualityFace(root, [wtModel]);
    assert.ok(wtOnly.quality_mtime_ms > 0);
    assert.equal(face.quality_mtime_ms, wtOnly.quality_mtime_ms,
      "两处都在时读数必须等于 worktree 那份(不得混入主检出)");
    // worktree 缺席退主检出
    rmSync(path.join(root, ".worktrees"), { recursive: true, force: true });
    const fallback = readQualityFace(root);
    assert.ok(fallback.quality_mtime_ms > 0, "worktree 缺席退主检出");
    assert.equal(fallback.quality_unreadable, false);
    // 两处都缺 = 从没跑过(never),不是读不到(无证据≠清白,#550 律)
    rmSync(path.join(root, "backend"), { recursive: true, force: true });
    const never = readQualityFace(root);
    assert.equal(never.quality_mtime_ms, null);
    assert.equal(never.quality_unreadable, false);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test("qualityMonthlyDirs:候选序 = worktree 先、主检出后(#752 ③修批建议6)", () => {
  const dirs = qualityMonthlyDirs("/repo");
  assert.equal(dirs.length, 2);
  assert.match(dirs[0], /\.worktrees[/\\]monthly-eval[/\\]backend[/\\]data[/\\]eval[/\\]monthly[/\\]model$/);
  assert.match(dirs[1], /backend[/\\]data[/\\]eval[/\\]monthly[/\\]model$/);
});
