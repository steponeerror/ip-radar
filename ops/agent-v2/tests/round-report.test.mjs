// round-report.test.mjs — round-report.mjs 分型读数单元(#772:S-8 票 A 残留补钉;
// 原 rounds.test.mjs 缺 NEEDS.md 用例随 selftest-pipeline 退役,全仓此前零处 import
// 本模块)。直测 discoverReadings 导出面(#528 返工评审建议 3:不为测试走
// renderRoundReport 装配):#528/#584 渠道缺席留痕显形面——needs 渠道 status=missing
// 时读数行带「缺 NEEDS.md」括注(人看不再与真零不可分);缺件工件跳节=宁少算。
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

const HERE = import.meta.dirname;
const { discoverReadings, writeRoundReport } = await import(path.join(HERE, "../../pipeline-core/pipeline/round-report.mjs"));

test("discoverReadings:缺 NEEDS.md 渠道带「缺 NEEDS.md」括注;正常渠道无标注;缺件工件跳节", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "v2-round-report-"));
  try {
    fs.writeFileSync(path.join(dir, "d1-scan.json"), JSON.stringify({
      candidates: ["a", "b", "c"],
      channels: {
        registry: { n: 42 },
        needs: { status: "missing", n: 0 }, // 缺 NEEDS.md:#528/#584 留痕显形
        web: { n: 5 },
      },
    }));
    const lines = discoverReadings(dir);
    const d1 = lines.find((l) => l.includes("d1-scan.json"));
    assert.ok(d1, "d1-scan.json 在场必出读数行");
    assert.match(d1, /候选宇宙:3\(registry=42 needs=0\(缺 NEEDS\.md\) web=5\) — d1-scan\.json/,
      "missing 渠道必须带缺席括注(与真零可分)");
    assert.ok(!d1.includes("registry=42("), "status 非 missing 的渠道不带标注(括注只给缺席面)");
    assert.equal(lines.filter((l) => l.includes("d2-shortlist.json")).length, 0,
      "d2 工件缺席跳节=宁少算(不造行)");
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

// ── 档案页改造第 1 步(#0 生成器内容改造;spec = docs/reports/2026-12-07-day-batch/
// ops-archive-redesign/report-content-spec.md,所有者 2026-12-07 对稿定稿):
// 新段序/三档结论/门表说明列=gates.json reason,用 2026-12-05 两轮真实工件夹具断言。──

const { renderRoundReport, conclusion3Tier, reportNameOf } =
  await import(path.join(HERE, "../../pipeline-core/pipeline/round-report.mjs"));

const FIX_ROOT = path.join(HERE, "fixtures/round-report");
const HEALTH_DIR = path.join(FIX_ROOT, "2026-12-05-1900-health");
const DISC_DIR = path.join(FIX_ROOT, "2026-12-05-0500-discover");
const LOOK_DIR = path.join(FIX_ROOT, "2026-12-04-1100-health"); // 非空夹具:幸存/假设/工单/锚四行(评审 P1-2)
const USAGE_H = { input: 8765, output: 689, totalTokens: 9454, cost: 0.00165925 };
const USAGE_D = { input: 8943, output: 1680, totalTokens: 32703, cost: 0.00284385 };

function renderFixture(type) {
  const dir = type === "health" ? HEALTH_DIR : DISC_DIR;
  const st = JSON.parse(fs.readFileSync(path.join(dir, "state.json"), "utf8"));
  // 生产 discover 软相位对象由 round-state 运行时供给;state.json 落盘是名字数组
  // (round-state.mjs 紧凑形)——段序断言不依赖相位表,stages 传 [] 即可。
  const stages = type === "health" ? st.stages : [];
  return renderRoundReport({
    roundId: type === "health" ? "2026-12-05-1900-health" : "2026-12-05-0500-discover",
    type, engine: "pipeline-v2",
    ctx: { dir, usage: type === "health" ? USAGE_H : USAGE_D, state: st, envelope: null },
    stages,
  });
}

test("健康轮新段序+三档结论:不用管 + 抑制老问题逐条 + 查了什么 + 没做的 + 成本 + 门实测 + 原始记录沉底", () => {
  const rep = renderFixture("health");
  assert.match(rep, /^# 健康轮 12-05 19:00 — 不用管。/, "#741 标题带三档词(headline 推桶面)");
  assert.match(rep, /^\*\*结论:不用管。\*\* 这轮没有需要你看的新事;3 条信号都是老问题,已挂在处理中的工单里。/m,
    "spec §2 三档结论+为什么(逐字对照所有者定稿)");
  // 段序(spec §1.2):自动处理 → 这轮查了什么 → 没做的检查 → 成本 → 门 → 原始记录
  const order = ["## 自动处理了什么", "## 这轮查了什么", "## 没做的检查", "## 成本", "## 门", "## 原始记录", "## 概览"];
  const idx = order.map((h) => rep.indexOf(h));
  assert.ok(idx.every((n) => n >= 0), `各段在场:${order}`);
  assert.deepEqual(idx, [...idx].sort((a, b) => a - b), "段序按 spec §1.2");
  // 自动处理逐条带工单出处(#961 修批第 3 条:主机名 的 文件名 + 现象人话;
  // unreachable 带错误码人话、frozen 带天数与最后更新日期,两夹具种都钉;
  // 段头带条数,#961 评审 P2-7c)
  assert.match(rep, /## 自动处理了什么\(3 条\)/);
  assert.match(rep, /- blocklist\.greensnow\.co 的 greensnow\.txt 打不开\(503\) → 已挂在工单 2026-10-24-item-0c36611898 — 02-verify-suppressed\.json/);
  assert.match(rep, /- hosteons\.com 的 hosteons\.geofeed\.txt 675 天没更新\(最后 2025-01-29\) → 已挂在工单 2026-12-04-item-acf3cb899c — 02-verify-suppressed\.json/);
  assert.match(rep, /- spartanhost\.org 的 spartanhost-geofeed\.csv 292 天没更新\(最后 2026-02-15\) → 已挂在工单/);
  assert.ok(!rep.includes("vps_geofeeds 的"), "主机名取 url host,不再直出源名");
  // 这轮查了什么:探测分布桶中文 + 锚巡检
  assert.match(rep, /147 个订阅地址:81 个有更新,59 个不带更新时间\(判不了新旧\),4 个要密钥,2 个长期没更新,1 个打不开/);
  assert.match(rep, /锚巡检\(33 个答案已知的地段\):全部正常/);
  // 没做的检查:人话句进正文、原始 reason 进「(原因原文:…)」尾注(#961 评审 P2-6);
  // 门全过句不在本段(#961 修批第 5 条挪 ## 门首行)
  assert.match(rep, /SAME_START_AUDIT:同起点审计未开:IP_RADAR_SAME_START_AUDIT 未设;同起点盘点在开发机月轮腿按月跑,#1333\(原因原文:IP_RADAR_SAME_START_AUDIT 未设\(缺省关;同起点盘点在开发机月轮腿按月跑,#1333\)\)/); // #1127:warning 点名开关;#1333 裁 A1:话术改「盘点在月轮腿跑」,不再说「生产应设 1」
  const notDoneSec = rep.slice(rep.indexOf("## 没做的检查"), rep.indexOf("## 成本"));
  assert.ok(!notDoneSec.includes("门全过"), "「门全过」不在「没做的检查」段");
  // 成本一行(spec §1.5;#961 修批第 6 条人话耗时)
  assert.match(rep, /## 成本/, "");
  assert.match(rep, /耗时 1 分 01 秒;¥0\.0017;本月已花 ¥0\.037\(上限 ¥30\)。/);
  // 门段首行总评(#961 修批第 5 条);说明列 = gates.json reason 本轮实测 + 读取列 = inputs(spec §1.3)
  assert.match(rep, /## 门\n\n门全过,不影响本轮结论。\n/, "「门全过」句 = 门段首行");
  assert.match(rep, /\| 门 \| 相位 \| 结果 \| 这轮实测 \| 读取 \|/);
  assert.match(rep, /\| G_PROBE \| PROBE \| PASS \| urls_n=147 attempted=147\(1\.00≥0\.9\) tsv_rows=147 flags=3 \| 01-probe-summary\.json、01-probe-freshness\.tsv \|/);
  // 证据不灭失:概览/相位/分型读数原样沉进原始记录(月度准入「帽」→「上限」,#961 第 6 条)
  assert.match(rep, /## 原始记录[\s\S]*## 相位[\s\S]*## 分型读数/);
  assert.match(rep, /\| 用量 \| in 8765 · out 689 · total 9454 · ¥0\.00165925 \|/);
  assert.match(rep, /已花 ¥0\.03738339 \/ 上限 ¥30 \/ 投影/, "概览月度准入用「上限」不用「帽」");
});

test("发现轮新段序:要你裁 + 排队逐条(名字+说明+独有比例首现带解释) + 记下逐条 + 怎么找的 + 没做的", () => {
  const rep = renderFixture("discover");
  assert.match(rep, /^# 发现轮 12-05 05:00 — 要你裁。/, "有排队候选=要你裁(spec §3 所有者裁①)");
  assert.match(rep, /^\*\*结论:要你裁。\*\* 这轮找到 3 个值得加的数据源,已写进候选清单等你点头;另有 2 个先记下不加。/m);
  const order = ["## 排进队列的 3 个", "## 先记下不加的 2 个", "## 这轮怎么找的", "## 没做的", "## 成本", "## 门", "## 原始记录"];
  const idx = order.map((h) => rep.indexOf(h));
  assert.ok(idx.every((n) => n >= 0), `各段在场:${order}`);
  assert.deepEqual(idx, [...idx].sort((a, b) => a - b), "段序按 spec §3");
  // 首条带独有比例解释(spec §3 所有者裁③),后续不带
  assert.match(rep, /- Team Cymru Fullbogons:路由分配类:未注册不可路由\/保留段\(fullbogons\)权威上游,纯文本免注册,4 小时刷新。独有比例\(内容里现有源没有的部分\)估计 90% — d4-enqueue\.json/);
  assert.match(rep, /- Onionoo \(Tor Metrics\):.*独有比例估计 30%/);
  assert.ok(!rep.includes("(内容里现有源没有的部分)估计 30%"), "解释只在首次出现");
  // 记下不加的每次都列(spec §3 所有者裁⑤)
  assert.match(rep, /- Tor Bulk Exit List:独有比例只有 20%,不到 25% 的线 — d4-enqueue\.json/);
  assert.match(rep, /- tor-nodes-list \(maycon\):这次没估出独有比例,先搁置 — d4-enqueue\.json/);
  // 怎么找的(#961 评审 P2-7a/b):通道键人话、零值不写;hold 人话;搜索工具名直书
  assert.match(rep, /范围 84 个候选\(已登记的源 73 \+ 需求台账 11\)/);
  assert.ok(!rep.includes("web 0"), "零值通道不写(P2-7a)");
  assert.match(rep, /逐个实测 5 个,4 个能拿到\(1 个拿不到数\)/);
  const how = rep.slice(rep.indexOf("## 这轮怎么找的"), rep.indexOf("## 没做的"));
  assert.ok(!how.includes("web_search"), "工具原码不直出(P2-7b;原始记录机器面不算)");
  assert.match(rep, /网上搜索:6 次,成 4 败 2 — 09-budget\.json/);
  // 没做的(#961 评审 P2-6):人话句 + 原因原文尾注
  assert.match(rep, /AUTO_EMIT:这轮没做\(出口改成候选清单件,等你在候选里点头后才开票\)。\(原因原文:no_auto_emit/);
});

test("发现轮结论判定看 issue status 集(P1-4);全 exists_closed 降「不用管」(复审 P1-2)", () => {
  const rep = renderFixture("discover"); // 夹具 ei.status=skip、issues=[] → 候选清单形
  assert.match(rep, /已写进候选清单等你点头/);
  assert.ok(!rep.includes("已开成工单"));
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "v2-exists-"));
  try {
    fs.writeFileSync(path.join(dir, "d4-enqueue.json"), JSON.stringify({ enqueued: [{ candidate: "a", name: "A" }], flagged: [] }));
    // created/exists 两档 = 已开成工单(变异存活补课——首发变异删 exists_closed
    // 未红,暴露用例只钉了 exists 一档)
    for (const status of ["created", "exists"]) {
      fs.writeFileSync(path.join(dir, "enqueue-issues.json"), JSON.stringify({
        status, issues: [{ candidate: "a", status, issue_url: "https://example.invalid/i/1" }],
      }));
      const c = conclusion3Tier({ type: "discover", dir, stages: [] });
      assert.equal(c.tier, "要你裁");
      assert.match(c.why, /已开成工单等你处理/, `${status} 行同算已开成工单(P1-4:issues_opened 只数 created 会写反)`);
    }
    // 复审 P1-2(主会话裁):exists_closed = 所有者裁过并关掉的票,没有事在等他——
    // 结论档降「不用管」,不再写「已开成工单等你处理」的假话
    fs.writeFileSync(path.join(dir, "enqueue-issues.json"), JSON.stringify({
      status: "exists", issues: [{ candidate: "a", status: "exists_closed", issue_url: "https://example.invalid/i/0" }],
    }));
    const closed = conclusion3Tier({ type: "discover", dir, stages: [] });
    assert.equal(closed.tier, "不用管");
    assert.match(closed.why, /这轮找到的 1 个候选都是你以前裁过并关掉票的,没有新事。/);
    assert.ok(!closed.why.includes("已开成工单"));
    // #1527 评审 P1-1:全 rejected_roster(#1478 名册命中)= 所有者已拒过 → 不用管;
    // #1478 前这些候选经 #958 记 exists_closed 是不用管,名册拦下后不能反过来要他重裁。
    fs.writeFileSync(path.join(dir, "enqueue-issues.json"), JSON.stringify({
      status: "exists", issues: [
        { candidate: "monosans_proxy_list", status: "rejected_roster", issue_number: 1435 },
        { candidate: "scans_io", status: "rejected_roster", issue_number: 1436 },
      ],
    }));
    const rej = conclusion3Tier({ type: "discover", dir, stages: [] });
    assert.equal(rej.tier, "不用管");
    assert.match(rej.why, /这轮找到的 2 个候选都是你以前拒过的,没有新事。/);
    assert.ok(!rej.why.includes("等你"));
    // 混合轮(有 created 也有 rejected_roster):沿用要你裁,计数扣掉名册命中
    fs.writeFileSync(path.join(dir, "d4-enqueue.json"), JSON.stringify({ enqueued: [{ candidate: "a" }, { candidate: "b" }], flagged: [] }));
    fs.writeFileSync(path.join(dir, "enqueue-issues.json"), JSON.stringify({
      status: "emitted", issues: [
        { candidate: "rdns", status: "created", issue_url: "https://example.invalid/i/2" },
        { candidate: "scans_io", status: "rejected_roster", issue_number: 1436 },
      ],
    }));
    const mixed = conclusion3Tier({ type: "discover", dir, stages: [] });
    assert.equal(mixed.tier, "要你裁");
    assert.match(mixed.why, /这轮找到 1 个值得加的数据源,已开成工单/);
    // #1527 评审 P2-6:nNew 用 created 行数,不是 nEnq - nRej——名册命中行也可能
    // 来自 flagged(nEnq 只数 enqueued,相减会少报)。enqueued 1 + flagged 1、
    // created 1 + rejected 1 → 老公式 1-1=0,新口径 1。
    fs.writeFileSync(path.join(dir, "d4-enqueue.json"), JSON.stringify({ enqueued: [{ candidate: "a" }], flagged: [{ candidate: "scans_io" }] }));
    const flaggedMix = conclusion3Tier({ type: "discover", dir, stages: [] });
    assert.equal(flaggedMix.tier, "要你裁");
    assert.match(flaggedMix.why, /这轮找到 1 个值得加的数据源,已开成工单/);
    // #1527 评审 P2-2:名册命中混着 failed(开票失败)的轮不判「不用管」——
    // 事情没落地,「都是你以前拒过的」是假话。
    fs.writeFileSync(path.join(dir, "enqueue-issues.json"), JSON.stringify({
      status: "emitted", issues: [
        { candidate: "scans_io", status: "rejected_roster", issue_number: 1436 },
        { candidate: "rdns", status: "failed", reason: "gh_error" },
      ],
    }));
    const rejFailed = conclusion3Tier({ type: "discover", dir, stages: [] });
    assert.notEqual(rejFailed.tier, "不用管", "名册命中+failed 混轮不判不用管(P2-2)");
    assert.equal(rejFailed.tier, "要你裁");
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test("DISPATCH「没做的检查」分状态(P1-1):degraded 出截尾真话(数字全取工件),skipped 才写「跳过不影响」", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "v2-dispatch-"));
  try {
    const st = { stages: [], monthly_admission: null };
    const render = (stage) => renderRoundReport({
      roundId: "2026-12-05-1900-health", type: "health", engine: "pipeline-v2",
      ctx: { dir, usage: USAGE_H, state: st, envelope: null },
      stages: [stage],
    });
    // skipped:真没有要深查的判断
    let rep = render({ name: "DISPATCH", status: "skipped", dur_ms: 0 });
    assert.match(rep, /DISPATCH:没有需要深入查的判断,这轮跳过。不影响本轮结论。 — 04-dispatch-bundles\.json/);
    // degraded(#166 截尾):bundles 1 条、truncated 2 条 → 「2 条这轮没深查」,
    // 不再写「不影响本轮结论」的假话(复审 P1-1)
    fs.writeFileSync(path.join(dir, "04-dispatch-bundles.json"), JSON.stringify({
      budget_cny: 0.05, degraded: true,
      bundles: [{ hid: "h1" }],
      truncated: [{ hid: "h2", reason: "unresolved(dispatch_cap)" }, { hid: "h3", reason: "unresolved(budget)" }],
    }));
    rep = render({ name: "DISPATCH", status: "degraded", dur_ms: 0 });
    const notDone = rep.slice(rep.indexOf("## 没做的检查"), rep.indexOf("## 成本"));
    assert.match(notDone, /DISPATCH:有 3 条判断需要深入查,按预算\/上限只安排了 1 条,2 条这轮没深查 — 04-dispatch-bundles\.json/);
    assert.ok(!notDone.includes("没有需要深入查的"), "降级 ≠ 没有判断,不写「不影响本轮结论」的假话");
    // 工件缺席回落原始状态(不造话)
    fs.rmSync(path.join(dir, "04-dispatch-bundles.json"));
    rep = render({ name: "DISPATCH", status: "degraded", dur_ms: 0 });
    assert.match(rep, /DISPATCH:状态 degraded\(原因工件缺席\)/);
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test("发现轮「怎么找的」缺件渠道显形不按零值吞(P2-A);工具按 t 取人话名(P2-B);零候选安静轮不写「没做的」(P2-D)", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "v2-how-"));
  try {
    const st = { stages: [], monthly_admission: null };
    fs.writeFileSync(path.join(dir, "d1-scan.json"), JSON.stringify({
      candidates: ["a"],
      channels: {
        registry: { n: 42 },
        needs: { status: "missing", n: 0 }, // steps.mjs missing 形态(缺 NEEDS.md)
        web: { status: "session", n: 0 },
      },
    }));
    fs.writeFileSync(path.join(dir, "d4-enqueue.json"), JSON.stringify({ enqueued: [{ candidate: "a", name: "A" }], flagged: [] }));
    fs.writeFileSync(path.join(dir, "enqueue-issues.json"), JSON.stringify({
      status: "skip", reason: "candidates=0(无达标候选,出口不触发)", issues: [], issues_opened: 0, issues_failed: 0,
    }));
    fs.writeFileSync(path.join(dir, "09-budget.json"), JSON.stringify({
      readings: { discover_channels: { channels: {
        web_search: { calls: 6, ok: 4, failed: 2 }, web_read: { calls: 3, ok: 1, failed: 2 },
      } } },
    }));
    const rep = renderRoundReport({
      roundId: "2026-12-05-0500-discover", type: "discover", engine: "pipeline-v2",
      ctx: { dir, usage: USAGE_D, state: st, envelope: null }, stages: [],
    });
    const how = rep.slice(rep.indexOf("## 这轮怎么找的"), rep.indexOf("## 成本"));
    // P2-A:missing 渠道不按零值吞,写「读不到」句(缺席≠零)
    assert.match(how, /范围 1 个候选\(已登记的源 42 \+ 需求台账读不到\(缺 NEEDS\.md\)\)/);
    // P2-B:两个工具同时有失败时两行可分,不再都叫「网上搜索」
    assert.match(how, /- 网上搜索:6 次,成 4 败 2 — 09-budget\.json/);
    assert.match(how, /- 打开网页:3 次,成 1 败 2 — 09-budget\.json/);
    assert.ok(!how.includes("web_read"), "工具原码不直出");
    // P2-D:#958 之后零候选安静轮 → 不写「没做的」行,机器串不回正文
    // (原始记录的机器面 issue 出口行照旧留痕,证据不灭失)
    const humanPart = rep.slice(0, rep.indexOf("## 原始记录"));
    assert.ok(!humanPart.includes("AUTO_EMIT"));
    assert.ok(!humanPart.includes("candidates=0"));
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test("「这轮查了什么」出口分句读出口件(P2-7d/S-3):triggered=false 出「没有触发出口」", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "v2-exit-"));
  try {
    fs.writeFileSync(path.join(dir, "gates.json"), JSON.stringify({ records: [] }));
    fs.writeFileSync(path.join(dir, "01-probe-summary.json"), JSON.stringify({ urls_n: 5, buckets: {} }));
    fs.writeFileSync(path.join(dir, "02-verify-survivors.json"), JSON.stringify({ survivors: [] }));
    fs.writeFileSync(path.join(dir, "02-verify-suppressed.json"), JSON.stringify({ suppressed: [] }));
    fs.writeFileSync(path.join(dir, "03-triage-hypotheses.json"), JSON.stringify({ hypotheses: [] }));
    fs.writeFileSync(path.join(dir, "08-anchor-sweep.json"), JSON.stringify({ n_total: 5, n_fail: 0 }));
    // 夹具带真实的 findings=0 skip 形(review-1543-r2 P1:只看 status === "skip" 会把全绿轮写成「已有同标题票」)
    fs.writeFileSync(path.join(dir, "08-anchor-sweep-exits.json"), JSON.stringify({
      triggered: false, findings_n: 0,
      gh_issue: { status: "skip", reason: "findings=0(全部正常)" },
      webhook: { status: "skip", reason: "findings=0(全部正常)" },
    }));
    const rep = renderRoundReport({
      roundId: "2026-12-05-1900-health", type: "health", engine: "pipeline-v2",
      ctx: { dir, usage: USAGE_H, state: { stages: [], monthly_admission: null }, envelope: null }, stages: [],
    });
    // 分句断言(现用例只做前缀匹配,S-3 补):false 原样分支
    assert.match(rep, /锚巡检\(5 个答案已知的地段\):全部正常,没有触发出口。 — 08-anchor-sweep\.json/);
    assert.doesNotMatch(rep, /已有同标题票/, "全绿轮没有查重命中,不得写「未重复外发」(#1522 r2 回归)");
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test("#1522 回修 P3-2:skip 命中轮的人读面 — dedupe=<status> 入出口行,skip 分句防误读", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "v2-dedupe-"));
  try {
    fs.writeFileSync(path.join(dir, "gates.json"), JSON.stringify({ records: [] }));
    fs.writeFileSync(path.join(dir, "01-probe-summary.json"), JSON.stringify({ urls_n: 5, buckets: {} }));
    fs.writeFileSync(path.join(dir, "02-verify-survivors.json"), JSON.stringify({ survivors: [] }));
    fs.writeFileSync(path.join(dir, "02-verify-suppressed.json"), JSON.stringify({ suppressed: [] }));
    fs.writeFileSync(path.join(dir, "03-triage-hypotheses.json"), JSON.stringify({ hypotheses: [] }));
    fs.writeFileSync(path.join(dir, "08-anchor-sweep.json"), JSON.stringify({ n_total: 5, n_fail: 1,
      failures: [{ ip: "223.5.5.5", expect: "clean", reason: "accused" }] }));
    fs.writeFileSync(path.join(dir, "08-anchor-sweep-exits.json"), JSON.stringify({
      triggered: true, findings_n: 1,
      gh_issue: { status: "skip", skip_reason: "exists:1217(CLOSED)" },
      webhook: { status: "skip", reason: "exists_issue" },
      dedupe: { status: "hit", issue_number: 1217, truncated: true } }));
    const rep = renderRoundReport({
      roundId: "2026-12-05-1900-health", type: "health", engine: "pipeline-v2",
      ctx: { dir, usage: USAGE_H, state: { stages: [], monthly_admission: null }, envelope: null }, stages: [],
    });
    assert.match(rep, /dedupe=hit\(truncated\)/, "人读面看得到查重结果(#1198 判例:读不了与没登记分开)");
    assert.match(rep, /已有同标题票,未重复外发/, "skip 命中不出裸「已触发」防误读");
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test("#1522 回修 P3-2:skip 命中轮的人读面 — dedupe=<status> 入出口行,skip 分句防误读", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "v2-dedupe-"));
  try {
    fs.writeFileSync(path.join(dir, "gates.json"), JSON.stringify({ records: [] }));
    fs.writeFileSync(path.join(dir, "01-probe-summary.json"), JSON.stringify({ urls_n: 5, buckets: {} }));
    fs.writeFileSync(path.join(dir, "02-verify-survivors.json"), JSON.stringify({ survivors: [] }));
    fs.writeFileSync(path.join(dir, "02-verify-suppressed.json"), JSON.stringify({ suppressed: [] }));
    fs.writeFileSync(path.join(dir, "03-triage-hypotheses.json"), JSON.stringify({ hypotheses: [] }));
    fs.writeFileSync(path.join(dir, "08-anchor-sweep.json"), JSON.stringify({ n_total: 5, n_fail: 1,
      failures: [{ ip: "223.5.5.5", expect: "clean", reason: "accused" }] }));
    fs.writeFileSync(path.join(dir, "08-anchor-sweep-exits.json"), JSON.stringify({
      triggered: true, findings_n: 1,
      gh_issue: { status: "skip", skip_reason: "exists:1217(CLOSED)" },
      webhook: { status: "skip", reason: "exists_issue" },
      dedupe: { status: "hit", issue_number: 1217, truncated: true } }));
    const rep = renderRoundReport({
      roundId: "2026-12-05-1900-health", type: "health", engine: "pipeline-v2",
      ctx: { dir, usage: USAGE_H, state: { stages: [], monthly_admission: null }, envelope: null }, stages: [],
    });
    assert.match(rep, /dedupe=hit\(truncated\)/, "人读面看得到查重结果(#1198 判例:读不了与没登记分开)");
    assert.match(rep, /已有同标题票,未重复外发/, "skip 命中不出裸「已触发」防误读");
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test("健康轮「要你看的事」四种行逐字(P1-2,非空夹具 2026-12-04-1100-health)", () => {
  const st = JSON.parse(fs.readFileSync(path.join(LOOK_DIR, "state.json"), "utf8"));
  const rep = renderRoundReport({
    roundId: "2026-12-04-1100-health", type: "health", engine: "pipeline-v2",
    ctx: { dir: LOOK_DIR, usage: USAGE_H, state: st, envelope: null }, stages: st.stages,
  });
  assert.match(rep, /^# 健康轮 12-04 11:00 — 看一眼。/, "幸存>0=看一眼");
  // 幸存行:复用自动处理那套(hostOf/fileOf + 现象人话)
  assert.match(rep, /- 幸存:example-feed\.invalid 的 feed\.txt 打不开\(404\) — 02-verify-survivors\.json/);
  // 假设行:模型 one_line(h.signal_id URL 不再直出)
  assert.match(rep, /- 假设:429 疑限流,退避重探可证伪 — 03-triage-hypotheses\.json/);
  // 锚巡检行:ip(期望 expect:reason)+ 出口状态(读出口件,P2-7d)
  assert.match(rep, /- 锚巡检不一致:223\.5\.5\.5\(期望 clean:accused by 6 源\(tweetfeed 等\),verdict 仍 benign\);出口已触发 — 08-anchor-sweep\.json/);
  // 工单动作行:source:one_line → outcome 人话 item_id(字段真源 steps.mjs rows[])
  assert.match(rep, /- 工单动作:example_feed:404 疑下线,复探可证伪 → 开新工单 2026-12-04-item-0a1b2c3d4e — 06-itemize-manifest\.json/);
  assert.ok(!rep.includes("锚巡检不一致:?"), "字段名对齐后不再出「?」");
  assert.ok(!rep.includes("工单动作:?"), "工单动作不再出「?」");
});

test("shortNotes:首句去尾「。」不出现「。。」;截断不加「…」(P2-7e)", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "v2-notes-"));
  try {
    fs.writeFileSync(path.join(dir, "d4-enqueue.json"), JSON.stringify({ enqueued: [{ candidate: "a", name: "A" }], flagged: [] }));
    fs.writeFileSync(path.join(dir, "d2-shortlist.json"), JSON.stringify({
      candidates: [{ name: "A", candidate: "a", notes: "未分配地址段名单,权威上游。" }],
    }));
    fs.writeFileSync(path.join(dir, "d3-measure.json"), JSON.stringify({ results: [{ candidate: "a", exclusivity_estimate: 0.9 }] }));
    const st = { stages: [], monthly_admission: null };
    const rep = renderRoundReport({
      roundId: "2026-12-05-0500-discover", type: "discover", engine: "pipeline-v2",
      ctx: { dir, usage: USAGE_D, state: st, envelope: null }, stages: [],
    });
    assert.match(rep, /- A:未分配地址段名单,权威上游。独有比例/, "首句尾部「。」已去,与「独有比例」间只有一个句号");
    assert.ok(!rep.includes("。。"), "不出现双句号");
    fs.writeFileSync(path.join(dir, "d2-shortlist.json"), JSON.stringify({
      candidates: [{ name: "A", candidate: "a", notes: "x".repeat(80) }],
    }));
    const rep2 = renderRoundReport({
      roundId: "2026-12-05-0500-discover", type: "discover", engine: "pipeline-v2",
      ctx: { dir, usage: USAGE_D, state: st, envelope: null }, stages: [],
    });
    assert.ok(!rep2.includes("…"), "截断不加省略号(P2-7e)");
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test("conclusion3Tier:门红/相位异常/取消=失败(P1-3);工件缺席=失败判不了(P2-1);全零健康轮=不用管", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "v2-conclusion3-"));
  try {
    fs.writeFileSync(path.join(dir, "gates.json"), JSON.stringify({
      records: [{ stage: "PROBE", name: "G_PROBE", pass: false, reason: "x" }],
    }));
    const red = conclusion3Tier({ type: "health", dir, stages: [] });
    assert.equal(red.tier, "失败"); // P1-3 改法 A:门红出失败档(标题与结论同步)
    assert.match(red.why, /有 1 道门没过\(检查源之后\)/); // S-1 修批:门名出人话名
    fs.writeFileSync(path.join(dir, "gates.json"), JSON.stringify({ records: [{ stage: "PROBE", name: "G_PROBE", pass: true, reason: "ok" }] }));
    const cancelled = conclusion3Tier({ type: "health", dir, stages: [{ name: "PROBE", status: "cancelled" }] });
    assert.equal(cancelled.tier, "失败"); // P2-1:cancelled 同入失败口径
    assert.match(cancelled.why, /有一段没跑完/); // S-1 修批:相位出人话名
    // P2-1:判定面工件缺席 → 「关键记录文件缺席(…),这轮判不了」,不出「没有信号」
    fs.writeFileSync(path.join(dir, "02-verify-survivors.json"), JSON.stringify({ survivors: [] }));
    const partial = conclusion3Tier({ type: "health", dir, stages: [] });
    assert.equal(partial.tier, "失败");
    assert.match(partial.why, /关键记录文件缺席\(02-verify-suppressed\.json、03-triage-hypotheses\.json、08-anchor-sweep\.json\),这轮判不了/); // S-1 修批
    // 全四件在场、全零 → 不用管;无抑制行 → 「没有信号」合法(缺席≠零已分开)
    fs.writeFileSync(path.join(dir, "02-verify-suppressed.json"), JSON.stringify({ suppressed: [] }));
    fs.writeFileSync(path.join(dir, "03-triage-hypotheses.json"), JSON.stringify({ hypotheses: [] }));
    fs.writeFileSync(path.join(dir, "08-anchor-sweep.json"), JSON.stringify({ n_total: 33, n_fail: 0 }));
    const green = conclusion3Tier({ type: "health", dir, stages: [] });
    assert.equal(green.tier, "不用管");
    assert.match(green.why, /这轮没有信号/); // 全零(非缺席)→ 「没有信号」合法
    fs.writeFileSync(path.join(dir, "d4-enqueue.json"), JSON.stringify({ enqueued: [{ candidate: "a", name: "A" }], flagged: [] }));
    const rul = conclusion3Tier({ type: "discover", dir, stages: [] });
    assert.equal(rul.tier, "要你裁");
    // discover 判定面缺席同口径(P2-1)
    const dir2 = fs.mkdtempSync(path.join(os.tmpdir(), "v2-conclusion3-d-"));
    try {
      const nod4 = conclusion3Tier({ type: "discover", dir: dir2, stages: [] });
      assert.equal(nod4.tier, "失败");
      assert.match(nod4.why, /关键记录文件缺席\(d4-enqueue\.json\),这轮判不了/); // S-1 修批
    } finally { fs.rmSync(dir2, { recursive: true, force: true }); }
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test("humanDur 人话耗时:不满一分钟「42 秒」/ 满一小时「1 小时 03 分」(#961 修批第 6 条)", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "v2-dur-"));
  try {
    const st = { stages: [], monthly_admission: null };
    const render = (durs) => renderRoundReport({
      roundId: "2026-12-05-1900-health", type: "health", engine: "pipeline-v2",
      ctx: { dir, usage: USAGE_H, state: st, envelope: null },
      stages: durs.map((dur_ms, i) => ({ name: `S${i}`, status: "done", dur_ms })),
    });
    assert.match(render([42000]), /耗时 42 秒;/);
    assert.match(render([3780000]), /耗时 1 小时 03 分;/);
    assert.match(render([61000]), /耗时 1 分 01 秒;/);
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test("老报告字节不变:writeRoundReport 只写本轮件名,不动既有 packages/*.md(夹具对拍)", () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "v2-report-byte-"));
  try {
    const oldName = "2026-10-23-health-0304.md"; // 老格式包(2026-10-23 前)
    const oldBytes = Buffer.from("# 老格式报告\n\n## 注入判例\n- x.md\n", "utf8");
    fs.writeFileSync(path.join(tmp, oldName), oldBytes);
    writeRoundReport({
      roundId: "2026-12-05-1900-health", type: "health", engine: "pipeline-v2",
      ctx: { dir: HEALTH_DIR, usage: USAGE_H, state: JSON.parse(fs.readFileSync(path.join(HEALTH_DIR, "state.json"), "utf8")), envelope: null },
      stages: [], opsRoot: tmp,
    });
    assert.ok(oldBytes.equals(fs.readFileSync(path.join(tmp, oldName))), "老报告一个字不改");
    assert.ok(fs.existsSync(path.join(tmp, "packages", reportNameOf("2026-12-05-1900-health"))), "本轮报告照常落盘");
  } finally { fs.rmSync(tmp, { recursive: true, force: true }); }
});

// ── 哈希留档落后行(#1046 H5):over_24h 非空 →「这轮查了什么」加一行;空 → 不加行(别刷屏)──
test("「这轮查了什么」:哈希留档落后超 24 小时写一行;无登记不加行(#1046 H5)", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "v2-ret-lag-"));
  try {
    fs.writeFileSync(path.join(dir, "gates.json"), JSON.stringify({ records: [] }));
    fs.writeFileSync(path.join(dir, "02-verify-survivors.json"), JSON.stringify({ survivors: [] }));
    fs.writeFileSync(path.join(dir, "02-verify-suppressed.json"), JSON.stringify({ suppressed: [] }));
    fs.writeFileSync(path.join(dir, "03-triage-hypotheses.json"), JSON.stringify({ hypotheses: [] }));
    fs.writeFileSync(path.join(dir, "08-anchor-sweep.json"), JSON.stringify({ n_total: 5, n_fail: 0 }));
    // 无登记:不加行
    fs.writeFileSync(path.join(dir, "01-probe-summary.json"), JSON.stringify({
      urls_n: 5, buckets: {}, retention_lag: { file_present: false, over_24h: [] } }));
    const rep0 = renderRoundReport({
      roundId: "2026-12-05-1900-health", type: "health", engine: "pipeline-v2",
      ctx: { dir, usage: USAGE_H, state: { stages: [], monthly_admission: null }, envelope: null }, stages: [],
    });
    assert.ok(!rep0.includes("哈希留档落后"), "无落后登记不写行(别刷屏)");
    // 两条超 24 小时登记:加一行,源名如实列 + 最老登记时刻
    fs.writeFileSync(path.join(dir, "01-probe-summary.json"), JSON.stringify({
      urls_n: 5, buckets: {},
      retention_lag: { file_present: true, sources: [
        { source: "threatfox", at: "2026-12-14T03:00:00Z", epoch: 3 },
        { source: "urlhaus", at: "2026-12-14T09:00:00Z", epoch: 9 }],
        over_24h: ["threatfox", "urlhaus"], oldest_at: "2026-12-14T03:00:00Z" } }));
    const rep = renderRoundReport({
      roundId: "2026-12-05-1900-health", type: "health", engine: "pipeline-v2",
      ctx: { dir, usage: USAGE_H, state: { stages: [], monthly_admission: null }, envelope: null }, stages: [],
    });
    // #1141 措辞:连着失败或超过 24 小时(键名 over_24h 不动)
    assert.match(rep, /- 哈希留档落后\(连着失败或超过 24 小时\):threatfox、urlhaus\(最老登记 2026-12-14T03:00:00Z\)。 — 01-probe-summary\.json/);
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

// ── #1198 C:read_error 时报告要与「没有登记」分开显示(steps.mjs retentionLagReading
// 带的 read_error:true 此前只进 01-probe-summary.json,轮报告里两种态长得一样)──
test("「这轮查了什么」:哈希留档读不了(read_error)写「读不了」行,不与无登记混淆(#1198 C)", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "v2-ret-readerr-"));
  try {
    fs.writeFileSync(path.join(dir, "gates.json"), JSON.stringify({ records: [] }));
    fs.writeFileSync(path.join(dir, "02-verify-survivors.json"), JSON.stringify({ survivors: [] }));
    fs.writeFileSync(path.join(dir, "02-verify-suppressed.json"), JSON.stringify({ suppressed: [] }));
    fs.writeFileSync(path.join(dir, "03-triage-hypotheses.json"), JSON.stringify({ hypotheses: [] }));
    fs.writeFileSync(path.join(dir, "08-anchor-sweep.json"), JSON.stringify({ n_total: 5, n_fail: 0 }));
    fs.writeFileSync(path.join(dir, "01-probe-summary.json"), JSON.stringify({
      urls_n: 5, buckets: {},
      retention_lag: { file_present: false, sources: [], over_24h: [], oldest_at: null, read_error: true } }));
    const rep = renderRoundReport({
      roundId: "2026-12-05-1900-health", type: "health", engine: "pipeline-v2",
      ctx: { dir, usage: USAGE_H, state: { stages: [], monthly_admission: null }, envelope: null }, stages: [],
    });
    assert.match(rep, /读不了/, "read_error 时报告文本含「读不了」(与没有登记分开)");
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

// ── #2000:哈希留档状态(retention_status)读数面 ──
// 结论档:behind/interrupted/long_running 任一出现 → 至少「看一眼」;
// in_flight/grace/anomaly 不算红;读不了(ok:false)不改结论档,只在
// 「这轮查了什么」多一行。「要你看的事」每个要人看的源一行(三种状态
// 三种写法);「这轮查了什么」一行计数(七桶,零也写;anomaly 桶 R1 已裁,
// 只计数不升档)。只报不处置。
const retFix = (retention_status) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "v2-ret-status-"));
  fs.writeFileSync(path.join(dir, "gates.json"), JSON.stringify({ records: [] }));
  fs.writeFileSync(path.join(dir, "02-verify-survivors.json"), JSON.stringify({ survivors: [] }));
  fs.writeFileSync(path.join(dir, "02-verify-suppressed.json"), JSON.stringify({ suppressed: [] }));
  fs.writeFileSync(path.join(dir, "03-triage-hypotheses.json"), JSON.stringify({ hypotheses: [] }));
  fs.writeFileSync(path.join(dir, "08-anchor-sweep.json"), JSON.stringify({ n_total: 5, n_fail: 0 }));
  const probe = { urls_n: 5, buckets: {}, retention_lag: { file_present: false, over_24h: [] } };
  if (retention_status !== undefined) probe.retention_status = retention_status;
  fs.writeFileSync(path.join(dir, "01-probe-summary.json"), JSON.stringify(probe));
  return dir;
};
const renderRet = (dir) => renderRoundReport({
  roundId: "2026-12-05-1900-health", type: "health", engine: "pipeline-v2",
  ctx: { dir, usage: USAGE_H, state: { stages: [], monthly_admission: null }, envelope: null }, stages: [],
});

test("#2000 结论档:落后/中断/进行过久 → 看一眼(why 逐字);在途/宽限/纪元异常不算红", () => {
  const behind1 = { ran: true, ok: true, rc: 1, report: { schema: 1, rc: 1, unavailable: null, sources: [
    { name: "threatfox", state: "behind", keys_epoch: 12, archived_epoch: 11, lag_age_s: 8640, round_at: null, round_age_s: null, owner_alive: null }] } };
  const c1 = conclusion3Tier({ type: "health", dir: retFix(behind1), stages: [] });
  assert.equal(c1.tier, "看一眼");
  assert.equal(c1.why, "哈希留档落后 / 中断 / 进行过久的源有 1 个,详见「要你看的事」。");
  // 只有 in_flight / grace / anomaly → 不用管
  const soft = { ran: true, ok: true, rc: 0, report: { schema: 1, rc: 0, unavailable: null, sources: [
    { name: "a", state: "in_flight", keys_epoch: 5, archived_epoch: 5, lag_age_s: 0, round_at: "x", round_age_s: 60, owner_alive: true },
    { name: "b", state: "grace", keys_epoch: 5, archived_epoch: 4, lag_age_s: 60, round_at: null, round_age_s: null, owner_alive: null },
    { name: "c", state: "anomaly", keys_epoch: 4, archived_epoch: 5, lag_age_s: null, round_at: null, round_age_s: null, owner_alive: null }] } };
  const c2 = conclusion3Tier({ type: "health", dir: retFix(soft), stages: [] });
  assert.equal(c2.tier, "不用管");
  assert.equal(c2.why, "这轮没有信号。");
  // API key 被关 + 落后源同时成立:两句拼接逐字
  const dir3 = retFix(behind1);
  const p3 = JSON.parse(fs.readFileSync(path.join(dir3, "01-probe-summary.json"), "utf8"));
  p3.api_keys = { disabled: true };
  fs.writeFileSync(path.join(dir3, "01-probe-summary.json"), JSON.stringify(p3));
  const c3 = conclusion3Tier({ type: "health", dir: dir3, stages: [] });
  assert.equal(c3.tier, "看一眼");
  assert.equal(c3.why, "API key 功能被关(鉴权探针 503);哈希留档落后 / 中断 / 进行过久的源有 1 个,详见「要你看的事」。");
  // 工件里没有 retention_status 键(旧工件)→ 与今天相同(不用管/这轮没有信号)
  const c4 = conclusion3Tier({ type: "health", dir: retFix(undefined), stages: [] });
  assert.equal(c4.tier, "不用管");
  assert.equal(c4.why, "这轮没有信号。");
});

test("#2000 要你看的事:三种状态三种写法逐字;计数行七桶齐、零也写(R1 已裁,anomaly 只计数)", () => {
  const rs = { ran: true, ok: true, rc: 1, report: { schema: 1, rc: 1, unavailable: null, sources: [
    { name: "threatfox", state: "behind", keys_epoch: 12, archived_epoch: 11, lag_age_s: 8640, round_at: null, round_age_s: null, owner_alive: null },
    { name: "urlhaus", state: "interrupted", keys_epoch: 9, archived_epoch: 9, lag_age_s: 0, round_at: "2026-12-25T20:00:00Z", round_age_s: null, owner_alive: false },
    { name: "codelake", state: "long_running", keys_epoch: 7, archived_epoch: 7, lag_age_s: 0, round_at: "x", round_age_s: 9000, owner_alive: true },
    { name: "soft1", state: "in_flight", keys_epoch: 7, archived_epoch: 7, lag_age_s: 0, round_at: "x", round_age_s: 60, owner_alive: true },
    { name: "soft2", state: "grace", keys_epoch: 7, archived_epoch: 6, lag_age_s: 60, round_at: null, round_age_s: null, owner_alive: null },
    { name: "soft3", state: "anomaly", keys_epoch: 6, archived_epoch: 7, lag_age_s: null, round_at: null, round_age_s: null, owner_alive: null }] } };
  const rep = renderRet(retFix(rs));
  assert.match(rep, /# 健康轮 12-05 19:00 — 看一眼。/, "三种要人看的状态在 → 结论看一眼");
  assert.ok(rep.includes("- 哈希留档落后:threatfox(键库纪元 12,留档纪元 11,已落后 2.4 小时) — 01-probe-summary.json"), "behind 行逐字");
  assert.ok(rep.includes("- 哈希留档归档中断:urlhaus(上一轮始于 2026-12-25T20:00:00Z,归档进程已不在) — 01-probe-summary.json"), "interrupted 行逐字");
  assert.ok(rep.includes("- 哈希留档归档进行过久:codelake(这一轮已进行 2.5 小时) — 01-probe-summary.json"), "long_running 行逐字");
  assert.ok(rep.includes("- 哈希留档状态:命令行 status 读到源 6 个(落后 1、中断 1、进行过久 1、归档在途 1、宽限 1、纪元异常 1、键库定位不到 0)。 — 01-probe-summary.json"), "计数行逐字(七桶含纪元异常)");
  assert.ok(rep.includes("纪元异常 1"), "anomaly 进计数行(R1 已裁,#1999)");
});

// #2043 回修 P2-1:命令行退 1 但没有要人看的源(stats_match=false 或 _lag.json 在)
// 时,不能与退 0 一字不差地写全零计数行;多一行写明退 1,只进「这轮查了什么」,结论档不动。
test("#2000 回修 P2-1:命令行退 1 无要人看的源 → 报告写明退 1,结论仍不用管", () => {
  const mk = (extra) => ({ ran: true, ok: true, rc: 1, report: { schema: 1, rc: 1, unavailable: null,
    ...extra, sources: [
      { name: "ok1", state: "synced", keys_epoch: 5, archived_epoch: 5, lag_age_s: 0, round_at: null, round_age_s: null, owner_alive: null }] } });
  const dir1 = retFix(mk({ stats_match: false, lag_file: false }));
  const rep1 = renderRet(dir1);
  assert.ok(rep1.includes("- 哈希留档状态:命令行退 1:条数核对未通过,没有要人看的源。 — 01-probe-summary.json"), "退 1 行逐字(stats_match=false)");
  assert.equal(conclusion3Tier({ type: "health", dir: dir1, stages: [] }).tier, "不用管", "退 1 不改结论档");
  const dir2 = retFix(mk({ stats_match: null, lag_file: true }));
  const rep2 = renderRet(dir2);
  assert.ok(rep2.includes("- 哈希留档状态:命令行退 1:_lag.json 在(登记着上次归档失败),没有要人看的源。 — 01-probe-summary.json"), "退 1 行逐字(lag_file)");
  assert.equal(conclusion3Tier({ type: "health", dir: dir2, stages: [] }).tier, "不用管");
});

test("#2000 archived_epoch null 写 —;round_at 缺写 ?;读不了与不可用各一行逐字", () => {
  const rs = { ran: true, ok: true, rc: 1, report: { schema: 1, rc: 1, unavailable: null, sources: [
    { name: "nostore", state: "behind", keys_epoch: 12, archived_epoch: null, lag_age_s: 8640, round_at: null, round_age_s: null, owner_alive: null },
    { name: "noround", state: "interrupted", keys_epoch: 9, archived_epoch: 9, lag_age_s: 0, round_at: null, round_age_s: null, owner_alive: false }] } };
  const rep = renderRet(retFix(rs));
  assert.ok(rep.includes("- 哈希留档落后:nostore(键库纪元 12,留档纪元 —,已落后 2.4 小时) — 01-probe-summary.json"), "archived_epoch null → —");
  assert.ok(rep.includes("- 哈希留档归档中断:noround(上一轮始于 ?,归档进程已不在) — 01-probe-summary.json"), "round_at 缺 → ?");
  // ok:false(命令行读不了,reason=timeout)只多一行,不改结论档
  const bad = renderRet(retFix({ ran: true, ok: false, rc: null, reason: "timeout", detail: "killed" }));
  assert.match(bad, / — 不用管。/, "读不了不升级结论档");
  assert.ok(bad.includes("- 哈希留档状态读不了(timeout),这轮没有读到留档状态。 — 01-probe-summary.json"), "读不了行逐字");
  // ok:true 但 report.unavailable 非空(rc 2 留档不可用)同口径
  const un = renderRet(retFix({ ran: true, ok: true, rc: 2, report: { schema: 1, rc: 2, unavailable: "unavailable: no retention dir", sources: [] } }));
  assert.ok(un.includes("- 哈希留档状态读不了(unavailable: no retention dir),这轮没有读到留档状态。 — 01-probe-summary.json"), "unavailable 行逐字");
});

test("#2000 retention_status 缺席(旧轮工件):不加行不报错", () => {
  const rep = renderRet(retFix(undefined));
  assert.ok(!rep.includes("哈希留档状态"), "键缺席不加行(宁少算)");
});

// ── #2101:两处留档读数交叉核对(命令行 status --json 对 /api/db-status 那条路)──
// 逐源只看盘上事实:留档纪元不一样、或一边要人看一边不用管 → 标;
// 两条时间线豁免(命令行 grace 对那边 behind、命令行 in_flight 对那边 long_running)、
// unknown、单边缺席、键库纪元不同 → 不标只计数。db_status 块缺席(旧工件)或
// unavailable(那边没读到)不标、结论档不变。只报不处置,退出码链不动。
const row = (name, state, keys_epoch, archived_epoch) => (
  { name, state, keys_epoch, archived_epoch, lag_age_s: null, round_at: null, round_age_s: null, owner_alive: null });
const db = (rows, warnings = null) => ({ unavailable: null, warnings, rows });
const cliRs = (sources, reportExtra = {}) => (
  { ran: true, ok: true, rc: 0, report: { schema: 1, rc: 0, unavailable: null, sources, ...reportExtra } });

const XC_DIR_SENTINEL = (dir, retention_status) => {
  const p = JSON.parse(fs.readFileSync(path.join(dir, "01-probe-summary.json"), "utf8"));
  p.retention_status = retention_status;
  fs.writeFileSync(path.join(dir, "01-probe-summary.json"), JSON.stringify(p));
  return dir;
};

// ① db-status 说落后、命令行说已同步 → 不一致行 + 告警句原话行 + 核对行;档「看一眼」
test("#2101 ① db 说落后命令行说同步 → 逐源一行、告警句原话、结论看一眼(why 逐字)", () => {
  const rs = cliRs([row("src_a", "synced", 3, 3), row("src_b", "synced", 5, 5)],
    { db_status: db({ src_a: { state: "behind", archived_epoch: null, keys_epoch: 3, age_s: 2880 },
      src_b: { state: "ok", archived_epoch: 5, keys_epoch: 5, age_s: 0 } },
      "哈希留档落后:src_a(键库纪元 3, 留档纪元 None, 已落后 0.8 小时)") });
  const dir = XC_DIR_SENTINEL(retFix(rs), rs);
  const rep = renderRet(dir);
  assert.ok(rep.includes("- 两处读数不一致：src_a(命令行 status 说已同步,键库纪元 3,留档纪元 3;/api/db-status 那边说落后,键库纪元 3,留档纪元 None) — 01-probe-summary.json"), "不一致行逐字");
  assert.ok(rep.includes("- /api/db-status 的告警句原话:哈希留档落后:src_a(键库纪元 3, 留档纪元 None, 已落后 0.8 小时) — 01-probe-summary.json"), "告警句原话行逐字");
  assert.ok(rep.includes("- 两处留档读数核对:逐源对过 2 个,不一致的源有 1 个,见「要你看的事」。 — 01-probe-summary.json"), "核对行逐字");
  assert.ok(!rep.includes("src_b(命令行"), "一致的源不标");
  const c = conclusion3Tier({ type: "health", dir, stages: [] });
  assert.equal(c.tier, "看一眼", "不一致 → 至少看一眼(不是失败)");
  assert.equal(c.why, "两处留档读数不一致的源有 1 个,详见「要你看的事」。");
});

// ② 命令行说落后、db-status 说正常(纪元不同)→ 反方向也标;与留档落后同在两句拼接
test("#2101 ② 命令行落后 db 正常 → 标;结论 why 与留档落后句拼接逐字", () => {
  const rs = cliRs([row("src_a", "behind", 3, 2)],
    { db_status: db({ src_a: { state: "ok", archived_epoch: 3, keys_epoch: 3, age_s: 0 } }) });
  const dir = XC_DIR_SENTINEL(retFix(rs), rs);
  const rep = renderRet(dir);
  assert.ok(rep.includes("- 两处读数不一致：src_a(命令行 status 说落后,键库纪元 3,留档纪元 2;/api/db-status 那边说正常,键库纪元 3,留档纪元 3) — 01-probe-summary.json"), "反方向不一致行逐字");
  const c = conclusion3Tier({ type: "health", dir, stages: [] });
  assert.equal(c.tier, "看一眼");
  assert.equal(c.why, "哈希留档落后 / 中断 / 进行过久的源有 1 个;两处留档读数不一致的源有 1 个,详见「要你看的事」。");
});

// ③ 两边一致 → 只多「一致」一行,结论档不变
test("#2101 ③ 两边一致 → 只写一致行,档位不变,不出不一致行", () => {
  const rs = cliRs([row("src_a", "synced", 3, 3)],
    { db_status: db({ src_a: { state: "ok", archived_epoch: 3, keys_epoch: 3, age_s: 0 } }) });
  const dir = XC_DIR_SENTINEL(retFix(rs), rs);
  const rep = renderRet(dir);
  assert.ok(rep.includes("- 两处留档读数一致：逐源对过 1 个。 — 01-probe-summary.json"), "一致行逐字");
  assert.ok(!rep.includes("两处读数不一致："), "一致时无不一致行");
  assert.equal(conclusion3Tier({ type: "health", dir, stages: [] }).tier, "不用管");
});

// ④ 没法比的三种不标只计数;两条时间线豁免;compared 为 0 的写法
test("#2101 ④ unknown / 单边缺席 / 键库纪元不同不标;grace-behind 与 in_flight-long_running 豁免", () => {
  const rs = cliRs([row("src_u", "unknown", null, null), row("src_d", "synced", 4, 4), row("src_g", "grace", 3, 2)],
    { db_status: db({ src_g: { state: "behind", archived_epoch: 2, keys_epoch: 3, age_s: 60 } }) });
  const dir = XC_DIR_SENTINEL(retFix(rs), rs);
  const rep = renderRet(dir);
  assert.ok(rep.includes("- 两处留档读数一致：逐源对过 1 个(另有 2 个没法比)。 — 01-probe-summary.json"), "一致行带没法比计数(单边缺席 src_d + unknown src_u)");
  assert.ok(!rep.includes("两处读数不一致："), "时间线豁免不标");
  assert.equal(conclusion3Tier({ type: "health", dir, stages: [] }).tier, "不用管");
  // 键库纪元不同 → 没法比;只剩 in_flight 对 long_running 同纪元 → 豁免不标
  const rs2 = cliRs([row("src_x", "in_flight", 3, 3)],
    { db_status: db({ src_x: { state: "long_running", archived_epoch: 3, keys_epoch: 3, age_s: 9000 } }) });
  const dir2 = XC_DIR_SENTINEL(retFix(rs2), rs2);
  const rep2 = renderRet(dir2);
  assert.ok(rep2.includes("- 两处留档读数一致：逐源对过 1 个。 — 01-probe-summary.json"), "in_flight 对 long_running 豁免");
  assert.ok(!rep2.includes("两处读数不一致："), "豁免不出不一致行");
  // 全部没法比:命令行只有 unknown,db 没有行
  const rs3 = cliRs([row("src_u", "unknown", null, null)], { db_status: db({}) });
  const dir3 = XC_DIR_SENTINEL(retFix(rs3), rs3);
  assert.ok(renderRet(dir3).includes("- 两处留档读数核对:这轮没有能逐源对的(命令行读到源 1 个)。 — 01-probe-summary.json"), "全没法比写法");
});

// ⑤ 那条路没读到(unavailable)→ 只多一行说明,结论档不变
test("#2101 ⑤ db_status.unavailable → 只写没读到行,不写一致行,档位不变", () => {
  const rs = cliRs([row("src_a", "synced", 3, 3)],
    { db_status: { unavailable: "RuntimeError: boom", warnings: null, rows: null } });
  const dir = XC_DIR_SENTINEL(retFix(rs), rs);
  const rep = renderRet(dir);
  assert.ok(rep.includes("- /api/db-status 那条路的留档读数没读到(RuntimeError: boom),这轮没有核对两处读数。 — 01-probe-summary.json"), "没读到行逐字");
  assert.ok(!rep.includes("两处留档读数一致"), "没读到不出一致行");
  assert.equal(conclusion3Tier({ type: "health", dir, stages: [] }).tier, "不用管");
});

// ⑥ 旧工件(没有 db_status 键)→ 不加行、结论档与 #2000 相同(防回归)
test("#2101 ⑥ 旧工件无 db_status 键 → 不加任何核对行,渲染与今天相同", () => {
  const rs = cliRs([row("src_a", "synced", 3, 3)]);
  const dir = XC_DIR_SENTINEL(retFix(rs), rs);
  const rep = renderRet(dir);
  assert.ok(!rep.includes("两处留档读数"), "无 db_status 不加核对行");
  assert.ok(!rep.includes("两处读数不一致："), "无 db_status 不加不一致行");
  assert.equal(conclusion3Tier({ type: "health", dir, stages: [] }).tier, "不用管");
});

// ── #1727(设计件 design-1714 §4b):引擎侧失败面读数行 ─────────────
// Python 侧产键的镜像钉在 backend/tests/test_failure_ledger.py
// (test_failure_summary_key_names_mirror_round_report_consumer):
// failure-summary.json 的 failure_source_count_7d / recent_failures[].count_7d
// / .source / .category 两侧同名,改任一侧必须两侧同批。

test("#1727 引擎侧失败面:failure-summary.json 在场 → 读数行逐字(有失败形)", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "v2-fsum-"));
  const opsRoot = fs.mkdtempSync(path.join(os.tmpdir(), "v2-fsum-ops-"));
  try {
    fs.writeFileSync(path.join(opsRoot, "failure-summary.json"), JSON.stringify({
      failure_source_count_7d: 2,
      recent_failures: [
        { source: "foo", category: "http_status", count_7d: 3 },
        { source: "bar", category: "memory", count_7d: 1 },
      ],
    }));
    const rep = renderRoundReport({
      roundId: "2026-12-21-0500-health", type: "health", engine: "pipeline-v2",
      ctx: { dir, usage: USAGE_H, state: {}, envelope: null },
      stages: [], opsRoot,
    });
    assert.ok(rep.includes(
      "- 引擎侧近 7 天刷新失败:2 源 / 4 次,最多 foo(http_status,3 次) — failure-summary.json"),
      "读数行逐字(改行文案或键名本断言红):\n" + rep.split("\n").filter((l) => l.includes("引擎侧")).join("\n"));
  } finally { fs.rmSync(dir, { recursive: true, force: true }); fs.rmSync(opsRoot, { recursive: true, force: true }); }
});

test("#1727 引擎侧失败面:零失败照写 0 源行;文件缺席不写该行(宁少算)", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "v2-fsum-"));
  const opsRoot = fs.mkdtempSync(path.join(os.tmpdir(), "v2-fsum-ops-"));
  try {
    fs.writeFileSync(path.join(opsRoot, "failure-summary.json"), JSON.stringify({
      failure_source_count_7d: 0, recent_failures: [] }));
    const rep = renderRoundReport({
      roundId: "2026-12-21-0500-health", type: "health", engine: "pipeline-v2",
      ctx: { dir, usage: USAGE_H, state: {}, envelope: null },
      stages: [], opsRoot,
    });
    assert.ok(rep.includes("- 引擎侧近 7 天刷新失败:0 源 — failure-summary.json"));
    fs.unlinkSync(path.join(opsRoot, "failure-summary.json"));
    const repNoFile = renderRoundReport({
      roundId: "2026-12-21-0500-health", type: "health", engine: "pipeline-v2",
      ctx: { dir, usage: USAGE_H, state: {}, envelope: null },
      stages: [], opsRoot,
    });
    assert.ok(!repNoFile.includes("引擎侧"), "文件缺席不得造行(不编数字)");
  } finally { fs.rmSync(dir, { recursive: true, force: true }); fs.rmSync(opsRoot, { recursive: true, force: true }); }
});

// 卡 8 R1c:锚巡检降级(巡检命令失败)→「没做的检查」出人话句,信封 reason 进尾注并压成
// 一行,工件原文不动。改前这一行写的是「原因工件缺席」(工件明明在,是表里缺这一行)。
// 人话句在断言里逐字写(不写成带反斜杠的正则):文案同步门按原句做子串比对,它的自测
// (scripts/test_check_copy_sync.py)也是把原句从镜像文件里替换掉来证红。
test("没做的检查:ANCHOR_SWEEP 降级取信封 reason 出人话句,换行压成一行(卡 8 R1c)", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "v2-round-report-anchor-"));
  const SENTENCE = "锚巡检这轮没跑成(巡检命令失败):没有锚巡检读数,门按旁路记,巡检的出口也没触发。";
  const lines = (rep) => rep.split("\n").filter((l) => l.startsWith("- ANCHOR_SWEEP:"));
  const render = (stage) => renderRoundReport({
    roundId: "2026-12-05-1900-health", type: "health", engine: "pipeline-v2",
    ctx: { dir, usage: USAGE_H, state: { stages: [], monthly_admission: null }, envelope: null },
    stages: [stage],
  });
  try {
    const reason = "anchor sweep crashed\n  at sweep.mjs:12\texit 2";
    fs.writeFileSync(path.join(dir, "08-anchor-sweep.json"), JSON.stringify({ ok: false, code: "infra", reason }));
    let rep = render({ name: "ANCHOR_SWEEP", status: "degraded", dur_ms: 0 });
    assert.deepEqual(lines(rep), [
      `- ANCHOR_SWEEP:${SENTENCE}(原因原文:anchor sweep crashed   at sweep.mjs:12 exit 2) — 08-anchor-sweep.json`,
    ]);
    assert.ok(!rep.includes("原因工件缺席"), "工件在场不许再写「原因工件缺席」");
    assert.equal(JSON.parse(fs.readFileSync(path.join(dir, "08-anchor-sweep.json"), "utf8")).reason, reason, "工件原文不动");
    // 状态不是 degraded(例如被 skipWhen 跳过)时不套这句人话
    rep = render({ name: "ANCHOR_SWEEP", status: "skipped", dur_ms: 0 });
    assert.ok(!rep.includes(SENTENCE), "skipped 不套降级的人话句");
    // 信封没有 reason:回落原始状态,不造话
    fs.writeFileSync(path.join(dir, "08-anchor-sweep.json"), JSON.stringify({ ok: false, code: "infra" }));
    rep = render({ name: "ANCHOR_SWEEP", status: "degraded", dur_ms: 0 });
    assert.deepEqual(lines(rep), ["- ANCHOR_SWEEP:状态 degraded(原因工件缺席) — 08-anchor-sweep.json"]);
    // reason 是空串:人话句照出,但不拼空尾注「(原因原文:)」(review-2092 P3-1)
    fs.writeFileSync(path.join(dir, "08-anchor-sweep.json"), JSON.stringify({ ok: false, code: "infra", reason: "" }));
    rep = render({ name: "ANCHOR_SWEEP", status: "degraded", dur_ms: 0 });
    assert.deepEqual(lines(rep), [`- ANCHOR_SWEEP:${SENTENCE} — 08-anchor-sweep.json`]);
    assert.ok(!rep.includes("(原因原文:)"), "空 reason 不许拼空尾注");
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});
