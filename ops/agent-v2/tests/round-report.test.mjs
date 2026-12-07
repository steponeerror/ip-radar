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
  // unreachable 带错误码人话、frozen 带天数与最后更新日期,两夹具种都钉)
  assert.match(rep, /- blocklist\.greensnow\.co 的 greensnow\.txt 打不开\(503\)→ 已挂在工单 2026-10-24-item-0c36611898 — 02-verify-suppressed\.json/);
  assert.match(rep, /- hosteons\.com 的 hosteons\.geofeed\.txt 675 天没更新\(最后 2025-01-29\)→ 已挂在工单 2026-12-04-item-acf3cb899c — 02-verify-suppressed\.json/);
  assert.match(rep, /- spartanhost\.org 的 spartanhost-geofeed\.csv 292 天没更新\(最后 2026-02-15\)→ 已挂在工单/);
  assert.ok(!rep.includes("vps_geofeeds 的"), "主机名取 url host,不再直出源名");
  // 这轮查了什么:探测分布桶中文 + 锚巡检
  assert.match(rep, /147 个订阅地址:81 个有更新,59 个不带更新时间\(判不了新旧\),4 个要密钥,2 个长期没更新,1 个打不开/);
  assert.match(rep, /锚巡检\(33 个答案已知的地段\):全部正常/);
  // 没做的检查:工件 reason 直引;门全过句不在本段(#961 修批第 5 条挪 ## 门首行)
  assert.match(rep, /SAME_START_AUDIT:IP_RADAR_SAME_START_AUDIT 未开\(缺省关;生产 cron 显式开,#479 乙\)/);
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
  const order = ["## 要你裁的事", "## 先记下不加的", "## 这轮怎么找的", "## 没做的", "## 成本", "## 门", "## 原始记录"];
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
  // 怎么找的:范围 + 挑选 + 实测
  assert.match(rep, /范围 84 个候选\(registry 73 \+ needs 11 \+ web 0\)/);
  assert.match(rep, /逐个实测 5 个,4 个能拿到\(hold 1\)/);
  // 没做的:issue 出口 skip 原因直引
  assert.match(rep, /自动开工单没做:no_auto_emit\(出口改候选清单件,所有者 selected\.txt 点头后才开票,#563\/#528\)/);
});

test("conclusion3Tier:门红=要你裁;全零健康轮=不用管;工件缺席不出数字(宁少算)", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "v2-conclusion3-"));
  try {
    fs.writeFileSync(path.join(dir, "gates.json"), JSON.stringify({
      records: [{ stage: "PROBE", name: "G_PROBE", pass: false, reason: "x" }],
    }));
    const red = conclusion3Tier({ type: "health", dir, stages: [] });
    assert.equal(red.tier, "要你裁");
    assert.match(red.why, /有门红:G_PROBE/);
    fs.writeFileSync(path.join(dir, "gates.json"), JSON.stringify({ records: [{ stage: "PROBE", name: "G_PROBE", pass: true, reason: "ok" }] }));
    fs.writeFileSync(path.join(dir, "02-verify-survivors.json"), JSON.stringify({ survivors: [] }));
    const green = conclusion3Tier({ type: "health", dir, stages: [] });
    assert.equal(green.tier, "不用管");
    assert.match(green.why, /这轮没有信号/); // 无抑制工件 → 不造「N 条老问题」
    fs.writeFileSync(path.join(dir, "d4-enqueue.json"), JSON.stringify({ enqueued: [{ candidate: "a", name: "A" }], flagged: [] }));
    const rul = conclusion3Tier({ type: "discover", dir, stages: [] });
    assert.equal(rul.tier, "要你裁");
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
