// opsReport.test.ts — 档案页报告解析器单测(brief §C)。
// 夹具 = 生产 ops 树真实报告(src/__fixtures__/ops-reports/,见该目录 README):
// 新格式 = spec(report-content-spec.md)段序;旧格式 = 概览/相位/门/分型读数/信封
// 五节(2026-12-02~07 形)与中期「运营轮报告」形;早期包 = 2026-10-23 前降级路。
import { describe, it, expect } from "vitest";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import {
  HEALTH_GATE_EXPLAINERS, DISCOVER_GATE_EXPLAINERS,
  HEALTH_GATE_HUMAN, DISCOVER_GATE_HUMAN,
  headlineConclusion, humanConclusion, humanizeFailureConclusion, legacyStatus,
  nameInfo, parseReport, parseHumanDur, reportStatus, TIER_MATERIAL_RE,
} from "../opsReport";

const FIX = join(import.meta.dirname ?? "__dirname", "../../__fixtures__/ops-reports");
const read = (name: string) => readFileSync(join(FIX, name), "utf8");

describe("opsReport.parseReport — 新格式(spec §1 段序)", () => {
  const health = () => parseReport(read("2026-12-05-1900-health.md"));

  it("健康轮:kind=new、三档结论=不用管、为什么一句", () => {
    const d = health();
    expect(d.kind).toBe("new");
    expect(d.tier).toBe("不用管");
    expect(d.conclusion).toBe("这轮没有需要你看的新事;3 条信号都是老问题,已挂在处理中的工单里。");
  });

  it("正文人话段按文件序(自动处理/查了什么/没做的;成本段不进正文,#961 第 7 条),门与原始记录单独走", () => {
    const d = health();
    // 段头带条数(#961 评审 P2-7c:「自动处理了什么(3 条)」)
    expect(d.sections.map((s) => s.heading)).toEqual([
      "自动处理了什么(3 条)", "这轮查了什么", "没做的检查",
    ]);
    // 本轮工件 gates.json 只有 10 道(G_DISPATCH 跳过相位无门记录;spec 口径 11 道=全相位)
    expect(d.gates.length).toBe(10);
    expect(d.gates[0]).toMatchObject({ name: "G_PROBE", stage: "PROBE", pass: true, reason: expect.stringContaining("urls_n=147") });
    expect(d.gates[0].inputs).toContain("01-probe-summary.json"); // 读取列(门点开「读了哪些文件」)
    expect(d.rawText).toContain("## 原始记录");
    expect(d.rawText).toContain("## 相位");
    expect(d.rawText).toContain("## 分型读数"); // 信封仅在有 LLM 信封的轮出现(本轮 fixture 无)
    expect(d.steps).toEqual([]); // 新格式相位沉原始记录,正文无步骤列表
  });

  it("成本行 → 耗时/金额/月度准入进元数据(人话耗时;成本段自身不进正文,#961 第 7 条)", () => {
    const d = health();
    expect(d.durationMs).toBe(61000); // 耗时 1 分 01 秒
    expect(d.usage?.cost).toBe("0.00165925");
    expect(d.monthly).toMatchObject({ month: "2026-12", spend: "0.03738339", cap: "30" });
    expect(d.sections.some((s) => s.heading === "成本")).toBe(false);
  });

  it("发现轮:三档=要你裁、五节序", () => {
    const d = parseReport(read("2026-12-05-0500-discover.md"));
    expect(d.kind).toBe("new");
    expect(d.tier).toBe("要你裁");
    // 段头带条数(#961 评审 P2-7c:spec §3 示范「排进队列的 3 个」)
    expect(d.sections.map((s) => s.heading)).toEqual([
      "排进队列的 3 个", "先记下不加的 2 个", "这轮怎么找的", "没做的",
    ]);
    expect(d.gates.length).toBe(6);
  });
});

describe("opsReport.parseReport — 旧格式(降级增强)", () => {
  it("2026-12-02 形(五节):kind=legacy、相位→步骤列表、信封 JSON 逐字", () => {
    const d = parseReport(read("2026-11-22-health-1125.md"));
    expect(d.kind).toBe("legacy");
    expect(d.tier).toBeNull(); // 旧格式无三档(不编)
    // P1-3 修批:详情结论句 = legacyStatus(headline, tierHint).note,与列表同词
    expect(d.conclusion).toBe("这轮没有要你看的新信号。");
    expect(d.steps.length).toBeGreaterThan(0);
    expect(d.steps[0]).toMatchObject({ name: "PROBE", status: "done" });
    expect(d.gates.length).toBe(9);
    expect(d.gates.every((g) => g.inputs.length === 0)).toBe(true); // 旧表无读取列 → 显 —(宁少算)
    expect(d.readings.length).toBeGreaterThan(0);
    expect(JSON.parse(d.envelopeJson ?? "")).toMatchObject({ round: "health" }); // 旧信封键 = round
    expect(d.usage).toMatchObject({ input: "8615", output: "788", total: "9403" });
  });

  it("早期包(无节):kind=early,其余全空(降级 MarkdownDoc,不编)", () => {
    const d = parseReport(read("2026-10-23-health-0304.md"));
    expect(d.kind).toBe("early");
    expect(d.headline).toBeNull();
    expect(d.gates).toEqual([]);
    expect(d.steps).toEqual([]);
    expect(d.rawText).toBeNull();
  });
});

describe("opsReport.reportStatus — 状态推桶正反例(#961 修批第 2 条:统一三档)", () => {
  it("新三档正例:要你裁→ruling、看一眼→look、不用管→ignore", () => {
    expect(reportStatus({ name: "2026-12-05-0500-discover.md", headline: "发现轮 12-05 05:00 — 要你裁。这轮找到 3 个…" })).toBe("ruling");
    expect(reportStatus({ name: "x.md", headline: "健康轮 12-06 11:00 — 看一眼。有新事等你过目:幸存信号 2 条。" })).toBe("look");
    expect(reportStatus({ name: "2026-12-05-1900-health.md", headline: "健康轮 12-05 19:00 — 不用管。这轮没有需要你看的新事。" })).toBe("ignore");
  });

  it("存量旧标题翻译(#961 跟进):旧标题闭集归三档,原料 = tier_hint 或标题后半", () => {
    expect(reportStatus({ name: "a.md", headline: "健康轮 12-05 19:00 — 有信号待看:抑制信号 3。" })).toBe("ignore");
    expect(reportStatus({ name: "a.md", headline: "健康轮 12-03 01:45 — 全绿,无需动作。幸存信号 0 / 假设 0。" })).toBe("ignore");
    expect(reportStatus({ name: "a.md", headline: "发现轮 12-05 05:00 — 发现轮入队 3(跳过 0 / 标记 2);issue 出口 skip。" })).toBe("ruling");
    // 中间格式:标题无结论,原料来自后端 tier_hint(分型读数原文)
    expect(reportStatus({ name: "2026-11-22-health-1125.md", headline: "运营轮报告 2026-11-22-1125-health", tier_hint: "幸存信号:0 — 02-verify-survivors.json;抑制信号:0(留痕降权) — 02-verify-suppressed.json" })).toBe("ignore");
    expect(reportStatus({ name: "2026-11-23-discover-0500.md", headline: "运营轮报告 2026-11-23-0500-discover", tier_hint: "入队:enqueued=0 skipped=0 flagged=0 — d4-enqueue.json" })).toBe("ignore");
    // 推不出(原料缺失,不编):只在「全部」显
    expect(reportStatus({ name: "2026-11-22-health-1125.md", headline: "运营轮报告 2026-11-22-1125-health" })).toBe("unknown");
  });

  it("失败 / 旧格式 / 推不出(#961 评审 P1-3:失败档标题同桶)", () => {
    expect(reportStatus({ name: "2026-12-07-1100-health-failed.md", headline: "x" })).toBe("failed");
    // P1-3 改法 A:生成器门红/相位异常标题直出「失败」档 → 列表/详情/筛选同词
    expect(reportStatus({ name: "2026-12-07-1100-health.md", headline: "健康轮 12-07 11:00 — 失败。有门红:G_PROBE。" })).toBe("failed");
    expect(reportStatus({ name: "2026-10-23-health-0304.md", headline: null })).toBe("old");
    expect(reportStatus({ name: "2026-11-22-health-1125.md", headline: "运营轮报告 2026-11-22-1125-health" })).toBe("unknown");
  });
});

// ── 存量报告状态翻译(#961 跟进 2026-12-07):legacyStatus 闭集正反例 +
// 61 份真实存量包(dev/ops-archive-sample/packages 快照,经 backend
// list_packages 实跑导出 = __fixtures__/ops-reports/legacy-titles.json)
// 表驱动:每一份都必须落在档位或显式 unknown,分布钉死,unknown 名单钉死
// ——不许「全部 unknown 也绿」。──

describe("opsReport.legacyStatus — 旧标题闭集翻译(#961 跟进)", () => {
  it("抑制信号 → 不用管 + 人话句(S-8 与新格式行同口径);幸存 > 0 → 看一眼;全绿 → 不用管", () => {
    expect(legacyStatus("健康轮 12-02 10:46 — 有信号待看:抑制信号 1。", null))
      .toEqual({ status: "ignore", note: "这轮 1 条信号都是老问题,已挂在处理中的工单里。" });
    expect(legacyStatus("健康轮 12-04 19:00 — 有信号待看:幸存信号 2 / 抑制信号 1 / 假设 2。", null))
      .toEqual({ status: "look", note: "这轮有 2 条新信号要看。" });
    expect(legacyStatus("健康轮 12-03 01:45 — 全绿,无需动作。幸存信号 0 / 假设 0 / 锚巡检 finding 0。", null))
      .toEqual({ status: "ignore", note: "这轮全绿,没有要你处理的事。" });
  });

  it("P1-1 修批:锚巡检 finding ≥1 / 假设 ≥1 → 看一眼(判据与生成器 conclusion3Tier 一致)", () => {
    expect(legacyStatus("运营轮报告 2026-11-27-1100-health", "有信号待看:抑制信号 2 / 锚巡检 finding 1。"))
      .toEqual({ status: "look", note: "有 1 个金标地址的判定和预期不一致。" });
    expect(legacyStatus("运营轮报告 x", "幸存信号:0 — 02-verify-survivors.json;假设:2 — 03-triage-hypotheses.json"))
      .toEqual({ status: "look", note: "有 2 条新假设。" });
    // finding:0(含「金标巡检全绿」子串)不触发(数字闭集 [1-9]);抑制 0 → 不用管
    expect(legacyStatus("运营轮报告 2026-11-22-1125-health",
      "幸存信号:0 — 02-verify-survivors.json;抑制信号:0(留痕降权) — 02-verify-suppressed.json;假设:0 — 03-triage-hypotheses.json;锚巡检 finding:0(triggered=false;findings=0(金标巡检全绿,出口不触发)) — 08-anchor-sweep-exits.json"))
      .toEqual({ status: "ignore", note: "这轮没有要你看的新信号。" });
  });

  it("P2-1 修批:「全绿」只认句首——原料含「金标巡检全绿」子串但幸存 6 → 看一眼(评审反例)", () => {
    expect(legacyStatus("运营轮报告 x",
      "幸存信号:6 — 02-verify-survivors.json;抑制信号:1(留痕降权) — 02-verify-suppressed.json;假设:6 — 03-triage-hypotheses.json;锚巡检 finding:0(triggered=false;findings=0(金标巡检全绿,出口不触发)) — 08-anchor-sweep-exits.json"))
      .toEqual({ status: "look", note: "这轮有 6 条新信号要看。" });
  });

  it("发现轮入队 > 0 → 要你裁;= 0 → 不用管(enqueued= 双认);抑制 0 → 不用管", () => {
    expect(legacyStatus("发现轮 12-05 05:00 — 发现轮入队 3(跳过 0 / 标记 2);issue 出口 skip(开 0 / 败 0)。", null))
      .toEqual({ status: "ruling", note: "这轮找到 3 个值得加的数据源。" });
    expect(legacyStatus("运营轮报告 2026-11-23-0500-discover", "入队:enqueued=0 skipped=0 flagged=0 — d4-enqueue.json"))
      .toEqual({ status: "ignore", note: "这轮没有找到值得加的数据源。" });
    expect(legacyStatus("运营轮报告 2026-11-22-1125-health", "幸存信号:0 — 02-verify-survivors.json;抑制信号:0(留痕降权) — 02-verify-suppressed.json"))
      .toEqual({ status: "ignore", note: "这轮没有要你看的新信号。" });
  });

  it("成功结论推不出 + 失败标记 → 失败;都推不出 → unknown(不编)", () => {
    expect(legacyStatus("健康轮 12-07 11:00", "门红:G_PROBE 失败")).toEqual({ status: "failed", note: null });
    expect(legacyStatus("运营轮报告 2026-11-22-1125-health", null)).toEqual({ status: "unknown", note: null });
  });
});

describe("存量 61 份真实旧标题表驱动(#961 跟进;夹具 = backend list_packages 实跑导出)", () => {
  const legacyTitles: { packages: { name: string; headline: string | null; conclusion: string | null; tier_hint: string | null }[] } =
    JSON.parse(read("legacy-titles.json"));
  const pkgs = legacyTitles.packages;

  it("夹具完整性:61 份、每份有名", () => {
    expect(pkgs.length).toBe(61);
    for (const p of pkgs) expect(p.name).toMatch(/\.md$/);
  });

  it("分布钉死(2026-12-07 修批实测:不用管 47 / 看一眼 6 / 要你裁 1 / 失败 0 / 早期 old 7)", () => {
    const count = (s: string) => pkgs.filter((p) => reportStatus(p) === s).length;
    expect(count("ignore")).toBe(47);
    expect(count("look")).toBe(6);
    expect(count("ruling")).toBe(1);
    expect(count("failed")).toBe(0);
    expect(count("unknown")).toBe(0); // P2-4 修批:显式 = 0,不靠 61 的算术余量
    // 早期包 = 无 `# ` 标题行(2026-10-20~24),名单钉死——不许「全部 unknown 也绿」
    const early = pkgs.filter((p) => reportStatus(p) === "old").map((p) => p.name).sort();
    expect(early).toEqual([
      "2026-10-20-health-1126.md",
      "2026-10-23-health-0304.md",
      "2026-10-23-health-1209.md",
      "2026-10-23-health-2353.md",
      "2026-10-24-discover-0159.md",
      "2026-10-24-discover-0634.md",
      "2026-10-24-discover-0657.md",
    ]);
  });

  it("P2-4 修批:look / ruling 逐文件钉(替换同义反复断言)", () => {
    const by = (st: string) => pkgs.filter((p) => reportStatus(p) === st).map((p) => p.name).sort();
    expect(by("look")).toEqual([
      "2026-11-23-health-1100.md",
      "2026-11-25-health-1100.md",
      "2026-11-27-health-1100.md", // P1-1 修批:锚巡检 finding 1 → 看一眼
      "2026-11-27-health-1900.md",
      "2026-12-02-health-0300.md",
      "2026-12-04-1900-health.md",
    ]);
    expect(by("ruling")).toEqual(["2026-12-05-0500-discover.md"]);
  });
});

// ── #961 修批第 4 条:门行「人话数字」——每门格式化函数;名单钉;
// 每门至少一条正例 + 一条原样(null)分支。夹具 reason 取自生产 gates.json。──

describe("opsReport 门人话格式化(#961 修批第 4 条)", () => {
  it("名单钉:格式化函数的名单 = 说明的名单(健康含 G_DISPATCH 跳过相位 / 发现 6)", () => {
    expect(Object.keys(HEALTH_GATE_HUMAN).sort()).toEqual(Object.keys(HEALTH_GATE_EXPLAINERS).sort());
    expect(Object.keys(DISCOVER_GATE_HUMAN).sort()).toEqual(Object.keys(DISCOVER_GATE_EXPLAINERS).sort());
  });

  it("健康轮正例(生产 gates.json reason 实文)", () => {
    const zh = "zh-CN" as const, en = "en" as const;
    expect(HEALTH_GATE_HUMAN.G_PROBE!("urls_n=147 attempted=147(1.00≥0.9) tsv_rows=147 flags=3", zh))
      .toBe("147 个地址,探到 147,插旗 3");
    expect(HEALTH_GATE_HUMAN.G_ANCHOR_SWEEP!("n_total=33 n_fail=0 findings=0(不持门)", zh))
      .toBe("33 个锚,0 个失败");
    expect(HEALTH_GATE_HUMAN.G_VERIFY!("flags=3 全分区(survivors=0 suppressed=3,规则 v0 共0 条,在飞源 34)", zh))
      .toBe("3 条问题都有下落:新 0 / 老 3");
    expect(HEALTH_GATE_HUMAN.G_CLOSE!("信封单行 JSON 落 stdout 末行(1599 字节,11 stages)", zh))
      .toBe("结果一行记录 1599 字节,11 个相位");
    expect(HEALTH_GATE_HUMAN.G_PROBE!("urls_n=147 attempted=147 flags=3", en))
      .toBe("147 addresses, 147 probed, 3 flagged");
    expect(HEALTH_GATE_HUMAN.G_ITEMIZE!("rows=2 created=1 reopened=0 deduped=1 suppressed=0", zh))
      .toBe("结果 2 条:开单 1 / 复开 0 / 并单 1 / 压下 0");
    expect(HEALTH_GATE_HUMAN.G_TRIAGE!("幸存 0 条一条一假设穷尽;深验子集 0;闭集值全这", zh))
      .toBe("0 条新问题,逐条配了判断");
    expect(HEALTH_GATE_HUMAN.G_DEEP!("verdicts=3 degraded=1 golden=1;evidence 逐字回引登记表", zh))
      .toBe("3 个任务有结果,1 个没查清");
    expect(HEALTH_GATE_HUMAN.G_SYNTH!("三节齐;四计数+深验三计数与工件逐字一致(confirmed=2 refuted=1 unresolved=0);判例引用闭合(注入 8)", zh))
      .toBe("深查结果:证实 2 / 排除 1 / 没查清 0,与工件一致");
    expect(HEALTH_GATE_HUMAN.G_RETRO!("retro schema 过(4 候选,到点复审 2,通道矛盾 0);台账行读回;sandbox rc=0", zh))
      .toBe("4 条建议,通道矛盾 0");
    expect(DISCOVER_GATE_HUMAN.G_SHORTLIST!("结构化候选 5 条;span 逐字回引全过(#208 T2)", zh))
      .toBe("挑了 5 个,引用逐字核对");
    // G_DISPATCH:跳过相位无门行,函数恒 null(原样分支的钉住形)
    expect(HEALTH_GATE_HUMAN.G_DISPATCH!("任意串", zh)).toBeNull();
  });

  it("发现轮正例(生产 gates.json reason 实文)", () => {
    const zh = "zh-CN" as const;
    expect(DISCOVER_GATE_HUMAN.G_SCAN!("候选宇宙 84 条(registry 73+needs 11,web=session);行形状+指针自洽哨全过", zh))
      .toBe("84 个候选:登记源 73 + 需求台账 11");
    expect(DISCOVER_GATE_HUMAN.G_ENQUEUE!("入队 3/FLAG 2/skipped 0;门槛=独占率≥0.25(常量)", zh))
      .toBe("入队 3 / 记下 2 / 跳过 0");
    expect(DISCOVER_GATE_HUMAN.G_MEASURE!("测量 5 行(uncertainty hold 1);存在性+独占率宿主复算全符", zh))
      .toBe("实测 5 个,1 个没测出");
    expect(DISCOVER_GATE_HUMAN.G_RETRO!("发现轮 retro 计数面过(scan=84/shortlist=5/hold=1/enqueue=3);台账行读回", zh))
      .toBe("扫描 84 / 挑选 5 / 搁置 1 / 入队 3,账一致");
  });

  it("原样分支:17 道门每门原样分支(P2-8c:关键数字抽不出 → null,页面回退机器串);SAME_START_AUDIT 未开→人话", () => {
    const zh = "zh-CN" as const;
    // 每门(健康 11 + 发现 6,含 G_DISPATCH 恒 null)都有原样分支:无法解析的 reason → null
    for (const [name, fn] of Object.entries({ ...HEALTH_GATE_HUMAN, ...DISCOVER_GATE_HUMAN })) {
      expect(fn!("格式莫名的 reason", zh), `${name} 原样分支`).toBeNull();
    }
    expect(HEALTH_GATE_HUMAN.G_PROBE!("格式莫名的 reason", zh)).toBeNull();
    expect(HEALTH_GATE_HUMAN.G_PROBE!(null, zh)).toBeNull();
    expect(HEALTH_GATE_HUMAN.G_ANCHOR_SWEEP!("n_total 缺了", zh)).toBeNull();
    expect(DISCOVER_GATE_HUMAN.G_ENQUEUE!("入队缺 FLAG", zh)).toBeNull();
    expect(HEALTH_GATE_HUMAN.G_SAME_START_AUDIT!("stage degraded(same_start_audit_disabled(IP_RADAR_SAME_START_AUDIT=0 缺省关)):门旁路", zh))
      .toBe("这轮没开,原因已写明");
  });
});

describe("opsReport.humanConclusion / headlineConclusion — 旧标题拆句正反例", () => {
  it("抑制-only → 「被规则抑制,没有需要你裁的事」(brief §B.1 示范句)", () => {
    expect(humanConclusion("有信号待看:抑制信号 3。")).toBe("这轮有 3 条信号被规则抑制,没有需要你裁的事。");
  });
  it("全绿 → 不需要处理;幸存/假设非零 → 等你处理", () => {
    expect(humanConclusion("全绿,无需动作。幸存信号 0 / 假设 0 / 锚巡检 finding 0。")).toBe("这轮全绿,不需要你做任何事。");
    expect(humanConclusion("有信号待看:幸存信号 2 / 抑制信号 1 / 假设 2。")).toBe("这轮有 2 条幸存信号、2 个假设等你处理。");
  });
  it("发现轮入队:0 → 没有新条目;非零 → 入队 N 个;issue 开数", () => {
    expect(humanConclusion("发现轮入队 0(跳过 3 / 标记 0);issue 出口 skip(开 0 / 败 0)。")).toBe("这轮没有新条目入队(跳过 3 / 标记 0 待看);没开 issue。");
    expect(humanConclusion("发现轮入队 3(跳过 0 / 标记 2);issue 出口 skip(开 1 / 败 0)。")).toBe("这轮入队 3 个新条目(跳过 0 / 标记 2 待看);开了 1 个 issue。");
  });
  it("拆不出 → 原句显示(不编造)", () => {
    expect(humanConclusion("没法理解的句子")).toBe("没法理解的句子");
  });
  it("headlineConclusion:去标题前缀;失败档同显 why;中期「运营轮报告」无结论 = null", () => {
    // 失败档 why 人话化(S-1 修批:已落盘旧措辞报告前端补人话层)
    expect(headlineConclusion({ headline: "健康轮 12-07 11:00 — 失败。有门红:G_PROBE。" })).toBe("有 1 道门没过(检查源之后)。");
    expect(headlineConclusion({ headline: "健康轮 12-07 11:00 — 失败。相位异常:SYNTH。" })).toBe("有一段没跑完(成文)。");
    expect(headlineConclusion({ headline: "健康轮 12-07 11:00 — 失败。工件 02-verify-survivors.json 缺席,判不了。" }))
      .toBe("关键记录文件缺席(02-verify-survivors.json),这轮判不了。");
    expect(headlineConclusion({ headline: "健康轮 12-05 19:00 — 不用管。这轮没有需要你看的新事。" })).toBe("这轮没有需要你看的新事。");
    expect(headlineConclusion({ headline: "健康轮 12-05 19:00 — 有信号待看:抑制信号 3。" })).toBe("这轮有 3 条信号被规则抑制,没有需要你裁的事。");
    expect(headlineConclusion({ headline: "运营轮报告 2026-11-22-1125-health" })).toBeNull();
    expect(headlineConclusion({ headline: null })).toBeNull();
  });
});

describe("opsReport 门对照表 — 门的名单 = 说明的名单(brief §B.3 测试钉)", () => {
  it("健康轮 11 道 / 发现轮 6 道,键集 = spec §2.1/§3.1 门名集", () => {
    expect(Object.keys(HEALTH_GATE_EXPLAINERS).sort()).toEqual([
      "G_ANCHOR_SWEEP", "G_CLOSE", "G_DEEP", "G_DISPATCH", "G_ITEMIZE", "G_PROBE",
      "G_RETRO", "G_SAME_START_AUDIT", "G_SYNTH", "G_TRIAGE", "G_VERIFY",
    ]);
    expect(Object.keys(DISCOVER_GATE_EXPLAINERS).sort()).toEqual([
      "G_CLOSE", "G_ENQUEUE", "G_MEASURE", "G_RETRO", "G_SCAN", "G_SHORTLIST",
    ]);
  });
  it("每道门四块齐(这一步在干嘛/门查什么/不合格会怎样 × 两 locale)", () => {
    for (const table of [HEALTH_GATE_EXPLAINERS, DISCOVER_GATE_EXPLAINERS]) {
      for (const [name, e] of Object.entries(table)) {
        for (const field of ["step", "checks", "impact"] as const) {
          expect(e[field]["zh-CN"], `${name}.${field} zh`).toBeTruthy();
          expect(e[field].en, `${name}.${field} en`).toBeTruthy();
        }
      }
    }
  });
});

describe("opsReport.nameInfo / parseHumanDur", () => {
  it("新名/旧名双认 → 钟面与轮型", () => {
    expect(nameInfo("2026-12-05-1900-health.md")).toEqual({ clock: "12-05 19:00", type: "health", oldShape: false });
    expect(nameInfo("2026-10-23-health-0304.md")).toEqual({ clock: "10-23 03:04", type: "health", oldShape: true });
    expect(nameInfo("weird.md")).toEqual({ clock: null, type: null, oldShape: true });
  });
  it("humanDur 逆变换(#961 修批第 6 条新格式 + 旧格式双认)", () => {
    expect(parseHumanDur("55.8s")).toBe(55800);
    expect(parseHumanDur("1m01s")).toBe(61000);
    expect(parseHumanDur("42 秒")).toBe(42000);
    expect(parseHumanDur("1 分 01 秒")).toBe(61000);
    expect(parseHumanDur("1 小时 03 分")).toBe(3780000);
    expect(parseHumanDur("nope")).toBeNull();
  });
});

// ── P1-3 / S-1 修批(2026-12-07 评审):详情态与列表同词 + 前后端原料正则
// 同名单 + 失败档 why 人话化与 ops 侧 failure-names.json 同一份名单 ──

describe("opsReport 修批 P1-3:详情态 tierHint 与前后端正则同名单", () => {
  it("tierHint = 结论行原文 ?? 分型读数按 TIER_MATERIAL_RE 过滤分号拼接(与后端 _tier_hint 同口径)", () => {
    const d = parseReport(read("2026-11-22-health-1125.md"));
    expect(d.tierHint).toBe(
      "幸存信号:0 — 02-verify-survivors.json"
      + ";抑制信号:0(留痕降权,证据不灭失) — 02-verify-suppressed.json"
      + ";假设:0 — 03-triage-hypotheses.json"
      + ";锚巡检 finding:0(triggered=false;findings=0(金标巡检全绿,出口不触发)) — 08-anchor-sweep-exits.json",
    );
    // 「出口:…」行不在原料名单(与 backend list_packages 实跑导出一致)
    expect(d.tierHint).not.toContain("出口:");
  });

  it("前端 TIER_MATERIAL_RE 与后端 _ops_read.py 的 _TIER_MATERIAL_RE 字面一致(名单漂移 = 两套词)", () => {
    const src = readFileSync(join(import.meta.dirname ?? "__dirname", "../../../../backend/ipdb/_ops_read.py"), "utf8");
    const m = /_TIER_MATERIAL_RE = re\.compile\(r"([^"]+)"\)/.exec(src);
    expect(m).toBeTruthy();
    expect(TIER_MATERIAL_RE.source).toBe(m![1]);
  });
});

describe("opsReport.humanizeFailureConclusion(S-1 修批:已落盘失败档报告的人话化)", () => {
  it("门名经对照表 step 名(去括号)、相位名经 zh-CN 词条(ops.phase.*)、缺席句改写;非失败 why 原样", () => {
    expect(humanizeFailureConclusion("有门红:G_PROBE。")).toBe("有 1 道门没过(检查源之后)。");
    expect(humanizeFailureConclusion("有门红:G_PROBE、G_SYNTH。")).toBe("有 2 道门没过(检查源之后、写报告之后)。");
    expect(humanizeFailureConclusion("相位异常:SYNTH。")).toBe("有一段没跑完(成文)。");
    expect(humanizeFailureConclusion("工件 02-verify-survivors.json 缺席,判不了。"))
      .toBe("关键记录文件缺席(02-verify-survivors.json),这轮判不了。");
    expect(humanizeFailureConclusion("这轮没有信号。")).toBe("这轮没有信号。");
  });

  it("与 ops 侧 failure-names.json 同一份名单(门 = 对照表 step 名去括号;相位 = zh 词条 ops.phase.*)", () => {
    const root = join(import.meta.dirname ?? "__dirname", "../../../..");
    const opsNames: { gates: Record<string, string>; phases: Record<string, string> } = JSON.parse(
      readFileSync(join(root, "ops/pipeline-core/pipeline/failure-names.json"), "utf8"),
    );
    const zh: Record<string, string> = JSON.parse(readFileSync(join(root, "frontend/src/i18n/locales/zh-CN.json"), "utf8"));
    for (const [g, name] of Object.entries(opsNames.gates)) {
      const e = HEALTH_GATE_EXPLAINERS[g] ?? DISCOVER_GATE_EXPLAINERS[g];
      expect(e, `${g} 在前端对照表`).toBeTruthy();
      expect(name).toBe(e!.step["zh-CN"].replace(/\(.*\)$/, ""));
    }
    for (const [ph, name] of Object.entries(opsNames.phases)) {
      expect(name, `ops.phase.${ph}`).toBe(zh[`ops.phase.${ph}`]);
    }
  });
});
