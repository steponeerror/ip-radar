// opsReport.test.ts — 档案页报告解析器单测(brief §C)。
// 夹具 = 生产 ops 树真实报告(src/__fixtures__/ops-reports/,见该目录 README):
// 新格式 = spec(report-content-spec.md)段序;旧格式 = 概览/相位/门/分型读数/信封
// 五节(2026-12-02~07 形)与中期「运营轮报告」形;早期包 = 2026-10-23 前降级路。
import { describe, it, expect } from "vitest";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import {
  HEALTH_GATE_EXPLAINERS, DISCOVER_GATE_EXPLAINERS,
  headlineConclusion, humanConclusion, nameInfo, parseReport, parseHumanDur,
  reportStatus,
} from "../opsReport";

const FIX = join(import.meta.dirname ?? "__dirname", "../../__fixtures__/ops-reports");
const read = (name: string) => readFileSync(join(FIX, name), "utf8");

describe("opsReport.parseReport — 新格式(spec §1 段序)", () => {
  const health = () => parseReport(read("2026-12-06-1900-health.md"));

  it("健康轮:kind=new、三档结论=不用管、为什么一句", () => {
    const d = health();
    expect(d.kind).toBe("new");
    expect(d.tier).toBe("不用管");
    expect(d.conclusion).toBe("这轮没有需要你看的新事;3 条信号都是老问题,已挂在处理中的工单里。");
  });

  it("正文人话段按文件序(自动处理/查了什么/没做的/成本),门与原始记录单独走", () => {
    const d = health();
    expect(d.sections.map((s) => s.heading)).toEqual([
      "自动处理了什么", "这轮查了什么", "没做的检查", "成本",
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

  it("成本行 → 耗时/金额/月度准入进元数据", () => {
    const d = health();
    expect(d.durationMs).toBe(61000); // 耗时 1m01s
    expect(d.usage?.cost).toBe("0.00165925");
    expect(d.monthly).toMatchObject({ month: "2026-12", spend: "0.03738339", cap: "30" });
  });

  it("发现轮:三档=要你裁、五节序", () => {
    const d = parseReport(read("2026-12-06-0500-discover.md"));
    expect(d.kind).toBe("new");
    expect(d.tier).toBe("要你裁");
    expect(d.sections.map((s) => s.heading)).toEqual([
      "要你裁的事", "先记下不加的", "这轮怎么找的", "没做的", "成本",
    ]);
    expect(d.gates.length).toBe(6);
  });
});

describe("opsReport.parseReport — 旧格式(降级增强)", () => {
  it("2026-12-02 形(五节):kind=legacy、相位→步骤列表、信封 JSON 逐字", () => {
    const d = parseReport(read("2026-11-22-health-1125.md"));
    expect(d.kind).toBe("legacy");
    expect(d.tier).toBeNull(); // 旧格式无三档(不编)
    expect(d.conclusion).toBeNull(); // 「运营轮报告 …」标题无结论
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

describe("opsReport.reportStatus — 状态推桶正反例(brief §A.1)", () => {
  it("新三档:要你裁/看一眼→有信号,不用管→无信号", () => {
    expect(reportStatus({ name: "2026-12-05-0500-discover.md", headline: "发现轮 12-05 05:00 — 要你裁。这轮找到 3 个…" })).toBe("signal");
    expect(reportStatus({ name: "x.md", headline: "健康轮 12-06 11:00 — 看一眼。有新事等你过目:幸存信号 2 条。" })).toBe("signal");
    expect(reportStatus({ name: "2026-12-06-1900-health.md", headline: "健康轮 12-05 19:00 — 不用管。这轮没有需要你看的新事。" })).toBe("quiet");
  });

  it("旧标题口径:待看/抑制→有信号;全绿→无信号;发现轮入队 0→无信号", () => {
    expect(reportStatus({ name: "a.md", headline: "健康轮 12-05 19:00 — 有信号待看:抑制信号 3。" })).toBe("signal");
    expect(reportStatus({ name: "a.md", headline: "健康轮 12-03 01:45 — 全绿,无需动作。幸存信号 0 / 假设 0 / 锚巡检 finding 0。" })).toBe("quiet");
    expect(reportStatus({ name: "a.md", headline: "发现轮 12-03 05:00 — 发现轮入队 0(跳过 3 / 标记 0);issue 出口 skip(开 0 / 败 0)。" })).toBe("quiet");
    expect(reportStatus({ name: "a.md", headline: "发现轮 12-05 05:00 — 发现轮入队 3(跳过 0 / 标记 2);issue 出口 skip(开 0 / 败 0)。" })).toBe("signal");
  });

  it("失败/旧格式/推不出", () => {
    expect(reportStatus({ name: "2026-12-07-1100-health-failed.md", headline: "x" })).toBe("failed");
    expect(reportStatus({ name: "2026-10-23-health-0304.md", headline: null })).toBe("old");
    expect(reportStatus({ name: "2026-11-22-health-1125.md", headline: "运营轮报告 2026-11-22-1125-health" })).toBe("unknown");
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
  it("headlineConclusion:去标题前缀;中期「运营轮报告」无结论 = null", () => {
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
  it("humanDur 逆变换", () => {
    expect(parseHumanDur("55.8s")).toBe(55800);
    expect(parseHumanDur("1m01s")).toBe(61000);
    expect(parseHumanDur("nope")).toBeNull();
  });
});
