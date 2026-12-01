import { describe, it, expect } from "vitest";
import { ledgerRows, pkgMatchesRow, roundTimeOf } from "../opsLedger";

// 票 #148:台账解析小件纯函数单测——「冻结表头行被跳过」钉死。伪表头 bug
// 根因:过往轮次表取「末 N 行」时把解析结果首行(T4 冻结表头
// | 日期 | 轮次 | model | 用量 | 备注 |)一并切入表体。台账表头是 lib.sh
// ledger_append 唯一写口的契约冻结面(_ops_store.LEDGER_HEADER 逐字),前端
// 解析跳过它,行数组只含数据行。
const LEDGER_MD = [
  "# 运营轮次台账",
  "",
  "| 日期 | 轮次 | model | 用量 | 备注 |",
  "|---|---|---|---|---|",
  "| 2026-10-19 | health | glm-5.3-flash | in=10 out=2 total=12 cost=0.00000012 | tools=1 sdk=pi-agent-core |",
  "| 2026-10-20 | discover | glm-4.7 | in=1 out=2 total=3 cost=0.00000045 | tools=2 sdk=pi-agent-core |",
].join("\n");

describe("ledgerRows — 冻结表头行被跳过(票 #148 伪表头修复)", () => {
  it("表头行不出现在解析结果:行数组只含数据行", () => {
    const rows = ledgerRows(LEDGER_MD);
    expect(rows).toHaveLength(2);
    // 表头行(逐字 T4 冻结串)不得混入任何位置
    expect(rows).not.toContainEqual(["日期", "轮次", "model", "用量", "备注"]);
    expect(rows[0]).toEqual([
      "2026-10-19", "health", "glm-5.3-flash",
      "in=10 out=2 total=12 cost=0.00000012", "tools=1 sdk=pi-agent-core",
    ]);
  });

  it("仅表头(空台账首建态)→ 零数据行;分隔行/表外行恒不渲染", () => {
    expect(ledgerRows("| 日期 | 轮次 | model | 用量 | 备注 |\n|---|---|---|---|---|\n")).toEqual([]);
    expect(ledgerRows("# 运营轮次台账\n\n正文行不带管道符\n")).toEqual([]);
  });
});

// ── 票 #742:pkgMatchesRow 双写兼容(新名 = 轮号 HHMM 在前,旧名保留)──
// 变异②锚点:去掉旧名兼容分支,「旧名前缀匹配」用例即红。
describe("pkgMatchesRow — 新旧包名双兼容(票 #742)", () => {
  it("旧名(agent.mjs 写口):日期+轮型前缀命中;异日不命中", () => {
    expect(pkgMatchesRow("2026-10-20-health-1126.md", "2026-10-20", "health")).toBe(true);
    expect(pkgMatchesRow("2026-10-19-health-1126.md", "2026-10-20", "health")).toBe(false);
  });

  it("新名(round-report.mjs 写口):YYYY-MM-DD-HHMM-<round>.md,日期列相等才挂行", () => {
    expect(pkgMatchesRow("2026-10-20-1126-health.md", "2026-10-20", "health")).toBe(true);
    expect(pkgMatchesRow("2026-10-20-1126-discover.md", "2026-10-20", "health")).toBe(false);
    expect(pkgMatchesRow("2026-10-19-1126-health.md", "2026-10-20", "health")).toBe(false);
    // 旧名形状不冒充新名(日期-轮型-时刻 顺序不同)
    expect(pkgMatchesRow("2026-10-20-health-1126.md", "2026-10-20", "health")).toBe(true);
  });

  it("新名回放包(-rN 后缀)同样挂行", () => {
    expect(pkgMatchesRow("2026-10-20-1126-health-r2.md", "2026-10-20", "health")).toBe(true);
    expect(pkgMatchesRow("2026-10-20-1126-health-r12.md", "2026-10-20", "health")).toBe(true);
    expect(pkgMatchesRow("2026-10-20-1126-health-r.md", "2026-10-20", "health")).toBe(false);
  });
});

// ── 票 #742 评审⑥:roundTimeOf 抽轮次包名的 HHMM(「轮次」列列位,双写兼容同源)──
describe("roundTimeOf — 包名 HHMM 抽取(新旧名双兼容,票 #742)", () => {
  it("新名取第 2 段(含 -rN 回放后缀),旧名取第 3 段", () => {
    expect(roundTimeOf("2026-12-01-1130-health.md")).toBe("1130");
    expect(roundTimeOf("2026-12-01-0930-discover-r2.md")).toBe("0930");
    expect(roundTimeOf("2026-12-01-health-1130.md")).toBe("1130");
    expect(roundTimeOf("2026-12-01-discover-0930.md")).toBe("0930");
  });

  it("两格式都不匹配返回「—」(任意包名不崩)", () => {
    expect(roundTimeOf("random-report.md")).toBe("—");
  });
});
