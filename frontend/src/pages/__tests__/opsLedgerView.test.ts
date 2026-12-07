import { describe, it, expect, vi, beforeEach } from "vitest";
import { fetchSummaries, pkgsForRecord, orphanPkgs, fmtHHMM } from "../opsLedgerView";
import { readOpsRoundsSummary } from "../../api";
import type { OpsLedgerRecord } from "../../api";

// opsLedgerView 纯函数单测(修批 P2-6d/P2-6e 加测面:分批拉取、回放后缀包
// 关联、早期包孤儿判定不误伤、时间列冒号)。
vi.mock("../../api", () => ({
  readOpsRoundsSummary: vi.fn(),
}));

const rec = (over: Partial<OpsLedgerRecord> & { line_no: number }): OpsLedgerRecord => ({
  raw: `| row ${over.line_no} |`,
  date: "2026-12-01", kind: "round_ok", event: "round_ok", round_type: "health",
  round_id: "", start_hhmm: "", model_label: "glm-5.3-flash", usage: null,
  note_raw: "", error_code: "", channel: "", breaker_code: "", consec: null,
  threshold: null, malformed: false, extra_note: "",
  ...over,
});

beforeEach(() => {
  vi.mocked(readOpsRoundsSummary).mockReset().mockResolvedValue({});
});

describe("fetchSummaries(P2-6d:单请求上限 100,分批拉)", () => {
  it("101 个轮次 ID → 两批(100 + 1),合并各批返回", async () => {
    vi.mocked(readOpsRoundsSummary)
      .mockResolvedValueOnce({ "r-000": { steps_s: 1, steps: null, monthly: null, wall_s: null, model_calls: null, cost: null, status: null, stage: null, error_code: null, started_at: null, updated_at: null, has_budget: false } })
      .mockResolvedValueOnce({ "r-100": { steps_s: 2, steps: null, monthly: null, wall_s: null, model_calls: null, cost: null, status: null, stage: null, error_code: null, started_at: null, updated_at: null, has_budget: false } });
    const ids = Array.from({ length: 101 }, (_, i) => `r-${String(i).padStart(3, "0")}`);
    const out = await fetchSummaries(ids);
    expect(readOpsRoundsSummary).toHaveBeenCalledTimes(2);
    const first = vi.mocked(readOpsRoundsSummary).mock.calls[0][0];
    const second = vi.mocked(readOpsRoundsSummary).mock.calls[1][0];
    expect(first).toHaveLength(100);
    expect(second).toHaveLength(1);
    expect(second[0]).toBe("r-100");
    expect(Object.keys(out)).toEqual(["r-000", "r-100"]);
  });

  it("恰好 100 个 → 单批一次", async () => {
    await fetchSummaries(Array.from({ length: 100 }, (_, i) => `r${i}`));
    expect(readOpsRoundsSummary).toHaveBeenCalledTimes(1);
  });
});

describe("pkgsForRecord(P2-6e:-rN 回放后缀算精确)", () => {
  it("回放包 <round_id>-r3.md 挂 exact;形状近似但非回放的(-r3x / 前缀异物)不挂", () => {
    const names = [
      "2026-12-05-1900-health.md",
      "2026-12-05-1900-health-r3.md",
      "2026-12-05-1900-health-r3x.md",
      "x2026-12-05-1900-health.md",
    ];
    const hits = pkgsForRecord(names, rec({ line_no: 1, round_id: "2026-12-05-1900-health" }));
    expect(hits.exact).toEqual(["2026-12-05-1900-health.md", "2026-12-05-1900-health-r3.md"]);
  });
});

describe("orphanPkgs(P1-2/P2-6e:关联面含 other_records,早期包不误判)", () => {
  it("早期直跑行(other_records)同日同型包算挂上 → 不是孤儿", () => {
    const legacy = rec({
      line_no: 6, kind: "legacy_direct", event: "legacy_direct",
      date: "2026-10-23", round_type: "health",
    });
    const orphans = orphanPkgs(["2026-10-23-health-0304.md"], [legacy]);
    expect(orphans).toEqual([]);
  });

  it("真挂不上的包仍是孤儿(失败先于记账)", () => {
    const round = rec({ line_no: 1, round_id: "2026-12-05-1900-health" });
    const orphans = orphanPkgs(["2026-12-06-1900-health.md"], [round]);
    expect(orphans).toEqual(["2026-12-06-1900-health.md"]);
  });
});

describe("applyLedgerFilter / ROUND_KINDS(S-5/S-9 口径)", () => {
  it("S-5:取消行不算「失败」筛选(只在「全部」可见)", async () => {
    const { applyLedgerFilter, buildLedgerRows } = await import("../opsLedgerView");
    const rows = buildLedgerRows([
      rec({ line_no: 1, round_id: "r-ok" }),
      rec({ line_no: 2, kind: "cancelled", event: "cancelled", round_id: "r-cancel", round_type: "health" }),
      rec({ line_no: 3, kind: "round_failed", event: "round_failed", round_id: "r-fail", error_code: "model_face", round_type: "health" }),
    ], []);
    const failed = applyLedgerFilter(rows, "failed").map((r) => (r.kind === "record" ? r.rec.round_id : `fold:${r.key}`));
    expect(failed).toContain("r-fail");
    expect(failed).not.toContain("r-cancel");
  });

  it("ROUND_KINDS = 三类真轮次(P1-5/S-9 把关源;启动失败/断路器/内存不在内)", async () => {
    const { ROUND_KINDS } = await import("../opsLedgerView");
    expect([...ROUND_KINDS].sort()).toEqual(["cancelled", "round_failed", "round_ok"]);
  });
});

describe("fmtHHMM(P1-1:HHMM 加冒号;非 4 位原样不猜)", () => {
  it("1900 → 19:00;0500 → 05:00;空串/异常形状原样", () => {
    expect(fmtHHMM("1900")).toBe("19:00");
    expect(fmtHHMM("0500")).toBe("05:00");
    expect(fmtHHMM("")).toBe("");
    expect(fmtHHMM("9")).toBe("9");
    expect(fmtHHMM("19000")).toBe("19000");
  });
});
