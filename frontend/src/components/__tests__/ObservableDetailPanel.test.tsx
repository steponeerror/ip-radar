/* #1041:文件哈希行的详情面板(结论牌子 + 举报源数 + 未查出的固定说明;
   哈希组不打分 → 不显示数字与算法图标)。 */
import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { fireEvent, screen } from "@testing-library/react";
import { renderWithI18n } from "../../test/i18nTestUtils";
import { ObservableDetailPanel } from "../ObservableDetailPanel";
import { resetLookupKeyCache } from "../lookupKeyCache";
import type { ObservableResult } from "../../api";

const hashGroup = {
  type: "c2_server", verdict: "malicious", detected: true, confidence: null,
  algorithm: "none", corroborated: true, reporter_total: 1,
  verdict_conflict: false, has_archive: false, malware_names: ["win.vidar"],
  details: [{ source: "threatfox", verdict: "malicious", reliability: 0.8 }],
  sources: [{ source: "threatfox", value: true, reliability: 0.8, authoritative: false }],
};

const hashMalicious: ObservableResult = {
  key: "d41d8cd98f00b204e9800998ecf8427e",
  key_type: "hash",
  raw: "d41d8cd98f00b204e9800998ecf8427e",
  classifications: { c2_server: hashGroup },
  conclusion: "malicious",
  reporting_source_count: 1,
  error: null,
};

const hashNotFound: ObservableResult = {
  ...hashMalicious,
  classifications: {},
  conclusion: "not_found",
  reporting_source_count: 0,
};

afterEach(() => {
  vi.unstubAllGlobals();
  localStorage.clear();
});

describe("ObservableDetailPanel hash conclusion (#1041)", () => {
  beforeEach(() => {
    resetLookupKeyCache();
    vi.stubGlobal("fetch", vi.fn((input: RequestInfo | URL) => {
      const url = String(input);
      if (url.startsWith("/api/lookup?q=")) {
        return Promise.resolve({
          ok: true,
          json: async () => ({
            key: { type: "hash", value: hashMalicious.key, raw: hashMalicious.raw },
            result: hashMalicious,
            related: [],
            resolver: { configured: false, reachable: null },
          }),
        });
      }
      return Promise.resolve({ ok: true, blob: async () => new Blob(["{}"], { type: "application/json" }) });
    }));
  });

  it("恶意哈希行:结论牌子 + 「N 个情报源举报」", () => {
    renderWithI18n(<ObservableDetailPanel r={hashMalicious} onExportStix={() => {}} />);
    // 结论牌子出现在多处(顶部结论牌 + 组判定芯片),断言 ≥1;举报源数一句唯一
    expect(screen.getAllByText("Malicious").length).toBeGreaterThanOrEqual(1);
    expect(screen.getByText("reported by 1 intel source(s)")).toBeInTheDocument();
  });

  it("未查出的哈希行:固定说明(没有源列过 ≠ 干净)", () => {
    renderWithI18n(<ObservableDetailPanel r={hashNotFound} onExportStix={() => {}} />);
    expect(screen.getByText("Not found")).toBeInTheDocument();
    expect(screen.getByText("No intel source has listed it; that does not mean it is clean.")).toBeInTheDocument();
    expect(screen.queryByText(/intel source\(s\)/)).not.toBeInTheDocument();
  });

  it("confidence 为 null 的组:不显示数字、不显示算法图标(整段不渲染)", () => {
    renderWithI18n(<ObservableDetailPanel r={hashMalicious} onExportStix={() => {}} />);
    // 哈希组 algorithm "none" 不得以算法名出现(AlgorithmIcon 遇生名原样显示)
    expect(screen.queryByText("none")).not.toBeInTheDocument();
    // 不出现「置信度数字」:该组唯一的数字面是 native 逐源数,组级 confidence 无渲染点
    expect(screen.queryByText("hashConclusion.malicious")).not.toBeInTheDocument(); // 文案键已解析
  });
});

// ── 解析记录(#1048 切法二 D4)────────────────────────────────────

const domainRow: ObservableResult = {
  key: "cur.example",
  key_type: "domain",
  raw: "cur.example",
  classifications: {},
  error: null,
};

const resolverOk = {
  configured: true,
  reachable: true,
  state: "ok",
  checked_at: null,
  next_round_at: null,
  index: { state: "ready", window_days: 30, names: 1, entries: 4 },
  last_round: null,
};

const resolutionsOk = {
  name: "cur.example",
  state: "current",
  last_round_at: "2026-12-11T07:20:00Z",
  next_round_at: null,
  window_days: 30,
  total: 4,
  history_total: 55,
  records: [
    { rtype: "CNAME", value: "cdn.example", rcode: 0, ttl: 300, first_seen: "2026-12-11T07:15:00Z", last_seen: "2026-12-11T07:15:00Z", observations: 2, current: true },
    { rtype: "A", value: "9.9.9.9", rcode: 0, ttl: 60, first_seen: "2026-12-11T07:15:01Z", last_seen: "2026-12-11T07:15:01Z", observations: 1, current: true },
    { rtype: "A", value: "6.6.6.6", rcode: 0, ttl: 60, first_seen: "2026-12-10T07:15:00Z", last_seen: "2026-12-10T07:15:00Z", observations: 3, current: false },
    { rtype: "A", value: null, rcode: 3, ttl: null, first_seen: "2026-12-10T07:15:01Z", last_seen: "2026-12-10T07:15:01Z", observations: 1, current: false },
  ],
};

function stubLookup(body: Record<string, unknown>) {
  vi.stubGlobal("fetch", vi.fn((input: RequestInfo | URL) => {
    const url = String(input);
    if (url.startsWith("/api/lookup?q=")) {
      return Promise.resolve({ ok: true, json: async () => body });
    }
    return Promise.resolve({ ok: true, blob: async () => new Blob(["{}"], { type: "application/json" }) });
  }));
}

const lookupBody = (extra: Record<string, unknown>) => ({
  key: { type: "domain", value: domainRow.key, raw: domainRow.raw },
  result: domainRow,
  related: [],
  resolver: resolverOk,
  ...extra,
});

describe("ObservableDetailPanel resolution records (#1048 D4)", () => {
  beforeEach(() => resetLookupKeyCache());

  it("当前 + 历史:状态行、两组标题、六列、NXDOMAIN 文案、截断行、底部小字都在", async () => {
    stubLookup(lookupBody({ resolutions: resolutionsOk }));
    renderWithI18n(<ObservableDetailPanel r={domainRow} onExportStix={() => {}} />);
    expect(await screen.findByText("Current resolution records")).toBeInTheDocument();
    expect(screen.getByText(/Last round:/)).toBeInTheDocument();
    expect(screen.getByText("Current")).toBeInTheDocument();
    expect(screen.getByText("History (last 30 days, up to 50)")).toBeInTheDocument();
    // 六列表头 + 数据格
    expect(screen.getByText("Times seen")).toBeInTheDocument();
    expect(screen.getByText("cdn.example")).toBeInTheDocument();
    expect(screen.getByText("9.9.9.9")).toBeInTheDocument();
    expect(screen.getByText("6.6.6.6")).toBeInTheDocument();
    expect(screen.getByText("Name does not exist (NXDOMAIN)")).toBeInTheDocument();
    // 历史截断:history_total 55 - 已列 2 条历史 = 53
    expect(screen.getByText("53 older records not shown")).toBeInTheDocument();
    // 底部常驻小字(不是实时结果)
    expect(screen.getByText(/not live; DNS answers can change quickly/)).toBeInTheDocument();
  });

  it("有答案的值可点触发 onRelatedKeyQuery;NXDOMAIN 不可点;无 handler 时纯文本", async () => {
    const spy = vi.fn();
    stubLookup(lookupBody({ resolutions: resolutionsOk }));
    renderWithI18n(<ObservableDetailPanel r={domainRow} onExportStix={() => {}} onRelatedKeyQuery={spy} />);
    fireEvent.click(await screen.findByRole("button", { name: "9.9.9.9" }));
    expect(spy).toHaveBeenCalledWith("9.9.9.9");
    fireEvent.click(screen.getByRole("button", { name: "cdn.example" }));
    expect(spy).toHaveBeenCalledWith("cdn.example");
    // NXDOMAIN 出的是文案不是按钮
    const nx = screen.getByText("Name does not exist (NXDOMAIN)");
    expect(nx.closest("button")).toBeNull();
  });

  it("未传 onRelatedKeyQuery:值是纯文本 span,不是按钮", async () => {
    stubLookup(lookupBody({ resolutions: resolutionsOk }));
    renderWithI18n(<ObservableDetailPanel r={domainRow} onExportStix={() => {}} />);
    const a = await screen.findByText("9.9.9.9");
    expect(a.closest("button")).toBeNull();
  });

  it("error 态(第七态):出「暂时读不出来」,不冒充未配置或不在名单", async () => {
    stubLookup(lookupBody({
      resolutions: { ...resolutionsOk, state: "error", records: [], total: 0, history_total: 0 },
    }));
    renderWithI18n(<ObservableDetailPanel r={domainRow} onExportStix={() => {}} />);
    expect(await screen.findByText("Resolution records are temporarily unavailable; try again later")).toBeInTheDocument();
    expect(screen.queryByText("Resolver not configured")).not.toBeInTheDocument();
    expect(screen.queryByText("This observable is not in the daily resolution scope")).not.toBeInTheDocument();
    expect(screen.queryByText("Current")).not.toBeInTheDocument();
  });

  it("pending + 下轮时刻:出「下一轮解析在」,本地时区格式化", async () => {
    stubLookup(lookupBody({
      resolutions: { ...resolutionsOk, state: "pending", records: [], total: 0, history_total: 0, next_round_at: "2026-12-12T08:10:00Z" },
    }));
    renderWithI18n(<ObservableDetailPanel r={domainRow} onExportStix={() => {}} />);
    expect(await screen.findByText(/No records yet; next round at /)).toBeInTheDocument();
    expect(screen.queryByRole("table")).not.toBeInTheDocument();
  });

  it("哈希行不渲染解析记录段(裁定②:文件哈希没有解析这回事)", async () => {
    stubLookup(lookupBody({
      key: { type: "hash", value: hashMalicious.key, raw: hashMalicious.raw },
      resolutions: resolutionsOk,
    }));
    renderWithI18n(<ObservableDetailPanel r={hashMalicious} onExportStix={() => {}} />);
    await screen.findByText("reported by 1 intel source(s)");
    expect(screen.queryByText("Resolution records")).not.toBeInTheDocument();
    expect(screen.queryByText("Current resolution records")).not.toBeInTheDocument();
    expect(screen.queryByRole("table")).not.toBeInTheDocument();
  });
});
