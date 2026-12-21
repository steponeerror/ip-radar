/* #1041:文件哈希行的详情面板(结论牌子 + 举报源数 + 未查出的固定说明;
   哈希组不打分 → 不显示数字与算法图标)。 */
import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { fireEvent, screen } from "@testing-library/react";
import { renderWithI18n } from "../../test/i18nTestUtils";
import { ObservableDetailPanel } from "../ObservableDetailPanel";
import { resetLookupKeyCache } from "../lookupKeyCache";
import { resetRelatedCache } from "../relatedCache";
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

// #1667:只有可疑行的哈希(conclusion=suspicious),组 verdict 同词
const hashSuspicious: ObservableResult = {
  ...hashMalicious,
  classifications: { c2_server: { ...hashGroup, verdict: "suspicious",
    corroborated: false } },
  conclusion: "suspicious",
};

const hashNotFound: ObservableResult = {
  ...hashMalicious,
  classifications: {},
  conclusion: "not_found",
  reporting_source_count: 0,
};

// #1103 R4:面板挂 RelationsSection 即发 /api/lookup/related;回合法空组
// (组的形状与适用序由专门的接线用例钉,这里的桩只保证不进 failed 态)。
const RELATED_EMPTY = { key: { type: "domain", value: "x", raw: "x" }, groups: [] };

// #1447:带 domain_reg_date 属性槽的域名行(槽现在后端还没有生产者,假结果);
// 无指控分类,结论牌照旧显示。
const domainResult: ObservableResult = {
  key: "example.com",
  key_type: "domain",
  raw: "example.com",
  classifications: {},
  attributes: { domain_reg_date: [{ source: "smet_nrd", value: "2026-12-19" }] },
  error: null,
};

afterEach(() => {
  vi.unstubAllGlobals();
  localStorage.clear();
});

describe("ObservableDetailPanel domain attributes block (#1447)", () => {
  beforeEach(() => {
    resetLookupKeyCache();
    resetRelatedCache();
    vi.stubGlobal("fetch", vi.fn((input: RequestInfo | URL) => {
      const url = String(input);
      if (url.startsWith("/api/lookup?q=")) {
        return Promise.resolve({
          ok: true,
          json: async () => ({
            key: { type: "domain", value: "example.com", raw: "example.com" },
            result: domainResult,
            related: [],
            resolver: { configured: false, reachable: null },
          }),
        });
      }
      if (url.startsWith("/api/lookup/related")) {
        return Promise.resolve({ ok: true, json: async () => RELATED_EMPTY });
      }
      return Promise.resolve({ ok: true, blob: async () => new Blob(["{}"], { type: "application/json" }) });
    }));
  });

  const render = (locale: "en" | "zh-CN" = "en") =>
    renderWithI18n(<ObservableDetailPanel r={domainResult} onExportStix={() => {}} />, { locale });

  it("有属性:区块出(标题 + 芯片文案 + 说明句);结果表行同构,芯片按 assetChips 拼值", () => {
    render();
    expect(screen.getByText("Domain attributes")).toBeInTheDocument();
    expect(screen.getByText("Registered")).toBeInTheDocument();
    expect(screen.getByText("2026-12-19")).toBeInTheDocument();
    expect(screen.getByText(
      "The registration date comes from a newly registered domain list. It says how new the domain is; it is not an accusation.",
    )).toBeInTheDocument();
  });

  it("zh 词表:标题「域名属性」+ 说明句中文现文案", () => {
    render("zh-CN");
    expect(screen.getByText("域名属性")).toBeInTheDocument();
    expect(screen.getByText("域名注册日")).toBeInTheDocument();
    expect(screen.getByText(
      "注册日来自每日新注册的域名清单，只说明这个域名有多新，不是指控。",
    )).toBeInTheDocument();
  });

  it("无属性:整块不出(标题不在 DOM)", () => {
    renderWithI18n(
      <ObservableDetailPanel r={{ ...domainResult, attributes: undefined }} onExportStix={() => {}} />,
    );
    expect(screen.queryByText("Domain attributes")).not.toBeInTheDocument();
  });

  it("只有属性没有指控:属性块在上,证据空态仍在(未查出结论牌照旧)", () => {
    renderWithI18n(
      <ObservableDetailPanel
        r={{ ...domainResult, classifications: {}, conclusion: "not_found", reporting_source_count: 0 }}
        onExportStix={() => {}}
      />,
    );
    expect(screen.getByText("Domain attributes")).toBeInTheDocument();
    expect(screen.getByText("No evidence for this key in the local intel sources yet.")).toBeInTheDocument();
    expect(screen.getByText("Not found")).toBeInTheDocument();
  });
});

describe("ObservableDetailPanel hash conclusion (#1041)", () => {
  beforeEach(() => {
    resetLookupKeyCache();
    resetRelatedCache();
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
      if (url.startsWith("/api/lookup/related")) {
        return Promise.resolve({ ok: true, json: async () => RELATED_EMPTY });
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

  it("只有可疑行的哈希(#1667):「Suspicious」牌子 + 举报源数,无固定说明", () => {
    renderWithI18n(<ObservableDetailPanel r={hashSuspicious} onExportStix={() => {}} />);
    expect(screen.getAllByText("Suspicious").length).toBeGreaterThanOrEqual(1);
    expect(screen.getByText("reported by 1 intel source(s)")).toBeInTheDocument();
    // 不是 not_found,不出固定说明
    expect(screen.queryByText("No intel source has listed it; that does not mean it is clean.")).not.toBeInTheDocument();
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

// ── 哈希留档(#1045 H4):逐源行徽标只看 extra.retention,顶层块无渲染点 ──

const retainedDetail = {
  source: "threatfox", verdict: "malicious", reliability: 0.8,
  first_seen: "2026-10-01 17:39:09",
  extra: { retention: { retained: true, first_seen: "2026-10-01 17:39:09",
                        last_listed: "2026-12-11T04:10:00Z", rounds_listed: 412, over_5y: true } },
};

const hashGroupRetained = {
  ...hashGroup,
  reporter_total: 2,
  details: [
    { source: "urlhaus", verdict: "malicious", reliability: 0.8,
      first_seen: "2026-12-01T00:00:00Z", last_seen: "2026-12-10T00:00:00Z" },
    retainedDetail,
  ],
};

const hashRetained: ObservableResult = {
  ...hashMalicious,
  classifications: { c2_server: hashGroupRetained },
  reporting_source_count: 2,
  retention: {
    retained_sources: ["threatfox"], first_seen: "2026-10-01 17:39:09",
    last_listed: "2026-12-11T04:10:00Z", over_5y: true,
  },
};

describe("ObservableDetailPanel hash retention (#1045)", () => {
  beforeEach(() => {
    resetLookupKeyCache();
    vi.stubGlobal("fetch", vi.fn((input: RequestInfo | URL) => {
      const url = String(input);
      if (url.startsWith("/api/lookup?q=")) {
        return Promise.resolve({
          ok: true,
          json: async () => ({
            key: { type: "hash", value: hashRetained.key, raw: hashRetained.raw },
            result: hashRetained,
            related: [],
            resolver: { configured: false, reachable: null },
          }),
        });
      }
      return Promise.resolve({ ok: true, blob: async () => new Blob(["{}"], { type: "application/json" }) });
    }));
  });

  it("C1: 一个现在的源 + 一个留档源:留档三句各恰好 1 处,现在的行不带", () => {
    renderWithI18n(<ObservableDetailPanel r={hashRetained} onExportStix={() => {}} />);
    expect(screen.getAllByText("Retained").length).toBe(1);
    expect(screen.getAllByText("Last listed: 2026-12-11").length).toBe(1);
    expect(screen.getAllByText("Over 5 years").length).toBe(1);
    const urlhausRow = screen.getByText("urlhaus").closest("div")!;
    expect(urlhausRow.textContent).not.toContain("Retained");
    expect(urlhausRow.textContent).not.toContain("Last listed");
    expect(urlhausRow.textContent).not.toContain("Over 5 years");
  });

  it("C2: 「N 个情报源举报」把留档源算在内(reporting_source_count 后端算好,前端照显示)", () => {
    renderWithI18n(<ObservableDetailPanel r={hashRetained} onExportStix={() => {}} />);
    expect(screen.getByText("reported by 2 intel source(s)")).toBeInTheDocument();
  });

  it("C3: 没有留档行的哈希结果(顶层无 retention 键):三句都不在 DOM", () => {
    renderWithI18n(<ObservableDetailPanel r={hashMalicious} onExportStix={() => {}} />);
    expect(screen.queryByText("Retained")).not.toBeInTheDocument();
    expect(screen.queryByText(/Last listed:/)).not.toBeInTheDocument();
    expect(screen.queryByText("Over 5 years")).not.toBeInTheDocument();
    // 与否定断言成对的肯定断言:同面板 Malicious 牌子在该出现时出现
    expect(screen.getAllByText("Malicious").length).toBeGreaterThanOrEqual(1);
  });

  it("C4: 结论牌照读 r.conclusion,面板不自己推(留档行不计入「未查出」分支)", () => {
    renderWithI18n(<ObservableDetailPanel r={hashRetained} onExportStix={() => {}} />);
    // conclusion = "malicious" → 不出「未查出」固定说明;留档行照常渲染
    expect(screen.queryByText("No intel source has listed it; that does not mean it is clean."))
      .not.toBeInTheDocument();
    expect(screen.getByText("Retained")).toBeInTheDocument();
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
    if (url.startsWith("/api/lookup/related")) {
      return Promise.resolve({ ok: true, json: async () => RELATED_EMPTY });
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
  beforeEach(() => { resetLookupKeyCache(); resetRelatedCache(); });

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

// ── 修批(#1048 D4 评审):状态矩阵、NODATA、查询失败、formatWhen、URL 行 ──

// 七种解析记录状态 × 解析器状态的合理组合(设计稿 4.2 状态表 + 修批
// P1-1「未配置压过 not_in_scope / pending」+ P2-3①unreachable 优先)。
// lastRound = 该组合是否出「最近一轮:…」(修批 P2-3②:异常态不拼)。
const STATE_MATRIX: Array<{
  name: string;
  resState: string;
  resolverState?: string;
  nextRoundAt?: string | null;
  line: string | RegExp;
  forbid?: RegExp;
  lastRound: boolean;
}> = [
  { name: "current × ok", resState: "current", resolverState: "ok",
    line: "Current resolution records", lastRound: true },
  { name: "current × unreachable", resState: "current", resolverState: "unreachable",
    line: "Resolver is unreachable; records may be outdated", lastRound: true },
  { name: "current × off", resState: "current", resolverState: "off",
    line: "Resolver not configured; showing earlier records", lastRound: true },
  { name: "current × invalid", resState: "current", resolverState: "invalid",
    line: "Resolver not configured; showing earlier records", lastRound: true },
  { name: "history × ok", resState: "history", resolverState: "ok",
    line: "No answer in the latest round; showing earlier records", lastRound: true },
  { name: "pending × ok 有下轮", resState: "pending", resolverState: "ok",
    nextRoundAt: "2026-12-12T08:10:00Z",
    line: /No records yet; next round at /, lastRound: true },
  { name: "pending × unreachable 有下轮(连不上优先)", resState: "pending",
    resolverState: "unreachable", nextRoundAt: "2026-12-12T08:10:00Z",
    line: /resolver is unreachable, next retry at /, lastRound: true },
  { name: "pending × unreachable 无下轮", resState: "pending",
    resolverState: "unreachable", nextRoundAt: null,
    line: "Resolver is unreachable; records may be outdated", lastRound: true },
  { name: "pending × off 有下轮仍出未配置(P1-1)", resState: "pending",
    resolverState: "off", nextRoundAt: "2026-12-12T08:10:00Z",
    line: "Resolver not configured",
    forbid: /next round at/, lastRound: true },
  { name: "pending × invalid(P1-1)", resState: "pending", resolverState: "invalid",
    line: "Resolver not configured",
    forbid: /not in the daily resolution scope/, lastRound: true },
  { name: "pending × 老后端无 state 键(P1-1)", resState: "pending",
    resolverState: undefined,
    line: "Resolver not configured",
    forbid: /not in the daily resolution scope/, lastRound: true },
  { name: "not_in_scope × ok", resState: "not_in_scope", resolverState: "ok",
    line: "This observable is not in the daily resolution scope", lastRound: true },
  { name: "not_in_scope × unreachable", resState: "not_in_scope",
    resolverState: "unreachable",
    line: "This observable is not in the daily resolution scope", lastRound: true },
  { name: "not_in_scope × off(P1-1)", resState: "not_in_scope", resolverState: "off",
    line: "Resolver not configured",
    forbid: /not in the daily resolution scope/, lastRound: true },
  { name: "not_in_scope × invalid(P1-1)", resState: "not_in_scope",
    resolverState: "invalid",
    line: "Resolver not configured",
    forbid: /not in the daily resolution scope/, lastRound: true },
  { name: "not_in_scope × 老后端无 state 键(P1-1)", resState: "not_in_scope",
    resolverState: undefined,
    line: "Resolver not configured",
    forbid: /not in the daily resolution scope/, lastRound: true },
  { name: "loading", resState: "loading", resolverState: "ok",
    line: "Resolution records are still loading; check back shortly", lastRound: false },
  { name: "not_applicable", resState: "not_applicable", resolverState: "ok",
    line: "This URL uses an IP host directly and does not resolve via DNS", lastRound: false },
  { name: "error", resState: "error", resolverState: "ok",
    line: "Resolution records are temporarily unavailable; try again later", lastRound: false },
];

const emptyResolutions = (state: string, nextRoundAt: string | null = null) => ({
  name: domainRow.key, state, last_round_at: "2026-12-11T07:20:00Z",
  next_round_at: nextRoundAt, window_days: 30, total: 0, history_total: 0,
  records: [],
});

describe("ObservableDetailPanel resolution state matrix (D4 修批)", () => {
  beforeEach(() => { resetLookupKeyCache(); resetRelatedCache(); });

  it.each(STATE_MATRIX)("$name", async ({ resState, resolverState, nextRoundAt, line, forbid, lastRound }) => {
    const resolver = resolverState === undefined
      ? { configured: false, reachable: null }   // 老后端旧两键形状,没有 state 键
      : { ...resolverOk, state: resolverState };
    const resolutions = (resState === "current" || resState === "history")
      ? { ...resolutionsOk, state: resState }
      : emptyResolutions(resState, nextRoundAt ?? null);
    stubLookup(lookupBody({ resolver, resolutions }));
    renderWithI18n(<ObservableDetailPanel r={domainRow} onExportStix={() => {}} />);
    expect(await screen.findByText(line)).toBeInTheDocument();
    if (forbid) expect(screen.queryByText(forbid)).not.toBeInTheDocument();
    if (lastRound) expect(screen.getByText(/Last round:/)).toBeInTheDocument();
    else expect(screen.queryByText(/Last round:/)).not.toBeInTheDocument();
  });

  it("NODATA 行(rcode 0 无值):出「No record of this type」", async () => {
    stubLookup(lookupBody({
      resolutions: { ...resolutionsOk, records: [
        { rtype: "TXT", value: null, rcode: 0, ttl: null,
          first_seen: "2026-12-11T07:15:00Z", last_seen: "2026-12-11T07:15:00Z",
          observations: 1, current: true },
      ], total: 1, history_total: 0 },
    }));
    renderWithI18n(<ObservableDetailPanel r={domainRow} onExportStix={() => {}} />);
    expect(await screen.findByText("No record of this type")).toBeInTheDocument();
    expect(screen.queryByText("Name does not exist (NXDOMAIN)")).not.toBeInTheDocument();
  });

  it("单查失败:解析记录段出「could not be loaded」,不出状态行", async () => {
    vi.stubGlobal("fetch", vi.fn(() => Promise.reject(new Error("network down"))));
    renderWithI18n(<ObservableDetailPanel r={domainRow} onExportStix={() => {}} />);
    expect(await screen.findByText("Resolution records could not be loaded right now.")).toBeInTheDocument();
    expect(screen.queryByText(/Last round:/)).not.toBeInTheDocument();
    expect(screen.queryByRole("table")).not.toBeInTheDocument();
  });

  it("formatWhen 今天 / 明天 / 跨日三分支(本地日期算相对日标签)", async () => {
    const localIso = (dayOffset: number) => {
      const d = new Date();
      d.setDate(d.getDate() + dayOffset);
      d.setHours(12, 0, 0, 0);
      return d.toString();   // 本地时刻串,formatWhen 的 new Date 能解析
    };
    // 今天
    stubLookup(lookupBody({
      resolutions: { ...emptyResolutions("pending", localIso(0)), next_round_at: localIso(0) },
    }));
    const { unmount } = renderWithI18n(<ObservableDetailPanel r={domainRow} onExportStix={() => {}} />);
    expect(await screen.findByText(/No records yet; next round at Today /)).toBeInTheDocument();
    unmount();
    resetLookupKeyCache();
    // 明天
    stubLookup(lookupBody({
      resolutions: emptyResolutions("pending", localIso(1)),
    }));
    const { unmount: unmount2 } = renderWithI18n(<ObservableDetailPanel r={domainRow} onExportStix={() => {}} />);
    expect(await screen.findByText(/No records yet; next round at Tomorrow /)).toBeInTheDocument();
    unmount2();
    resetLookupKeyCache();
    // 跨日:出本地完整日期(与 formatWhen 同一引擎算期望值)
    const d = new Date();
    d.setDate(d.getDate() + 3);
    d.setHours(12, 0, 0, 0);
    const iso = d.toString();
    const expected = new Date(iso).toLocaleDateString(undefined, { year: "numeric", month: "short", day: "numeric" });
    stubLookup(lookupBody({ resolutions: emptyResolutions("pending", iso) }));
    renderWithI18n(<ObservableDetailPanel r={domainRow} onExportStix={() => {}} />);
    const line = await screen.findByText(/No records yet; next round at /);
    expect(line.textContent).toContain(expected);
    expect(line.textContent).not.toContain("Today");
    expect(line.textContent).not.toContain("Tomorrow");
  });

  it("URL 行(key_type = url):展开后解析记录段正常出现", async () => {
    const urlRow: ObservableResult = {
      key: "https://bad.example.com/a/b",
      key_type: "url",
      raw: "https://bad.example.com/a/b",
      classifications: {},
      error: null,
    };
    stubLookup({
      key: { type: "url", value: urlRow.key, raw: urlRow.raw },
      result: urlRow,
      related: [],
      resolver: resolverOk,
      resolutions: { ...resolutionsOk, name: "bad.example.com" },
    });
    renderWithI18n(<ObservableDetailPanel r={urlRow} onExportStix={() => {}} />);
    expect(await screen.findByText("Current resolution records")).toBeInTheDocument();
    expect(screen.getByRole("table")).toBeInTheDocument();
    expect(screen.getByText("9.9.9.9")).toBeInTheDocument();
  });
});

describe("ObservableDetailPanel popular host notice (#1511 T4)", () => {
  beforeEach(() => {
    resetLookupKeyCache();
    resetRelatedCache();
    vi.stubGlobal("fetch", vi.fn((input: RequestInfo | URL) => {
      const url = String(input);
      if (url.startsWith("/api/lookup?q=")) {
        return Promise.resolve({
          ok: true,
          json: async () => ({
            key: { type: "domain", value: "nike.com", raw: "nike.com" },
            result: domainResult,
            related: [],
            resolver: { configured: false, reachable: null },
          }),
        });
      }
      if (url.startsWith("/api/lookup/related")) {
        return Promise.resolve({ ok: true, json: async () => RELATED_EMPTY });
      }
      return Promise.resolve({ ok: true, blob: async () => new Blob(["{}"], { type: "application/json" }) });
    }));
  });

  const popResult: ObservableResult = {
    ...domainResult,
    attributes: { popular_host: [{ source: "popular-host", value: "popular-host:nike.com" }] },
  };

  it("陈述在场:热门域说明行出(en 现文案)", () => {
    renderWithI18n(<ObservableDetailPanel r={popResult} onExportStix={() => {}} />);
    expect(screen.getByText(
      "Popular service host: it appears in intel because samples contacted it or a feed listed it — that does not mean the host itself is malicious.",
    )).toBeInTheDocument();
  });

  it("zh 词表:说明行中文现文案", () => {
    renderWithI18n(<ObservableDetailPanel r={popResult} onExportStix={() => {}} />, { locale: "zh-CN" });
    expect(screen.getByText(
      "公共服务主机:它出现在情报里,说明有样本联系过它、或清单把它列了,不等于主机本身恶意。",
    )).toBeInTheDocument();
  });

  it("无陈述:说明行不出", () => {
    renderWithI18n(<ObservableDetailPanel r={domainResult} onExportStix={() => {}} />);
    expect(screen.queryByText(
      "Popular service host: it appears in intel because samples contacted it or a feed listed it — that does not mean the host itself is malicious.",
    )).not.toBeInTheDocument();
  });
});
