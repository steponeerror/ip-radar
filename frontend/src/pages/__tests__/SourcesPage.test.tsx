import { describe, it, expect, vi, beforeEach, type Mock } from "vitest";
import { screen, waitFor, fireEvent, within } from "@testing-library/react";
import SourcesPage from "../SourcesPage";
import type { SourcesPageProps } from "../SourcesPage";
import { renderWithI18n } from "../../test/i18nTestUtils";
import { translate } from "../../i18n/translate";
import {
  clearAdminToken,
  enqueueSingle,
  enqueueBatch,
  fetchEvalModel,
  getAdminTokens,
  getKeyTypes,
  getSources,
  putAdminToken,
  getResidue,
  removeSource,
  rescanSources,
  setKeyTypeEnabled,
  setSourceEnabled,
} from "../../api";
import type { TokenStatus } from "../../api";
import type { TaskState, BatchState, RescanResult, RetentionLag, SourceInfo, SourceHealth } from "../../api";

// 源页重设计(2026-10-17 grill 裁决):三级扫读结构 —— 组头(可收起
// button + aria-expanded)→ 主行(单行 6 元素:状态点/源名/字段/覆盖/更新/
// 操作)→ 详情层(点行非控件区展开的 role=region)。manage=false 公开变体
// 已删:唯一调用方 AdminPage 恒传 tasks/batch/onUnauthorized。

vi.mock("../../api", async () => {
  const real = await vi.importActual<typeof import("../../api")>("../../api");
  return {
    ...real,
    getSources: vi.fn().mockResolvedValue([
      {
        name: "feodo",
        enabled: true,
        category: "threat",
        archetype: "offline",
        fields: ["ip"],
        reliability: 0.5,
        authoritative_for: [],
        classification_type: null,
        url: null,
        stale_days: null,
        eval: null,
        health: {
          name: "feodo",
          loaded: true,
          record_count: 10,
          covered_ips: 10,
          last_updated: null,
          is_stale: true,
          error: null,
          content_age_h: 26,
          observed_interval_h: 172.8,
          refresh_period_h: 172.8,
        },
      },
    ]),
    fetchEvalModel: vi.fn().mockResolvedValue(null),
    enqueueSingle: vi.fn().mockResolvedValue({ task_id: "t1" }),
    enqueueBatch: vi.fn().mockResolvedValue({ batch_id: "b1" }),
    setSourceEnabled: vi.fn(),
    getAdminTokens: vi.fn().mockResolvedValue([]),
    putAdminToken: vi.fn().mockResolvedValue(undefined),
    clearAdminToken: vi.fn().mockResolvedValue(undefined),
    // #1372:查询类型站点级开关(缺省全开;开关在 GET 完成后才渲染)
    getKeyTypes: vi.fn().mockResolvedValue({ enabled: { domain: true, url: true, hash: true } }),
    setKeyTypeEnabled: vi.fn().mockResolvedValue({ enabled: { domain: true, url: true, hash: true } }),
    // #1797 T4b:重新扫描 / 移除(缺省回空结果;逐用例按需覆盖)
    rescanSources: vi.fn().mockResolvedValue({
      applied: true, changed: [], not_applied_reason: null, files: [],
      pool: { attempted: false, rebuilt: true, mode: "shared", reason: null },
    }),
    removeSource: vi.fn().mockResolvedValue({
      applied: true, changed: [], not_applied_reason: null, files: [],
      pool: { attempted: false, rebuilt: true, mode: "shared", reason: null },
    }),
    // #1799 单元 2:残留清单(缺省关 + 空,不出节;逐用例按需覆盖)
    getResidue: vi.fn().mockResolvedValue({ enabled: false, residue: [] }),
  };
});

const TK = (over: Partial<TaskState>): TaskState => ({
  id: "t1", source: "feodo", host: null, state: "done",
  error: null, batch_id: null, ...over,
});

// 测试源构造器:缺省 = threat / fresh / loaded / 无 eval;health 覆盖经第三参。
const src = (name: string, over: Partial<SourceInfo> = {}, h: Partial<SourceHealth> = {}): SourceInfo => ({
  name,
  enabled: true,
  private: false,   // #1857:私源标记,私源用例逐个覆写 true
  category: "threat",
  archetype: "offline",
  fields: ["ip"],
  reliability: 0.5,
  authoritative_for: [],
  classification_type: null,
  url: null,
  stale_days: null,
  eval: null,
  health: {
    name,
    loaded: true,
    record_count: 10,
    covered_ips: 10,
    last_updated: null,
    is_stale: false,
    error: null,
    content_age_h: null,
    observed_interval_h: null,
    ...h,
  },
  ...over,
});

const renderPage = (props: Partial<SourcesPageProps> = {}) =>
  renderWithI18n(
    <SourcesPage tasks={[]} batch={null} sub={null} onSubChange={() => {}} onUnauthorized={() => {}} {...props} />,
  );

// 组默认全收起 → 需要行的用例先点组头展开
const expandGroup = async (name: RegExp | string = /threat intel/i) => {
  const btn = await screen.findByRole("button", { name });
  fireEvent.click(btn);
  return btn;
};

const openDetail = (name: string) => {
  fireEvent.click(screen.getByRole("button", { name: `Toggle details for ${name}` }));
};

beforeEach(() => {
  localStorage.clear();
});

describe("SourcesPage group collapse (three-tier structure)", () => {
  it("defaults all groups collapsed; expanding flips aria-expanded and persists to localStorage", async () => {
    const { container } = renderPage();
    const header = await screen.findByRole("button", { name: /threat intel/i });
    expect(header).toHaveAttribute("aria-expanded", "false");
    // 收起态:行不渲染,localStorage 未写
    expect(screen.queryByText("feodo")).toBeNull();
    expect(localStorage.getItem("ipradar.sources.groups")).toBeNull();
    fireEvent.click(header);
    expect(await screen.findByText("feodo")).toBeInTheDocument();
    expect(header).toHaveAttribute("aria-expanded", "true");
    expect(localStorage.getItem("ipradar.sources.groups")).toBe('{"threat":true}');
    // 更新列单行仅 timeAgo:诊断对(age · period)不再出现在主行,只待详情层
    expect(container.querySelector("[data-age]")).toBeNull();
    expect(screen.queryByText(/every/i)).toBeNull();
  });

  it("restores expanded groups from localStorage on mount", async () => {
    localStorage.setItem("ipradar.sources.groups", '{"threat":true}');
    renderPage();
    expect(await screen.findByText("feodo")).toBeInTheDocument();
  });

  it("collapsing persists false back to localStorage", async () => {
    renderPage();
    const header = await expandGroup();
    expect(await screen.findByText("feodo")).toBeInTheDocument();
    fireEvent.click(header);
    expect(screen.queryByText("feodo")).toBeNull();
    expect(localStorage.getItem("ipradar.sources.groups")).toBe('{"threat":false}');
  });
});

describe("SourcesPage group header anomaly count", () => {
  it("shows '· N anomalous' in amber when only stale/notLoaded/off anomalies", async () => {
    vi.mocked(getSources).mockResolvedValueOnce([
      src("afeodo", {}, { is_stale: true }),
      src("zgood"),
    ]);
    renderPage();
    await screen.findByRole("button", { name: /threat intel/i });
    const seg = screen.getByText(/1 anomalous/);
    expect(seg).toHaveClass("text-amber-400");
    expect(seg).not.toHaveClass("text-red-400");
    expect(screen.getByText(/2 sources/)).toBeInTheDocument();
  });

  it("colors the anomaly count red when an error source is present", async () => {
    vi.mocked(getSources).mockResolvedValueOnce([
      src("broken", {}, { error: "boom" }),
    ]);
    renderPage();
    await screen.findByRole("button", { name: /threat intel/i });
    expect(screen.getByText(/1 anomalous/)).toHaveClass("text-red-400");
  });

  it("renders no anomaly segment for an all-fresh group", async () => {
    vi.mocked(getSources).mockResolvedValueOnce([src("onlygood")]);
    renderPage();
    await screen.findByRole("button", { name: /threat intel/i });
    expect(screen.queryByText(/anomalous/)).toBeNull();
  });
});

describe("SourcesPage in-group ordering", () => {
  it("puts anomalies first (error > stale/notLoaded > off), healthy alphabetical", async () => {
    vi.mocked(getSources).mockResolvedValueOnce([
      src("zfresh"),
      src("astale", {}, { is_stale: true }),
      src("boff", { enabled: false }),
      src("cerror", {}, { error: "x" }),
    ]);
    renderPage();
    await expandGroup();
    const labels = (await screen.findAllByRole("button", { name: /^Toggle details for/ }))
      .map((b) => b.getAttribute("aria-label"));
    expect(labels).toEqual([
      "Toggle details for cerror",
      "Toggle details for astale",
      "Toggle details for boff",
      "Toggle details for zfresh",
    ]);
  });
});

describe("SourcesPage main row (single line, 6 elements)", () => {
  it("status dot per state; fresh row badge-free with near-invisible dot and no tint", async () => {
    vi.mocked(getSources).mockResolvedValueOnce([
      src("cerror", {}, { error: "x" }),
      src("astale", {}, { is_stale: true }),
      src("boff", { enabled: false }),
      src("zfresh"),
    ]);
    const { container } = renderPage();
    await expandGroup();
    await screen.findByText("zfresh");
    // 状态徽章列已删:任何状态文本不出现在主行(仅存于点 title)
    expect(screen.queryByText("error")).toBeNull();
    expect(screen.queryByText("stale")).toBeNull();
    expect(container.querySelector('[data-status="error"]')).toHaveClass("bg-red-400");
    expect(container.querySelector('[data-status="stale"]')).toHaveClass("bg-amber-400");
    expect(container.querySelector('[data-status="off"]')).toHaveClass("bg-sky-700");
    // fresh 近隐形点 + 无轻微底色
    expect(container.querySelector('[data-status="fresh"]')).toHaveClass("bg-zinc-800");
    const freshLi = screen.getByRole("button", { name: "Toggle details for zfresh" }).closest("li")!;
    expect(freshLi.className).not.toMatch(/bg-(red|amber|sky)-/);
    // 异常行轻微底色
    const errLi = screen.getByRole("button", { name: "Toggle details for cerror" }).closest("li")!;
    expect(errLi).toHaveClass("bg-red-400/5");
  });

  it("renders covered_ips with a B tier, right-aligned tabular", async () => {
    vi.mocked(getSources).mockResolvedValueOnce([
      src("ipinfo_lite", { category: "geo_asn", fields: ["country_code"] }, {
        loaded: true, record_count: 3_600_000, covered_ips: 3_700_000_000,
      }),
    ]);
    renderPage();
    await expandGroup(/geo & asn/i);
    const covered = await screen.findByText("3.7B");
    expect(covered).toHaveClass("text-right", "tabular-nums");
  });

  it("timeAgo shows 'no data' (not 'on-demand') for an offline source missing its raw file", async () => {
    vi.mocked(getSources).mockResolvedValueOnce([
      src("abuseipdb", { fields: ["is_malicious"] }, { loaded: false, covered_ips: 0, is_stale: true }),
    ]);
    renderPage();
    await expandGroup();
    expect(await screen.findByText("no data")).toBeInTheDocument();
  });

  it("row click toggles detail without firing the action controls", async () => {
    renderPage();
    await expandGroup();
    openDetail("feodo");
    expect(screen.getByRole("region")).toBeInTheDocument();
    expect(enqueueSingle).not.toHaveBeenCalled();
    expect(setSourceEnabled).not.toHaveBeenCalled();
  });
});

describe("SourcesPage detail layer (expanded region)", () => {
  it("shows r / θ+CI / eval verdict / age·period / feeds / last error; collapses on second click", async () => {
    vi.mocked(getSources).mockResolvedValueOnce([
      src("spamhaus", {
        fields: ["is_malicious"],
        reliability: 0.9,
        eval: { verdict: "POSITIVE-VERIFIED", at: "2026-08-28" },
      }, {
        error: "download failed: 403",
        content_age_h: 26,
        refresh_period_h: 172.8,
        feeds: [
          { name: "AWS", last_updated: "2026-10-01T00:00:00Z", is_stale: false },
          { name: "Azure", last_updated: null, is_stale: true },
        ],
      }),
    ]);
    vi.mocked(fetchEvalModel).mockResolvedValueOnce({
      scores: [
        { source: "spamhaus", theta: 0.61, ci_lo: 0.55, ci_hi: 0.68, declared_r: 0.9 },
      ],
    });
    const { container } = renderPage();
    await expandGroup();
    openDetail("spamhaus");
    const region = screen.getByRole("region");
    // region 由行按钮标注(aria-labelledby)
    const rowBtn = screen.getByRole("button", { name: "Toggle details for spamhaus" });
    expect(region.getAttribute("aria-labelledby")).toBe(rowBtn.id);
    // 声明 r(生产权重)+ 实测 θ+CI
    expect(container.querySelector('[data-detail="r"]')!.textContent).toBe("r 0.90");
    const theta = container.querySelector('[data-detail="theta"]')!;
    expect(theta.textContent).toBe("θ 0.61 [0.55–0.68]");
    expect(theta.getAttribute("title")).toMatch(/corroboration/i);
    // 评估 verdict(带日期 title)
    const verdict = screen.getByText("verified");
    expect(verdict).toHaveAttribute("title", "2026-08-28");
    // 内容年龄 · 刷新周期
    expect(container.querySelector('[data-detail="age"]')!.textContent).toBe("26h");
    expect(container.querySelector('[data-detail="period"]')!.textContent).toBe("every 7.2d");
    // feeds 芯片:fresh 灰 / stale 红
    const aws = container.querySelector('[data-feed="AWS"]');
    const azure = container.querySelector('[data-feed="Azure"]');
    expect(aws).toHaveAttribute("data-stale", "false");
    expect(aws).toHaveClass("text-zinc-400");
    expect(azure).toHaveAttribute("data-stale", "true");
    expect(azure).toHaveClass("text-red-400");
    // 最近错误
    expect(screen.getByText("download failed: 403")).toHaveClass("text-red-400");
    // 再点收起
    openDetail("spamhaus");
    expect(screen.queryByRole("region")).toBeNull();
  });

  it("keeps several rows expanded at once (same group)", async () => {
    vi.mocked(getSources).mockResolvedValueOnce([src("alpha"), src("beta")]);
    renderPage();
    await expandGroup();
    openDetail("alpha");
    openDetail("beta");
    expect(screen.getAllByRole("region")).toHaveLength(2);
  });

  // #1857:private=true 的源在主行渲染「私源」徽章,公开源不渲染。
  it("renders private chip only for sources with private=true (#1857)", async () => {
    vi.mocked(getSources).mockResolvedValueOnce([
      src("pub_src"), src("priv_src", { private: true }),
    ]);
    const { container } = renderPage();
    await expandGroup();
    const chips = container.querySelectorAll('[data-private-badge="true"]');
    expect(chips).toHaveLength(1);
    expect(chips[0].textContent).toBe("Private");
  });

  it("no eval → 'No eval report'; unscored θ → '—'; age/period render detail values", async () => {
    const { container } = renderPage();
    await expandGroup();
    openDetail("feodo");
    expect(container.querySelector('[data-detail="eval"]')!.textContent).toBe("No eval report");
    expect(container.querySelector('[data-detail="theta"]')!.textContent).toBe("—");
    // 默认 mock:content_age 26h / period 172.8h(null → — 的情况见 fmtHours 档位用例)
    expect(container.querySelector('[data-detail="age"]')!.textContent).toBe("26h");
    expect(container.querySelector('[data-detail="period"]')!.textContent).toBe("every 7.2d");
  });

  // 评估禁用源 θ 行(#273;spec 2026-11-02 §3:honyport 查询池照常成员、
  // 评估面恒禁用 → 永无 θ/评估 verdict)。category=threat 照常进威胁组;
  // θ 无数据时以「评估禁用」徽标替代 —(文案四字钉死,不造新词;徽标样式
  // 复用评估 verdict 徽标中性档)。
  it("eval-excluded source (honyport): threat group as usual, θ row shows 「评估禁用」 badge (#273)", async () => {
    vi.mocked(getSources).mockResolvedValueOnce([src("honyport")]);
    const { container } = renderPage();
    await expandGroup();               // 威胁组头存在且 honyport 在组内(category=threat)
    expect(screen.getByText("honyport")).toBeInTheDocument();
    openDetail("honyport");
    const theta = container.querySelector('[data-detail="theta"]')!;
    expect(theta.textContent).toBe("eval-excluded");
    expect(theta.className).toContain("rounded-md");   // 现有徽标样式复用
    expect(screen.getByTitle(/permanently excluded from evaluation/i)).toBeInTheDocument();
    expect(translate("zh-CN", "sources.evalExcluded")).toBe("评估禁用");
  });

  // #1677 内容未变行(评审 P2:vitest 断言)——未变时长 + 同拉次数旁证;
  // 旧 payload 无键 / 无状态行 → “—”(缺省缺态,不造态)。
  it("unchanged row shows hours with ×N suffix when same fetches ≥ 2 (#1677)", async () => {
    vi.mocked(getSources).mockResolvedValueOnce([
      src("feodo", {}, { content_age_h: 26, observed_interval_h: 172.8, refresh_period_h: 172.8,
        content_unchanged_h: 480, content_same_fetches: 5 }),
    ]);
    const { container } = renderPage();
    await expandGroup();
    openDetail("feodo");
    // fmtHours(480) = "20.0d";次数 ≥2 时附 (×5)
    expect(container.querySelector('[data-detail="unchanged"]')!.textContent).toBe("20.0d (×5)");
  });

  it("unchanged row reads — when the payload predates #1677", async () => {
    const { container } = renderPage();   // 缺省 mock 的 health 无 content_unchanged_h
    await expandGroup();
    openDetail("feodo");
    expect(container.querySelector('[data-detail="unchanged"]')!.textContent).toBe("—");
  });

  it("renders 'never' for age/period ≥1000d, zh-CN verbatim '从不'", async () => {
    vi.mocked(getSources).mockResolvedValueOnce([
      src("ancient", {}, { content_age_h: 30_000, refresh_period_h: 26_280 }),
    ]);
    const { container } = renderPage();
    await expandGroup();
    openDetail("ancient");
    expect(container.querySelector('[data-detail="age"]')!.textContent).toBe("never");
    expect(container.querySelector('[data-detail="period"]')!.textContent).toBe("never");
    expect(screen.queryByText(/1250\.0d/)).toBeNull();
    expect(translate("zh-CN", "sources.detail.never")).toBe("从不");
  });

  it("renders NO-DATA verdict with collapse tooltip instead of date (W4)", async () => {
    vi.mocked(getSources).mockResolvedValueOnce([
      src("deadfeed", { eval: { verdict: "NO-DATA", at: "2026-09-28" } }),
    ]);
    renderPage();
    await expandGroup();
    openDetail("deadfeed");
    expect(await screen.findByText("no-data")).toBeInTheDocument();
    expect(screen.getByTitle(/did not contribute/i)).toBeInTheDocument();
    expect(screen.queryByTitle("2026-09-28")).toBeNull();
  });

  it("fmtHours tiers in detail: null → —, negative clamps to 0h, sub-hour ceils up", async () => {
    vi.mocked(getSources).mockResolvedValueOnce([
      src("clampy", {}, { content_age_h: -3 }),
      src("ceily", {}, { content_age_h: 0.2, refresh_period_h: 47.9 }),
      src("nully"),
    ]);
    const { container } = renderPage();
    await expandGroup();
    // 健康源字母序:ceily < clampy < nully;47.9 < 48 仍在 h 档 → 48h(非 2.0d)
    openDetail("ceily");
    openDetail("clampy");
    openDetail("nully");
    const ages = Array.from(container.querySelectorAll('[data-detail="age"]'))
      .map((el) => el.textContent);
    const periods = Array.from(container.querySelectorAll('[data-detail="period"]'))
      .map((el) => el.textContent);
    expect(ages).toEqual(["1h", "0h", "—"]);
    expect(periods).toEqual(["every 48h", "—", "—"]);
  });
});

// ── 详情层取源 URL 行(wave-2 task 3:用户「管理页面源信息出增加取源的url」)──
describe("SourcesPage detail layer feed URL row (wave-2 task 3)", () => {
  it("url source renders Feed URL label and link: href/target=_blank/rel=noreferrer, >64 chars truncated, title = full url", async () => {
    const url = "https://raw.githubusercontent.com/ShadowWhisperer/IPs/master/Lists/Scanners.csv";
    vi.mocked(getSources).mockResolvedValueOnce([src("longurl", { url })]);
    const { container } = renderPage();
    await expandGroup();
    openDetail("longurl");
    expect(screen.getByText("Feed URL")).toBeInTheDocument();
    const a = container.querySelector('[data-detail="url"]')!;
    expect(a.tagName).toBe("A");
    expect(a).toHaveAttribute("href", url);
    expect(a).toHaveAttribute("target", "_blank");
    expect(a).toHaveAttribute("rel", "noreferrer");
    expect(a.getAttribute("title")).toBe(url);
    expect(a.textContent).toBe(url.slice(0, 64) + "…");
  });

  it("short url renders in full; null url renders — (no anchor)", async () => {
    vi.mocked(getSources).mockResolvedValueOnce([
      src("shorturl", { url: "https://example.com/feed.csv" }),
      src("nourl"),
    ]);
    const { container } = renderPage();
    await expandGroup();
    openDetail("shorturl");
    openDetail("nourl");
    const rows = Array.from(container.querySelectorAll('[data-detail="url"]'));
    const texts = rows.map((r) => r.textContent);
    expect(texts).toContain("https://example.com/feed.csv");
    expect(texts).toContain("—");
    const none = rows.find((r) => r.textContent === "—")!;
    expect(none.tagName).not.toBe("A");
  });

  it("zh-CN verbatim 取源地址 (brief task 3)", () => {
    expect(translate("zh-CN", "sources.detail.url")).toBe("取源地址");
    expect(translate("en", "sources.detail.url")).toBe("Feed URL");
  });
});

// #1079:要求署名的源在来源页详情层显示一行署名(名称 + 链接 · 许可)。
// #1808 起:署名行改读 /api/sources 透出的 attribution 字段(后端源类
// attribution ClassVar 单一出处),前端不再按 CSV_ATTRIBUTION 查表;
// 许可串 = data_license → 文案键映射,无对应文案键的源只出名字+链接。
// #1808 回修:出行收窄为「许可要求署名的源」(免署名名单 CC0/MIT/
// Unlicense/PDDL 不出行;拿不准一律出行),不再是凡声明即出行。
describe("SourcesPage detail layer attribution row (#1079, #1808)", () => {
  it("attribution-worthy source renders 数据来源 row with name link and license note; others don't", async () => {
    vi.mocked(getSources).mockResolvedValueOnce([
      src("ransomware_live", {
        attribution: { name: "Ransomware.live", url: "https://www.ransomware.live" },
        data_license: "CC-BY-4.0",
      }),
      src("feodo"),
    ]);
    const { container } = renderPage();
    await expandGroup();
    openDetail("ransomware_live");
    openDetail("feodo");
    expect(screen.getByText("Data source")).toBeInTheDocument();
    const links = Array.from(container.querySelectorAll('[data-detail="attribution-url"]'));
    expect(links.length).toBe(1);
    expect(links[0]).toHaveAttribute("href", "https://www.ransomware.live");
    expect(links[0]).toHaveAttribute("target", "_blank");
    expect(links[0]).toHaveAttribute("rel", "noreferrer");
    expect(links[0].textContent).toBe("Ransomware.live");
    expect(links[0].closest('[data-detail="attribution"]')!.textContent)
      .toBe("Ransomware.live · License: CC BY 4.0 (attribution required)");
  });

  // #1458 评审 P3:artex_ioc_feed 行真的选了 BY-NC 专属文案键
  // (data_license = CC-BY-NC-4.0 的映射键),不是缺省 CC BY 文案
  it("artex_ioc_feed detail picks the BY-NC license key (#1458 review P3)", async () => {
    vi.mocked(getSources).mockResolvedValueOnce([src("artex_ioc_feed", {
      attribution: {
        name: "Defensive Networks ARTEX IOC Feed",
        url: "https://github.com/Defensive-Networks/ARTEX_IOC_FEED",
      },
      data_license: "CC-BY-NC-4.0",
    })]);
    const { container } = renderPage();
    await expandGroup();
    openDetail("artex_ioc_feed");
    expect(container.querySelector('[data-detail="attribution"]')!.textContent)
      .toBe("Defensive Networks ARTEX IOC Feed · License: CC BY-NC 4.0 (attribution required; non-commercial — defending your own systems is not commercial use)");
  });

  it("backend-declared sources all get the row (netapi / netapi_domains / offensive_agency too)", async () => {
    vi.mocked(getSources).mockResolvedValueOnce([
      src("netapi", {
        attribution: { name: "NetAPI", url: "https://netapi.com/compromised-ips/" },
        data_license: "CC-BY-4.0",
      }),
      src("netapi_domains", {
        attribution: { name: "NetAPI", url: "https://netapi.com/compromised-urls/" },
        data_license: "CC-BY-4.0",
      }),
      src("offensive_agency", {
        attribution: { name: "offensive.agency (data by ONYPHE)", url: "https://www.offensive.agency" },
        data_license: "CC-BY-4.0",
      }),
    ]);
    const { container } = renderPage();
    await expandGroup();
    openDetail("netapi");
    openDetail("netapi_domains");
    openDetail("offensive_agency");
    const links = Array.from(container.querySelectorAll('[data-detail="attribution-url"]'));
    expect(links.map((a) => a.getAttribute("href"))).toEqual([
      "https://netapi.com/compromised-ips/",
      "https://netapi.com/compromised-urls/",
      "https://www.offensive.agency",
    ]);
  });

  // #1457:无明示许可的源(sgitf_ai_agents)详情层走 ONYPHE 专属许可文案,
  // 不套缺省 CC BY 4.0。
  it("onyphe-credit source renders the dedicated license string (#1457)", async () => {
    vi.mocked(getSources).mockResolvedValueOnce([src("sgitf_ai_agents", {
      attribution: {
        name: "SGITF AI agents feed (data by ONYPHE)",
        url: "https://sgitf.org/agents/feeds/",
      },
      data_license: "LicenseRef-Sgitf-Attribution-Pending",
    })]);
    const { container } = renderPage();
    await expandGroup();
    openDetail("sgitf_ai_agents");
    expect(container.querySelector('[data-detail="attribution"]')!.textContent)
      .toBe("SGITF AI agents feed (data by ONYPHE) · License: not stated; credit ONYPHE when redistributing (written confirmation pending)");
    expect(translate("zh-CN", "sources.detail.attributionLicenseOnyphe"))
      .toBe("许可：未明示；转载须署名 ONYPHE（书面确认中）");
    expect(translate("en", "sources.detail.attributionLicenseOnyphe"))
      .toBe("License: not stated; credit ONYPHE when redistributing (written confirmation pending)");
  });

  it("threatcluster license note uses the per-source licenseKey (#1459 评审 P2-6)", async () => {
    vi.mocked(getSources).mockResolvedValueOnce([src("threatcluster", {
      attribution: { name: "ThreatCluster", url: "https://threatcluster.io" },
      data_license: "LicenseRef-ThreatCluster-Community",
    })]);
    const { container } = renderPage();
    await expandGroup();
    openDetail("threatcluster");
    const link = container.querySelector('[data-detail="attribution-url"]');
    expect(link).not.toBeNull();
    expect(link!.textContent).toBe("ThreatCluster");
    expect(link!.getAttribute("href")).toBe("https://threatcluster.io");
    expect(link!.closest('[data-detail="attribution"]')!.textContent)
      .toBe("ThreatCluster · License: free for your own environment and non-commercial community defense work with attribution to ThreatCluster; redistribution as part of a commercial product or service requires a license");
  });

  it("six backend-declared sources all get the row (netapi / netapi_domains / offensive_agency / smet_nrd / threatcluster / sgitf_ai_agents)", async () => {
    vi.mocked(getSources).mockResolvedValueOnce([
      src("netapi", { attribution: { name: "NetAPI", url: "https://netapi.com/compromised-ips/" }, data_license: "CC-BY-4.0" }),
      src("netapi_domains", { attribution: { name: "NetAPI", url: "https://netapi.com/compromised-urls/" }, data_license: "CC-BY-4.0" }),
      src("offensive_agency", { attribution: { name: "offensive.agency (data by ONYPHE)", url: "https://www.offensive.agency" }, data_license: "CC-BY-4.0" }),
      // P2-3(评审 1878):夹具按后端声明抄,smet_nrd.py name 逐字(旧夹具
      // "smet.cz" 与后端不一致,上线后页面显示后者)
      src("smet_nrd", { attribution: { name: "smet.cz (Smely & Partners vydavatelstvi s.r.o.)", url: "https://smet.cz/nrd/" }, data_license: "CC-BY-4.0" }),
      src("threatcluster", { attribution: { name: "ThreatCluster", url: "https://threatcluster.io" }, data_license: "LicenseRef-ThreatCluster-Community" }),
      src("sgitf_ai_agents", { attribution: { name: "SGITF AI agents feed (data by ONYPHE)", url: "https://sgitf.org/agents/feeds/" }, data_license: "LicenseRef-Sgitf-Attribution-Pending" }),
    ]);
    const { container } = renderPage();
    await expandGroup();
    openDetail("netapi");
    openDetail("netapi_domains");
    openDetail("offensive_agency");
    openDetail("smet_nrd");
    openDetail("sgitf_ai_agents");
    const links = Array.from(container.querySelectorAll('[data-detail="attribution-url"]'));
    expect(links.map((a) => a.getAttribute("href"))).toEqual([
      "https://netapi.com/compromised-ips/",
      "https://netapi.com/compromised-urls/",
      "https://www.offensive.agency",
      "https://sgitf.org/agents/feeds/",
      "https://smet.cz/nrd/",
    ]);
  });

  // #1808(工单焦点):misakaio_chnroutes2 后端有 attribution 声明但不在
  // 前端旧表里 → 现在必须出署名行;许可串无专属文案键(非 CC BY 4.0),
  // 只出名字+链接,不拿缺省 CC BY 文案顶 SA 许可。
  it("misakaio_chnroutes2 gets the row from the backend declaration, link only (#1808)", async () => {
    vi.mocked(getSources).mockResolvedValueOnce([src("misakaio_chnroutes2", {
      attribution: { name: "misakaio/chnroutes2", url: "https://github.com/misakaio/chnroutes2" },
      data_license: "CC-BY-SA-4.0",
    })]);
    const { container } = renderPage();
    await expandGroup();
    openDetail("misakaio_chnroutes2");
    const link = container.querySelector('[data-detail="attribution-url"]');
    expect(link).not.toBeNull();
    expect(link!.textContent).toBe("misakaio/chnroutes2");
    expect(link!.getAttribute("href")).toBe("https://github.com/misakaio/chnroutes2");
    expect(link!.closest('[data-detail="attribution"]')!.textContent)
      .toBe("misakaio/chnroutes2");
  });

  // #1808 回修(评审 1878 主裁决):只有许可要求署名的源才出该行。
  // 免署名名单 = CC0-1.0 / MIT / Unlicense / PDDL-1.0(2026-12-23 后端
  // _sources 全量 data_license 实测枚举;拿不准的许可一律出行)。
  it("license-exempt source (MIT) with backend attribution gets no row (#1808 回修)", async () => {
    vi.mocked(getSources).mockResolvedValueOnce([
      // 后端真源:threatdefence.py MIT + attribution 声明逐字
      src("threatdefence", {
        attribution: { name: "ThreatDefence", url: "https://github.com/ThreatDefence" },
        data_license: "MIT",
      }),
      // 后端真源:phishdestroy.py CC0-1.0 + attribution 声明逐字
      src("phishdestroy", {
        attribution: { name: "PhishDestroy", url: "https://github.com/phishdestroy/destroylist" },
        data_license: "CC0-1.0",
      }),
    ]);
    const { container } = renderPage();
    await expandGroup();
    openDetail("threatdefence");
    openDetail("phishdestroy");
    expect(container.querySelectorAll('[data-detail="attribution"]')).toHaveLength(0);
    expect(screen.queryByText("Data source")).not.toBeInTheDocument();
  });

  it("unknown or absent data_license still shows the row (拿不准一律出行,#1808 回修)", async () => {
    vi.mocked(getSources).mockResolvedValueOnce([
      src("honeyports", {
        attribution: { name: "IP Radar curated", url: "https://example.invalid" },
        data_license: "unknown",
      }),
      src("no_license_field", {
        attribution: { name: "Some Source", url: "https://example.invalid/b" },
      }),
    ]);
    const { container } = renderPage();
    await expandGroup();
    openDetail("honeyports");
    openDetail("no_license_field");
    const rows = container.querySelectorAll('[data-detail="attribution"]');
    expect(rows).toHaveLength(2);
    expect(rows[0].textContent).toBe("IP Radar curated");
    expect(rows[1].textContent).toBe("Some Source");
  });

  it("zh-CN verbatim 数据来源 / 许可(要求署名) (#1079)", () => {
    expect(translate("zh-CN", "sources.detail.attribution")).toBe("数据来源");
    expect(translate("en", "sources.detail.attribution")).toBe("Data source");
    expect(translate("zh-CN", "sources.detail.attributionLicense")).toBe("许可：CC BY 4.0（要求署名）");
    expect(translate("en", "sources.detail.attributionLicense")).toBe("License: CC BY 4.0 (attribution required)");
  });

  it("#1458:BY-NC 许可文案(zh/en 两语种现文案,防被缺省 CC BY 文案顶掉)", () => {
    expect(translate("zh-CN", "sources.detail.attributionLicenseByNc"))
      .toBe("许可：CC BY-NC 4.0（要求署名；非商用，用于保护自家系统不算商用）");
    expect(translate("en", "sources.detail.attributionLicenseByNc"))
      .toBe("License: CC BY-NC 4.0 (attribution required; non-commercial — defending your own systems is not commercial use)");
  });
});

describe("SourcesPage manage behaviors (kept pins, new structure)", () => {
  it("renders Toggle switches and Update buttons (public variant deleted)", async () => {
    renderPage();
    await expandGroup();
    expect(await screen.findByRole("button", { name: /Update/i })).toBeInTheDocument();
    expect(screen.getByRole("switch")).toBeInTheDocument();
  });

  // #887 A1:点击目标 24px 地板(规范 §五 A4/D-16)。jsdom 量不了几何,
  // 钉类名:开关本体 h-6(≥24px),源名行按钮 min-h-6;变异核:回退
  // h-5 / 去 min-h-6 本用例红。
  it("hit targets meet the 24px floor: toggle h-6, row button min-h-6 (#887 A1)", async () => {
    renderPage();
    await expandGroup();
    const sw = await screen.findByRole("switch");
    expect(sw.className).toContain("h-6");
    expect(sw.className).not.toContain("h-5");
    const rowBtn = screen.getByRole("button", { name: /Toggle details for/i });
    expect(rowBtn.className).toContain("min-h-6");
  });

  it("Update button enqueues single-source task", async () => {
    renderPage();
    await expandGroup();
    const btn = await screen.findByRole("button", { name: /Update/i });
    fireEvent.click(btn);
    await waitFor(() => expect(enqueueSingle).toHaveBeenCalledWith("feodo"));
  });

  it("Toggle switch PATCHes the source and rolls back on failure", async () => {
    vi.mocked(setSourceEnabled).mockRejectedValueOnce(new Error("403"));
    renderPage();
    await expandGroup();
    const sw = await screen.findByRole("switch");
    expect(sw).toHaveAttribute("aria-checked", "true");
    fireEvent.click(sw);
    await waitFor(() => expect(setSourceEnabled).toHaveBeenCalledWith("feodo", false));
    await waitFor(() => expect(sw).toHaveAttribute("aria-checked", "true")); // rollback
  });

  it("Refresh all enqueues batch", async () => {
    renderPage();
    const btn = await screen.findByRole("button", { name: /Refresh all/i });
    // loading 期间按钮 disabled, click 被吞 — 等可用再点 (CI 慢机竞态)
    await waitFor(() => expect(btn).not.toBeDisabled());
    fireEvent.click(btn);
    await waitFor(() => expect(enqueueBatch).toHaveBeenCalled());
  });

  it("disables Refresh-all while a batch is running (batch prop)", async () => {
    const batch: BatchState = { id: "b1", state: "running", done: 0, total: 3 };
    renderPage({ batch });
    const btn = await screen.findByRole("button", { name: /Refreshing all/i });
    expect(btn).toBeDisabled();
  });

  it("debounce-refetches sources when a passed-down task reaches done", async () => {
    const { rerender } = renderWithI18n(
      <SourcesPage tasks={[]} batch={null} sub={null} onSubChange={() => {}} onUnauthorized={() => {}} />,
    );
    await screen.findByRole("button", { name: /threat intel/i });
    const initialCalls = vi.mocked(getSources).mock.calls.length;
    // doneCount 0 → 1(AdminPage 下传的任务完成)触发 500ms 去抖重拉
    rerender(<SourcesPage tasks={[TK({ state: "done" })]} batch={null} sub={null} onSubChange={() => {}} onUnauthorized={() => {}} />);
    await waitFor(
      () => expect(vi.mocked(getSources).mock.calls.length).toBeGreaterThan(initialCalls),
      { timeout: 2000 },
    );
  });

  it("shows progress from the latest task when a source has stale history", async () => {
    // Regression: tasks arrive oldest-first; the latest task per source must win.
    renderPage({
      tasks: [
        TK({ id: "t-old", state: "done" }),
        TK({ id: "t-new", state: "downloading" }),
      ],
    });
    await expandGroup();
    expect(await screen.findByRole("button", { name: /Downloading/i })).toBeInTheDocument();
  });

  it("treats a throttled task as busy: Update disabled and labeled Queued", async () => {
    renderPage({ tasks: [TK({ id: "t-th", state: "throttled" })] });
    await expandGroup();
    const btn = await screen.findByRole("button", { name: "Queued" });
    expect(btn).toBeDisabled();
  });

  it("shows the staged loading percentage (100/200 → 75%, not raw 50%)", async () => {
    renderPage({
      tasks: [TK({ id: "t-load", state: "loading", received: 100, total: 200 })],
    });
    await expandGroup();
    // #486:行上百分比唯一算法 = stagedFrac(同批量条):下载段占一半,
    // 载入段 0.5+0.5×比例 —— 100/200 → 0.75,不是裸比例的 50%。
    expect(await screen.findByRole("button", { name: /Loading… 75%/ })).toBeInTheDocument();
  });

  it("shows the staged downloading percentage (halfway → 25%, not raw 50%)", async () => {
    renderPage({
      tasks: [TK({ id: "t-dl", state: "downloading", received: 50, total: 100 })],
    });
    await expandGroup();
    // 下载段占一半:一半 ≠ 50%,而是 25%(与批量条同源同值)
    expect(await screen.findByRole("button", { name: /Downloading… 25%/ })).toBeInTheDocument();
  });

  it("rounds the staged percentage (download 1/3 → 17%, matching batch row/bar)", async () => {
    renderPage({
      tasks: [TK({ id: "t-dl3", state: "downloading", received: 1, total: 3 })],
    });
    await expandGroup();
    // #486 评审 S2:取整同批量面板逐行/批量条 Math.round(0.5×1/3×100=16.67→17),
    // 行上数字不比批量条差 1。
    expect(await screen.findByRole("button", { name: /Downloading… 17%/ })).toBeInTheDocument();
  });

  it("unknown-total downloading shows text only, no anchor percentage (S1)", async () => {
    renderPage({
      tasks: [TK({ id: "t-dl2", state: "downloading" })],
    });
    await expandGroup();
    // #486 评审 S1 裁:总数未知时段内锚点(0.25)是分段模型的占位数,
    // 不当百分比报给用户 —— 只出文字,与批量面板逐行的 --% 同口径。
    expect(await screen.findByRole("button", { name: "Downloading…" })).toBeInTheDocument();
  });

  it("clamps loading percentage at 100% when received exceeds total (250/200)", async () => {
    renderPage({
      tasks: [TK({ id: "t-load2", state: "loading", received: 250, total: 200 })],
    });
    await expandGroup();
    expect(await screen.findByRole("button", { name: /Loading… 100%/ })).toBeInTheDocument();
  });

  it("401 on load kicks to login via onUnauthorized (spec §9)", async () => {
    const err = Object.assign(new Error("Not authenticated"), { status: 401 });
    (getSources as unknown as Mock).mockRejectedValueOnce(err);
    const onUnauthorized = vi.fn();
    renderPage({ onUnauthorized });
    await waitFor(() => expect(onUnauthorized).toHaveBeenCalledTimes(1));
  });
});

describe("SourcesPage group labels (i18n)", () => {
  it("geo_asn group header renamed (R6): en on page, zh-CN verbatim in locale", async () => {
    vi.mocked(getSources).mockResolvedValueOnce([
      src("ipinfo_lite", { category: "geo_asn", fields: ["country_code"] }),
    ]);
    renderPage();
    expect(await screen.findByRole("button", { name: /Geo & ASN data/i })).toBeInTheDocument();
    expect(translate("zh-CN", "sources.cat.geo_asn")).toBe("地理 / ASN 数据");
  });

  it("zh-CN verbatim values for the new group/detail keys", () => {
    expect(translate("zh-CN", "sources.group.sourcesUnit")).toBe("源");
    expect(translate("zh-CN", "sources.group.anomalyUnit")).toBe("异常");
    expect(translate("zh-CN", "sources.detail.evalNone")).toBe("无评估报告");
    expect(translate("zh-CN", "sources.row.expandAria", { name: "feodo" })).toBe("展开 feodo 详情");
  });
});

// ── token 界面接线(T3;grill 裁决冻结:未配置出「填 token」琥珀入口,密码型
// 输入不回显既有值,成功即关;详情层「已配置 ····{tail4} · [清除]」;拉取失败
// 静默 → 全视为已配置入口全隐;OTX 一 key 双源同状态)──
describe("SourcesPage token wiring (T3)", () => {
  const tokenRow = (over: Partial<TokenStatus> = {}): TokenStatus => ({
    env_var: "ABUSEIPDB_API_KEY",
    sources: ["abuseipdb"],
    configured: false,
    tail4: null,
    ...over,
  });

  it("unconfigured token source shows the amber 'Set token' entry in the main row", async () => {
    vi.mocked(getSources).mockResolvedValueOnce([src("abuseipdb", { fields: ["is_malicious"] })]);
    vi.mocked(getAdminTokens).mockResolvedValueOnce([tokenRow()]);
    renderPage();
    await expandGroup();
    const btn = await screen.findByRole("button", { name: "Set token for abuseipdb" });
    expect(btn).toHaveClass("border-amber-400/40");
    expect(btn).toHaveTextContent("Set token");
  });

  it("configured token source hides the entry; detail layer shows 'Configured ····{tail4}' with Clear → DELETE", async () => {
    vi.mocked(getSources).mockResolvedValueOnce([src("abuseipdb", { fields: ["is_malicious"] })]);
    vi.mocked(getAdminTokens).mockResolvedValueOnce([tokenRow({ configured: true, tail4: "9f8e" })]);
    const { container } = renderPage();
    await expandGroup();
    await screen.findByText("abuseipdb");
    expect(screen.queryByRole("button", { name: "Set token for abuseipdb" })).toBeNull();
    openDetail("abuseipdb");
    expect(container.querySelector('[data-detail="token"]')!.textContent).toContain("····9f8e");
    expect(container.querySelector('[data-detail="token"]')!.textContent).toContain("Configured");
    fireEvent.click(screen.getByRole("button", { name: "Clear ABUSEIPDB_API_KEY" }));
    await waitFor(() => expect(clearAdminToken).toHaveBeenCalledWith("ABUSEIPDB_API_KEY"));
  });

  it("tokens fetch failure is silent: every entry hidden (all treated as configured)", async () => {
    vi.mocked(getSources).mockResolvedValueOnce([src("abuseipdb", { fields: ["is_malicious"] })]);
    vi.mocked(getAdminTokens).mockRejectedValueOnce(new Error("boom"));
    renderPage();
    await expandGroup();
    expect(await screen.findByText("abuseipdb")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /Set token/ })).toBeNull();
    expect(screen.queryByText(/Failed to/)).toBeNull(); // 静默:无错误横幅
  });

  it("save dialog: password input, empty on open (never echoes), PUT on submit, closes on success", async () => {
    vi.mocked(getSources).mockResolvedValueOnce([src("abuseipdb", { fields: ["is_malicious"] })]);
    vi.mocked(getAdminTokens).mockResolvedValueOnce([tokenRow()]);
    renderPage();
    await expandGroup();
    fireEvent.click(await screen.findByRole("button", { name: "Set token for abuseipdb" }));
    const input = screen.getByLabelText("Token value");
    expect(input).toHaveAttribute("type", "password");
    // 防站点密码管理器收录 token(评审 Minor)
    expect(input).toHaveAttribute("autoComplete", "new-password");
    expect(input).toHaveValue(""); // 硬约束:不回显既有值(API 也不出值)
    // Cancel 按钮在位(回归钉:cancel i18n 键缺失曾漏网,P1 修)
    expect(screen.getByRole("button", { name: "Cancel" })).toBeInTheDocument();
    fireEvent.change(input, { target: { value: "secret-key-9999" } });
    fireEvent.submit(input.closest("form")!);
    await waitFor(() =>
      expect(putAdminToken).toHaveBeenCalledWith("ABUSEIPDB_API_KEY", "secret-key-9999"),
    );
    await waitFor(() => expect(screen.queryByLabelText("Token value")).toBeNull());
    // 本地态已翻 configured:入口消失,详情层立即见尾 4 位
    expect(screen.queryByRole("button", { name: "Set token for abuseipdb" })).toBeNull();
    openDetail("abuseipdb");
    expect(screen.getByText(/····9999/)).toBeInTheDocument();
  });

  it("otx and otx_subscribed share OTX_API_KEY: both entries vanish after one save", async () => {
    vi.mocked(getSources).mockResolvedValueOnce([src("otx"), src("otx_subscribed")]);
    vi.mocked(getAdminTokens).mockResolvedValueOnce([
      { env_var: "OTX_API_KEY", sources: ["otx", "otx_subscribed"], configured: false, tail4: null },
    ]);
    renderPage();
    await expandGroup();
    expect(await screen.findByRole("button", { name: "Set token for otx" })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Set token for otx_subscribed" })).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Set token for otx" }));
    fireEvent.change(screen.getByLabelText("Token value"), { target: { value: "otxkey-1234" } });
    fireEvent.click(screen.getByRole("button", { name: "Save" }));
    await waitFor(() => expect(putAdminToken).toHaveBeenCalledWith("OTX_API_KEY", "otxkey-1234"));
    await waitFor(() => {
      expect(screen.queryByRole("button", { name: "Set token for otx" })).toBeNull();
      expect(screen.queryByRole("button", { name: "Set token for otx_subscribed" })).toBeNull();
    });
  });

  it("zh-CN verbatim token wording (grill-frozen 「填 token」)", () => {
    expect(translate("zh-CN", "sources.token.fill")).toBe("填 token");
    expect(translate("zh-CN", "sources.token.configured")).toBe("已配置");
    expect(translate("zh-CN", "sources.token.clear")).toBe("清除");
    expect(translate("zh-CN", "sources.token.cancel")).toBe("取消");
  });
});

// ── 证据索引三型条数与状态(#1002):带键源四态 + 普通源对照;按页面
// 可见文字与语义角色断言,不测内部实现。未知态绝不渲染猜测的 0 或 —。──
const keyInfo = (over: Partial<NonNullable<SourceInfo["keys"]>>): NonNullable<SourceInfo["keys"]> => ({
  status: "ok",
  epoch: 5,
  built_at: "2026-12-01T06:00:00Z",
  total: 130994,
  counts: { domain: 32632, url: 21140, hash: 0 },
  ...over,
});

describe("SourcesPage evidence index keys (#1002)", () => {
  it("ok state: no main-row badge; detail shows Evidence index / Epoch #5 / timeAgo with full UTC title / total / three exact counts (0 renders 0)", async () => {
    vi.mocked(getSources).mockResolvedValueOnce([
      src("urlhaus", { fields: ["url"], keys: keyInfo({}) }),
    ]);
    const { container } = renderPage();
    await expandGroup();
    await waitFor(() => expect(screen.getByText("urlhaus")).toBeInTheDocument());
    // 主行安静:无落后徽章
    expect(screen.queryByText("1 round behind")).toBeNull();
    openDetail("urlhaus");
    const kv = container.querySelector('[data-detail="keys"]')!;
    expect(screen.getByText("Evidence index")).toBeInTheDocument();
    expect(kv.textContent).toContain("Epoch #5");
    // 写入时间:相对时间 + title 完整 UTC 时间戳
    expect(kv.querySelector('span[title="2026-12-01T06:00:00Z"]')).not.toBeNull();
    expect(kv.textContent).toContain("130,994 total");
    // 三型精确数字:0 行清楚显示 0 而非 -
    expect(kv.textContent).toContain("Domain 32,632");
    expect(kv.textContent).toContain("URL 21,140");
    expect(kv.textContent).toContain("File hash 0");
  });

  it("lagging state: amber badge on main row without opening detail (with tooltip); detail repeats badge + epoch + time + counts", async () => {
    vi.mocked(getSources).mockResolvedValueOnce([
      src("threatfox", {
        keys: keyInfo({
          status: "lagging",
          counts: { domain: 32632, url: 21140, hash: 77222 },
        }),
      }),
    ]);
    const { container } = renderPage();
    await expandGroup();
    const badge = await screen.findByText("1 round behind");
    expect(badge).toHaveAttribute("data-keys-badge", "lagging");
    expect(badge).toHaveAttribute(
      "title",
      "Raw data updated since this evidence index was built",
    );
    // 主行徽章在详情层打开前就已存在(不用点开详情层)
    expect(container.querySelector('[data-detail="keys"]')).toBeNull();
    openDetail("threatfox");
    const badges = screen.getAllByText("1 round behind");
    expect(badges.length).toBeGreaterThanOrEqual(2);   // 主行 + 详情层各一枚
    const kv = container.querySelector('[data-detail="keys"]')!;
    expect(kv.textContent).toContain("Epoch #5");
    expect(kv.textContent).toContain("77,222");
    expect(kv.textContent).toContain("130,994 total");
  });

  it("not_built state: no badge; detail shows Not built with no Epoch or counts", async () => {
    vi.mocked(getSources).mockResolvedValueOnce([
      src("ransomware_live", {
        keys: keyInfo({
          status: "not_built",
          epoch: null, built_at: null, total: null, counts: null,
        }),
      }),
    ]);
    const { container } = renderPage();
    await expandGroup();
    await waitFor(() => expect(screen.getByText("ransomware_live")).toBeInTheDocument());
    expect(screen.queryByText("1 round behind")).toBeNull();
    openDetail("ransomware_live");
    const kv = container.querySelector('[data-detail="keys"]')!;
    expect(kv.textContent).toBe("Not built");
    expect(screen.getByText("Not built")).toBeInTheDocument();
    expect(kv.textContent).not.toContain("Epoch #");
    expect(kv.textContent).not.toContain("Domain");
    expect(kv.textContent).not.toContain("File hash");
  });

  it("unknown old epoch (counts null): detail shows Epoch #5 · Waiting for next refresh, never guessed numbers", async () => {
    vi.mocked(getSources).mockResolvedValueOnce([
      src("tweetfeed", {
        keys: keyInfo({
          status: "unknown",
          built_at: null, total: null, counts: null,
        }),
      }),
    ]);
    const { container } = renderPage();
    await expandGroup();
    expect(screen.queryByText("1 round behind")).toBeNull();
    openDetail("tweetfeed");
    const kv = container.querySelector('[data-detail="keys"]')!;
    // 精确钉住整段文本:未知就不猜——没有任何三型标题或数字
    expect(kv.textContent).toBe("Epoch #5 · Waiting for next refresh");
    expect(screen.getByText("Waiting for next refresh")).toBeInTheDocument();
    expect(kv.textContent).not.toContain("Domain");
    expect(kv.textContent).not.toContain("File hash");
    expect(kv.textContent).not.toContain("0");
  });

  it("unknown with counts (raw file gone): detail shows Status unknown + epoch + real counts, no lagging badge", async () => {
    vi.mocked(getSources).mockResolvedValueOnce([
      src("urlhaus", { keys: keyInfo({ status: "unknown" }) }),
    ]);
    const { container } = renderPage();
    await expandGroup();
    await waitFor(() => expect(screen.getByText("urlhaus")).toBeInTheDocument());
    expect(screen.queryByText("1 round behind")).toBeNull();   // 无签名可比 ≠ 落后
    openDetail("urlhaus");
    const kv = container.querySelector('[data-detail="keys"]')!;
    // 状态未知 + 真实三类条数并存(修批 P2-4 分支①:unknown 有 counts)
    expect(screen.getByText("Status unknown")).toBeInTheDocument();
    expect(kv.textContent).toContain("Epoch #5");
    expect(kv.textContent).toContain("Domain 32,632");
    expect(kv.textContent).toContain("File hash 0");
  });

  it("probe failed (unknown, no epoch, no counts): detail shows only Status unknown, not the refresh line", async () => {
    vi.mocked(getSources).mockResolvedValueOnce([
      src("tweetfeed", {
        keys: keyInfo({
          status: "unknown",
          epoch: null, built_at: null, total: null, counts: null,
        }),
      }),
    ]);
    const { container } = renderPage();
    await expandGroup();
    openDetail("tweetfeed");
    const kv = container.querySelector('[data-detail="keys"]')!;
    // 精确钉住整段文本:探测出意外不冒充「等它下一次刷新」(修批 P2-4 分支②)
    expect(kv.textContent).toBe("Status unknown");
    expect(kv.textContent).not.toContain("Epoch #");
    expect(kv.textContent).not.toContain("Waiting for next refresh");
    expect(kv.textContent).not.toContain("Domain");
  });

  it("toggle PATCH syncs the keys block: lagging badge appears without refetch (handleToggle applies updated.keys)", async () => {
    vi.mocked(getSources).mockResolvedValueOnce([
      src("threatfox", { keys: keyInfo({ status: "ok" }) }),
    ]);
    // PATCH 返回同构对象,keys 带新状态(修批 P2-4 分支③)
    vi.mocked(setSourceEnabled).mockResolvedValueOnce(
      src("threatfox", {
        enabled: false,
        keys: keyInfo({ status: "lagging", counts: { domain: 32632, url: 21140, hash: 77222 } }),
      }),
    );
    renderPage();
    await expandGroup();
    expect(screen.queryByText("1 round behind")).toBeNull();
    fireEvent.click(await screen.findByRole("switch"));
    await waitFor(() => expect(setSourceEnabled).toHaveBeenCalledWith("threatfox", false));
    // 徽章来自同步后的 keys,不等下一次 refetch
    expect(await screen.findByText("1 round behind")).toBeInTheDocument();
  });

  it("plain source without keys: no badge, no Evidence index row at all", async () => {
    vi.mocked(getSources).mockResolvedValueOnce([src("feodo")]);
    const { container } = renderPage();
    await expandGroup();
    await waitFor(() => expect(screen.getByText("feodo")).toBeInTheDocument());
    expect(screen.queryByText("1 round behind")).toBeNull();
    openDetail("feodo");
    expect(screen.queryByText("Evidence index")).toBeNull();
    expect(container.querySelector('[data-detail="keys"]')).toBeNull();
  });

  it("zh-CN verbatim wording for the evidence-index keys", () => {
    expect(translate("zh-CN", "sources.detail.keys")).toBe("证据索引");
    expect(translate("zh-CN", "sources.keys.lagging")).toBe("落后一轮");
    expect(translate("zh-CN", "sources.keys.notBuilt")).toBe("未建");
    expect(translate("zh-CN", "sources.keys.waitingRefresh")).toBe("等它下一次刷新");
    expect(translate("zh-CN", "sources.keys.typeDomain")).toBe("域名");
    expect(translate("zh-CN", "sources.keys.typeUrl")).toBe("URL");
    expect(translate("zh-CN", "sources.keys.typeHash")).toBe("文件哈希");
  });
});

// ── #1372:类型页签(D1–D7 / brief 2.1–2.3):成员、标签、主行数字、小字行、
// 展开态分记、空态、总开关。夹具三源:feodo = 纯 IP 源(无 key_types);
// adware_list = 域名+URL 行;phishsuite = URL+文件哈希行。
describe("SourcesPage type tabs (#1372)", () => {
  const keysOf = (counts: { domain: number; url: number; hash: number }) => ({
    status: "ok" as const,
    epoch: 5,
    built_at: "2026-12-01T06:00:00Z",
    total: counts.domain + counts.url + counts.hash,
    counts,
  });
  const feodo = () => src("feodo");
  const adware = (h: Partial<SourceHealth> = {}) =>
    src("adware_list", {
      key_types: ["domain", "url"],
      keys: keysOf({ domain: 32632, url: 21140, hash: 0 }),
    }, h);
  const phish = () =>
    src("phishsuite", {
      key_types: ["url", "hash"],
      keys: keysOf({ domain: 0, url: 5000, hash: 1200 }),
    }, { ip_rows: false }); // 纯 URL/哈希源 → 不进 IP 页签

  const subLink = (name: RegExp) => screen.getByRole("link", { name });

  it("IP tab lists IP-providing sources; type tabs filter by key_types declaration (D2/D3)", async () => {
    vi.mocked(getSources).mockResolvedValueOnce([feodo(), adware(), phish()]);
    renderPage({ sub: null });
    await expandGroup();
    expect(await screen.findByText("feodo")).toBeInTheDocument();
    expect(screen.getByText("adware_list")).toBeInTheDocument();
    expect(screen.queryByText("phishsuite")).toBeNull(); // 无 IP 行声明 → 不在 IP 页签
  });

  it("URL tab lists every source declaring url rows (D3: one source appears in every tab it has)", async () => {
    vi.mocked(getSources).mockResolvedValueOnce([feodo(), adware(), phish()]);
    renderPage({ sub: "url" });
    await expandGroup();
    expect(await screen.findByText("adware_list")).toBeInTheDocument();
    expect(screen.getByText("phishsuite")).toBeInTheDocument();
    expect(screen.queryByText("feodo")).toBeNull();
  });

  it("type tab labels carry source counts; IP tab carries none (D6, ruling Q1=A)", async () => {
    vi.mocked(getSources).mockResolvedValueOnce([feodo(), adware(), phish()]);
    renderPage({ sub: null });
    // 等源列表就绪(计数是 fetch 后重算的)
    await screen.findByRole("button", { name: /threat intel/i });
    expect(subLink(/^IP$/).textContent).toBe("IP"); // IP 页签无任何后缀
    expect(subLink(/URL/).textContent).toBe("URL2"); // url 页签 = adware+phish(P3-5 精确断言)
    expect(subLink(/Domain/).textContent).toBe("Domain1");
    expect(subLink(/File hash/).textContent).toBe("File hash1");
  });

  // P2-1:#1377 评审——/api/sources 首拉成功前页签不出计数(不用 0 冒充;
  // 挂起与失败都不出数字,与页头同一口径)。
  it("tab counts hidden until the first /api/sources fetch succeeds (P2-1: pending or failed shows no digits)", async () => {
    const noDigits = () => {
      for (const name of [/^IP$/, /URL/, /Domain/, /File hash/]) {
        expect(subLink(name).textContent).not.toMatch(/\d/);
      }
    };
    // 挂起:骨架屏期间页签在、计数不在
    vi.mocked(getSources).mockImplementationOnce(() => new Promise(() => {}));
    const { unmount } = renderPage({ sub: null });
    await screen.findByRole("link", { name: /^IP$/ });
    noDigits();
    unmount();
    // 失败:错误行出、计数仍不出(0 会一直挂着冒充空页签)
    vi.mocked(getSources).mockRejectedValueOnce(new Error("boom"));
    renderPage({ sub: null });
    expect(await screen.findByText("boom")).toBeInTheDocument(); // failWith 显 e.message
    noDigits();
  });

  it("anomaly suffix: amber for stale, red for error, hidden when 0 (D6/D-14)", async () => {
    const nav = () => screen.getByRole("navigation", { name: "Sources sub-pages" });
    // 琥珀档:stale 源计数(组头与兄弟页签也有同形计数,限定到 URL 链接内查;
    // 精确串只命中标记 span——链接整体文本带页签名+数字前缀,不相等)
    vi.mocked(getSources).mockResolvedValueOnce([adware({ is_stale: true }), phish()]);
    const { unmount } = renderPage({ sub: "url" });
    const amberMark = await within(subLink(/URL/)).findByText("· 1 anomalous");
    expect(amberMark).toHaveClass("text-amber-400");
    unmount();
    // 红档:error 源计数
    vi.mocked(getSources).mockResolvedValueOnce([src("errsrc", { key_types: ["url"] }, { error: "boom" })]);
    const redView = renderPage({ sub: "url" });
    const redMark = await within(subLink(/URL/)).findByText("· 1 anomalous");
    expect(redMark).toHaveClass("text-red-400");
    redView.unmount();
    // 0 异常:不带后缀
    vi.mocked(getSources).mockResolvedValueOnce([phish()]);
    renderPage({ sub: "hash" });
    await screen.findByRole("link", { name: /File hash/ });
    expect(within(nav()).queryByText(/anomalous/)).toBeNull();
  });

  it("closed mark shows on the type tab label even from the IP tab (D7, shared state)", async () => {
    vi.mocked(getKeyTypes).mockResolvedValueOnce({ enabled: { domain: true, url: false, hash: true } });
    vi.mocked(getSources).mockResolvedValueOnce([adware(), phish()]);
    renderPage({ sub: null });
    // 标记依赖 getKeyTypes 解析(异步),轮询等它;标记文本带「· 」前缀
    await waitFor(() => expect(subLink(/URL/).textContent).toContain("Off")); // P3-3:与横幅/开关名同词
    expect(within(screen.getByRole("navigation", { name: "Sources sub-pages" })).getByText("· Off")).toHaveClass("text-muted-foreground"); // 中性色(禁用≠告警)
    expect(subLink(/^IP$/).textContent).toBe("IP"); // IP 页签不带任何标记
  });

  it("key-types endpoint degraded/missing ({} shape): page still renders, switch hidden, error line (regression: writing {} as loaded state crashed the page reading enabled[type])", async () => {
    vi.mocked(getKeyTypes).mockResolvedValueOnce({} as never);
    vi.mocked(getSources).mockResolvedValueOnce([adware()]);
    renderPage({ sub: "url" });
    // 页面不崩:主列表照常渲染(行在),开关不渲染,错误行给下一步(B2)
    expect(await screen.findByText("Failed to load key-type switches. Refresh the page to try again.")).toBeInTheDocument();
    await expandGroup();
    expect(screen.getByText("adware_list")).toBeInTheDocument();
    expect(screen.queryByText("URL lookups")).toBeNull(); // 开关名不出现 = 开关未渲染
  });

  it("key-types partial shape (only {enabled: {url: false}}): treated as load failure; no tab gets the Off mark (three-key guard)", async () => {
    vi.mocked(getKeyTypes).mockResolvedValueOnce({ enabled: { url: false } } as never);
    vi.mocked(getSources).mockResolvedValueOnce([adware(), phish()]);
    renderPage({ sub: "url" });
    // 旧守卫只看 enabled 是对象:残缺回包会把域名 / 文件哈希当「已关闭」;
    // 三键全布尔才放行(#1377 复审 P3-4)
    expect(await screen.findByText("Failed to load key-type switches. Refresh the page to try again.")).toBeInTheDocument();
    expect(screen.queryByText(/· Off/)).toBeNull();
    expect(screen.queryByText(/URL lookups are off/)).toBeNull();
  });

  it("closed type tab shows neutral banner; rows stay listed and operable (D7)", async () => {
    vi.mocked(getKeyTypes).mockResolvedValueOnce({ enabled: { domain: true, url: false, hash: true } });
    vi.mocked(getSources).mockResolvedValueOnce([adware(), phish()]);
    renderPage({ sub: "url" });
    expect(await screen.findByText(/URL lookups are off: the whole site skips URL queries/)).toBeInTheDocument();
    await expandGroup();
    expect(screen.getByText("adware_list")).toBeInTheDocument();
    // 行内开关照常可操作(两行各一个;页头开关另有用例钉)
    const rowToggles = within(screen.getByRole("list")).getAllByRole("switch");
    expect(rowToggles.length).toBeGreaterThan(0);
    expect(rowToggles[0]).toBeEnabled();
  });

  it("main row number: type tab = keys.counts of that type, exact value in title (D5/G-04)", async () => {
    vi.mocked(getSources).mockResolvedValueOnce([adware(), phish()]);
    renderPage({ sub: "url" });
    await expandGroup();
    const cell = await screen.findByTitle("21,140");
    expect(cell.textContent).toBe("21K"); // formatCount(21140) 人话化
  });

  it("main row number: not_built / counts-null show status words, never 0 (G-04 无证据≠清白)", async () => {
    vi.mocked(getSources).mockResolvedValueOnce([
      src("nb", { key_types: ["url"], keys: { status: "not_built", epoch: null, built_at: null, total: null, counts: null } }),
      src("uk", { key_types: ["url"], keys: { status: "unknown", epoch: 1, built_at: null, total: null, counts: null } }),
    ]);
    renderPage({ sub: "url" });
    await expandGroup();
    expect(await screen.findByText("Not built")).toBeInTheDocument();
    expect(screen.getByText("Status unknown")).toBeInTheDocument();
    // 行内不用 0 冒充无数据(页签标签的 0 计数在导航内,不在列表里)
    expect(within(screen.getByRole("list")).queryByText(/^0$/)).toBeNull();
  });

  it("small type-row under source name lists other types with data; exact values in title (D5/G-04)", async () => {
    // 域名页签:adware 主数字是域名,小字行列 URL(hash 0 不入列)
    vi.mocked(getSources).mockResolvedValueOnce([adware()]);
    renderPage({ sub: "domain" });
    await expandGroup();
    expect(await screen.findByText("URL 21K")).toBeInTheDocument();
    expect(screen.getByTitle("URL 21,140")).toBeInTheDocument();
  });

  it("IP tab small type-row lists all three types with data (D5)", async () => {
    vi.mocked(getSources).mockResolvedValueOnce([adware()]);
    renderPage({ sub: null });
    await expandGroup();
    expect(await screen.findByText("Domain 33K · URL 21K")).toBeInTheDocument();
    expect(screen.getByTitle("Domain 32,632 · URL 21,140")).toBeInTheDocument();
  });

  it("source without keys renders no small type-row (IP tab byte-identical)", async () => {
    vi.mocked(getSources).mockResolvedValueOnce([feodo()]);
    renderPage({ sub: null });
    await expandGroup();
    expect(await screen.findByText("feodo")).toBeInTheDocument();
    expect(screen.queryByTitle(/Domain/)).toBeNull();
    expect(screen.queryByTitle(/URL/)).toBeNull();
  });

  it("expanded state recorded per tab under separate localStorage keys (brief 2.1)", async () => {
    const fixture = () => vi.mocked(getSources).mockResolvedValueOnce([feodo(), adware(), phish()]);
    fixture();
    const { unmount } = renderPage({ sub: null });
    await expandGroup();
    expect(await screen.findByText("feodo")).toBeInTheDocument();
    expect(localStorage.getItem("ipradar.sources.groups")).toBe(JSON.stringify({ threat: true }));
    unmount();
    // URL 页签:展开态分记,缺省收起
    fixture();
    const urlView = renderPage({ sub: "url" });
    const urlHeader = await screen.findByRole("button", { name: /threat intel/i });
    expect(screen.queryByText("adware_list")).toBeNull();
    fireEvent.click(urlHeader);
    expect(await screen.findByText("adware_list")).toBeInTheDocument();
    expect(localStorage.getItem("ipradar.sources.groups.url")).toBe(JSON.stringify({ threat: true }));
    urlView.unmount();
    // 回 IP 页签:原展开态保留(各页签各记各的)
    fixture();
    renderPage({ sub: null });
    expect(await screen.findByText("feodo")).toBeInTheDocument();
  });

  it("type tab empty state carries next step (G-06/B3, finalized ⑦)", async () => {
    vi.mocked(getSources).mockResolvedValueOnce([feodo()]);
    renderPage({ sub: "hash" });
    expect(await screen.findByText("No sources provide File hash rows yet")).toBeInTheDocument();
    expect(screen.getByText("Sources that provide these rows will appear here once added.")).toBeInTheDocument();
  });

  it("switch absent on IP tab; present with label + consequence after GET resolves (D4/B4)", async () => {
    vi.mocked(getSources).mockResolvedValueOnce([adware()]);
    const { unmount } = renderPage({ sub: null });
    expect(screen.queryByRole("switch")).toBeNull();
    unmount();
    vi.mocked(getSources).mockResolvedValueOnce([adware()]);
    renderPage({ sub: "url" });
    const sw = await screen.findByRole("switch");
    expect(sw).toBeEnabled();
    expect(sw).toHaveAttribute("aria-checked", "true");
    expect(screen.getByText("URL lookups")).toBeInTheDocument(); // 开关名(定稿②)
    expect(screen.getByText('When off, every URL lookup on the site returns "off"; data is kept.')).toBeInTheDocument(); // 后果行
  });

  it("switch toggle: optimistic update + PATCH {type, enabled}; success keeps server state (B2)", async () => {
    vi.mocked(setKeyTypeEnabled).mockResolvedValueOnce({ enabled: { domain: true, url: false, hash: true } });
    vi.mocked(getSources).mockResolvedValueOnce([adware()]);
    renderPage({ sub: "url" });
    const sw = await screen.findByRole("switch");
    fireEvent.click(sw);
    expect(sw).toHaveAttribute("aria-checked", "false"); // 乐观:立即生效,不加确认框(B4)
    await waitFor(() => expect(setKeyTypeEnabled).toHaveBeenCalledWith("url", false));
    expect(screen.queryByRole("alert")).toBeNull(); // 成功:无错误行
  });

  it("switch PATCH failure: rolls back and shows error line with envelope message in title (B2)", async () => {
    vi.mocked(setKeyTypeEnabled).mockRejectedValueOnce(new Error("boom"));
    vi.mocked(getSources).mockResolvedValueOnce([adware()]);
    renderPage({ sub: "url" });
    const sw = await screen.findByRole("switch");
    fireEvent.click(sw);
    expect(sw).toHaveAttribute("aria-checked", "false");
    await waitFor(() => expect(screen.getByRole("alert")).toBeInTheDocument());
    expect(sw).toHaveAttribute("aria-checked", "true"); // 回滚
    const alert = screen.getByRole("alert");
    expect(alert.textContent).toBe("Failed to save the switch; the change was reverted. Please try again.");
    expect(alert).toHaveAttribute("title", "boom"); // 信封原文进 title
  });

  it("switch GET failure: switch stays hidden, error line points to next step (B2)", async () => {
    vi.mocked(getKeyTypes).mockRejectedValueOnce(new Error("boom"));
    vi.mocked(getSources).mockResolvedValueOnce([adware()]);
    renderPage({ sub: "url" });
    await screen.findByRole("button", { name: /threat intel/i });
    expect(screen.queryByRole("switch")).toBeNull(); // 加载完成前/失败不渲染开关
    const alert = screen.getByRole("alert");
    expect(alert.textContent).toBe("Failed to load key-type switches. Refresh the page to try again.");
    expect(alert).toHaveAttribute("title", "boom");
  });

  it("zh-CN verbatim values for the new sub-tab/switch/empty keys (finalized ①②⑦)", () => {
    expect(translate("zh-CN", "sources.sub.ip")).toBe("IP 源");
    expect(translate("zh-CN", "sources.sub.domain")).toBe("域名");
    expect(translate("zh-CN", "sources.sub.url")).toBe("URL");
    expect(translate("zh-CN", "sources.sub.hash")).toBe("文件哈希");
    expect(translate("zh-CN", "sources.keyType.switchName", { type: "域名" })).toBe("域名查询");
    expect(translate("zh-CN", "sources.empty", { type: "URL" })).toBe("暂无带URL行的源");
    expect(translate("zh-CN", "sources.emptyHint")).toBe("带这类行的源接入后会出现在这里");
  });
});

// 视觉门断言(brief 2.7):按条目编号命名,放对应组件的现有测试文件。
describe("视觉门 D-16:页头类型开关新控件 ≥28px(#1372)", () => {
  it("switch renders at h-7 (28px) click target", async () => {
    vi.mocked(getSources).mockResolvedValueOnce([
      src("adware_list", { key_types: ["url"], keys: { status: "ok", epoch: 1, built_at: null, total: 1, counts: { domain: 0, url: 1, hash: 0 } } }),
    ]);
    renderPage({ sub: "url" });
    const sw = await screen.findByRole("switch");
    expect(sw).toHaveClass("h-7");
    expect(sw).toHaveClass("w-12");
  });
});

// #1622:数据许可行读 /api/sources 透出的 data_license 字段(此前是
// _sources 死元数据);unknown ≠ 清白 → 出「待核对」文案,不出原始值。
describe("SourcesPage detail layer data-license row (#1622)", () => {
  it("renders declared license value; unknown renders pending-verification copy", async () => {
    vi.mocked(getSources).mockResolvedValueOnce([
      src("feodo", { data_license: "CC-BY-4.0" }),
      src("ciarm", { data_license: "unknown" }),
    ]);
    const { container } = renderPage();
    await expandGroup();
    openDetail("feodo");
    openDetail("ciarm");
    const cells = Array.from(container.querySelectorAll('[data-detail="data-license"]'));
    // 详情面板按组序渲染,不按 openDetail 调用序 → 按集合断言
    expect(cells.map((c) => c.textContent).sort()).toEqual([
      "CC-BY-4.0",
      "pending verification (no license on record)",
    ]);
  });
});

// #1747 评审 P1-2:许可停用·代码钉死源在详情层显示停用原因(此前开关
// 拨开会被服务端盖回且无提示);其余源(无 disabled_reason 键)零变化。
describe("SourcesPage detail layer disabled-reason row (#1747)", () => {
  it("license-disabled source renders the reason row; plain source does not", async () => {
    vi.mocked(getSources).mockResolvedValueOnce([
      src("greensnow", { enabled: false, disabled_reason: "license" }),
      src("feodo", { enabled: false }),
    ]);
    const { container } = renderPage();
    await expandGroup();
    openDetail("greensnow");
    openDetail("feodo");
    expect(screen.getByText("Disabled reason")).toBeInTheDocument();
    const reasons = Array.from(container.querySelectorAll('[data-detail="disabled-reason"]'));
    expect(reasons.length).toBe(1);
    expect(reasons[0].textContent).toBe(translate("en", "sources.detail.disabledReason.license"));
    // 双语落点防漂(check_copy_sync sources-disabled-reason-* 同步)
    expect(translate("en", "sources.detail.disabledReason")).toBe("Disabled reason");
    expect(translate("en", "sources.detail.disabledReason.license"))
      .toBe("Disabled for a license conflict (code-pinned, owner ruled 2026-12-21)");
    expect(translate("zh-CN", "sources.detail.disabledReason")).toBe("停用原因");
    expect(translate("zh-CN", "sources.detail.disabledReason.license"))
      .toBe("许可冲突停用(代码钉死,2026-12-21 所有者裁)");
  });
});

// ── #1797 T4b:重新扫描按钮、结果面板与数据目录源移除 ──

const rescan = (over: Partial<RescanResult> = {}): RescanResult => ({
  applied: true,
  changed: [],
  not_applied_reason: null,
  files: [],
  pool: { attempted: false, rebuilt: true, mode: "shared", reason: null },
  ...over,
});

const file = (over: Partial<RescanResult["files"][number]>): RescanResult["files"][number] => ({
  file: "sources.d/x.yaml", kind: "yaml", name: "x", status: "added", line: null, reason: null,
  ...over,
});

const errWithStatus = (status: number, message: string): Error =>
  Object.assign(new Error(message), { status });

const deferred = <T,>() => {
  let resolve!: (v: T) => void;
  const promise = new Promise<T>((r) => { resolve = r; });
  return { promise, resolve };
};

const renderWithDataSource = async () => {
  const dataSrc = src("datadir_one", { declared_in: "data", declaration_path: "sources.d/one.yaml" });
  (getSources as Mock).mockResolvedValue([dataSrc, src("feodo")]);
  renderPage();
  await expandGroup();
  return dataSrc;
};

describe("SourcesPage rescan (T4b)", () => {
  it("header has a Rescan button; while the request is in flight it is disabled and shows the scanning label", async () => {
    const d = deferred<RescanResult>();
    (rescanSources as Mock).mockReturnValue(d.promise);
    renderPage();
    const btn = await screen.findByRole("button", { name: "Rescan" });
    fireEvent.click(btn);
    expect(await screen.findByRole("button", { name: "Scanning…" })).toBeDisabled();
    expect(rescanSources).toHaveBeenCalledTimes(1);
    d.resolve(rescan());
    await waitFor(() => expect(screen.getByRole("button", { name: "Rescan" })).toBeEnabled());
  });

  it("clicking Rescan calls rescanSources once, lists each returned file with its status and reason, and refetches the source list", async () => {
    (rescanSources as Mock).mockResolvedValue(rescan({
      changed: ["fresh_one"],
      files: [
        file({ file: "sources.d/fresh_one.yaml", name: "fresh_one", status: "added" }),
        file({ file: "sources.d/broken.yaml", status: "error", reason: "invalid field: bogus" }),
      ],
    }));
    renderPage();
    const btn = await screen.findByRole("button", { name: "Rescan" });
    const callsBefore = (getSources as Mock).mock.calls.length;
    const rescanCallsBefore = (rescanSources as Mock).mock.calls.length;
    fireEvent.click(btn);
    expect(await screen.findByText("fresh_one.yaml")).toBeInTheDocument();
    expect(screen.getByText(/invalid field: bogus/)).toBeInTheDocument();
    expect(getSources as Mock).toHaveBeenCalledTimes(callsBefore + 1);
    expect(rescanSources).toHaveBeenCalledTimes(rescanCallsBefore + 1);
    // 变更的源名单带标签,不是一串光秃秃的源名(评审 P2-5)
    expect(screen.getByText(/Changed sources: fresh_one/)).toBeInTheDocument();
  });

  it("when applied is false with a not_applied_reason, the panel header shows the backend reason verbatim", async () => {
    (rescanSources as Mock).mockResolvedValue(rescan({
      applied: false, not_applied_reason: "cross-file check failed on lineage",
    }));
    renderPage();
    fireEvent.click(await screen.findByRole("button", { name: "Rescan" }));
    expect(await screen.findByText(/This scan did not take effect: cross-file check failed on lineage/)).toBeInTheDocument();
  });

  it("an empty data dir shows the empty-directory line instead of a blank panel (review P1-3)", async () => {
    (rescanSources as Mock).mockResolvedValue(rescan({ files: [] }));
    renderPage();
    fireEvent.click(await screen.findByRole("button", { name: "Rescan" }));
    expect(await screen.findByText(translate("en", "sources.rescan.empty"))).toBeInTheDocument();
  });

  it("a failed pool swap shows the poolFailed label plus the backend reason (review P2-2)", async () => {
    (rescanSources as Mock).mockResolvedValue(rescan({
      files: [file({ file: "sources.d/a.yaml" })],
      pool: { attempted: true, rebuilt: false, mode: "key", reason: "pool workers busy" },
    }));
    renderPage();
    fireEvent.click(await screen.findByRole("button", { name: "Rescan" }));
    expect(await screen.findByText(/pool workers busy/)).toBeInTheDocument();
    expect(screen.getByText(/pool was not swapped for the new one.*pool workers busy/)).toBeInTheDocument();
  });

  it("renders all seven statuses with their copy; a skipped .py row shows the backend reason", async () => {
    (rescanSources as Mock).mockResolvedValue(rescan({
      files: [
        file({ file: "sources.d/a.yaml", status: "added" }),
        file({ file: "sources.d/b.yaml", status: "updated" }),
        file({ file: "sources.d/c.yaml", status: "unchanged" }),
        file({ file: "sources.d/d.yaml", status: "error" }),
        file({ file: "sources.d/e.yaml", status: "removed" }),
        file({ file: "sources.d/f.yaml", status: "superseded" }),
        file({ file: "sources.d/g.py", kind: "py", name: null, status: "skipped", reason: "switch off" }),
      ],
    }));
    renderPage();
    fireEvent.click(await screen.findByRole("button", { name: "Rescan" }));
    await screen.findByText("a.yaml");
    expect(screen.getByText("Added")).toBeInTheDocument();
    expect(screen.getByText("Updated")).toBeInTheDocument();
    expect(screen.getByText("Unchanged")).toBeInTheDocument();
    expect(screen.getByText("Error, not applied")).toBeInTheDocument();
    expect(screen.getByText("Removed")).toBeInTheDocument();
    expect(screen.getByText("Superseded by a same-name source")).toBeInTheDocument();
    expect(screen.getByText("Skipped")).toBeInTheDocument();
    // skipped 的 .py 行:后端 reason 原样显示,前端不另写一套
    expect(screen.getByText(/switch off/)).toBeInTheDocument();
    // 文件只显示最后一段,不露服务器完整路径
    expect(screen.queryByText(/sources\.d\/a\.yaml/)).toBeNull();
  });

  it("a 401 from rescanSources calls onUnauthorized; a 403 shows the backend envelope message verbatim (failWith displays e.message)", async () => {
    const onUnauthorized = vi.fn();
    (rescanSources as Mock).mockRejectedValue(errWithStatus(401, "unauthorized"));
    renderPage({ onUnauthorized });
    fireEvent.click(await screen.findByRole("button", { name: "Rescan" }));
    await waitFor(() => expect(onUnauthorized).toHaveBeenCalled());

    (rescanSources as Mock).mockRejectedValue(errWithStatus(403, "forbidden"));
    fireEvent.click(await screen.findByRole("button", { name: "Rescan" }));
    // failWith 照现有行为显后端信封 message 原文
    expect(await screen.findByText("forbidden")).toBeInTheDocument();
  });

  it("only data-declared rows have a Remove button; repo sources do not", async () => {
    await renderWithDataSource();
    expect(await screen.findByRole("button", { name: "Remove" })).toBeInTheDocument();
    expect(screen.getAllByRole("button", { name: "Remove" })).toHaveLength(1);
    expect(screen.getByText("feodo")).toBeInTheDocument();
  });

  it("Remove is two-step: first click only swaps the label, no request; Cancel restores; Confirm calls removeSource once and refetches the list", async () => {
    (removeSource as Mock).mockResolvedValue(rescan({
      files: [file({ file: "sources.d/one.yaml", status: "removed" })],
    }));
    await renderWithDataSource();
    fireEvent.click(await screen.findByRole("button", { name: "Remove" }));
    expect(removeSource).not.toHaveBeenCalled();
    expect(screen.getByRole("button", { name: "Confirm removal" })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Cancel" })).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Cancel" }));
    expect(await screen.findByRole("button", { name: "Remove" })).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Confirm removal" })).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "Remove" }));
    const callsBefore = (getSources as Mock).mock.calls.length;
    fireEvent.click(screen.getByRole("button", { name: "Confirm removal" }));
    expect(await screen.findByText("one.yaml")).toBeInTheDocument();
    expect(removeSource).toHaveBeenCalledTimes(1);
    expect(removeSource).toHaveBeenCalledWith("datadir_one");
    expect(getSources as Mock).toHaveBeenCalledTimes(callsBefore + 1);
  });

  it("#1799: after a removal succeeds ResidueSection refetches and the still-on-disk hint shows", async () => {
    (removeSource as Mock).mockResolvedValue(rescan({
      files: [file({ file: "sources.d/one.yaml", status: "removed" })],
    }));
    vi.mocked(getResidue).mockResolvedValue({
      enabled: true,
      residue: [{
        name: "datadir_one.csv",
        entries: [{ path: "datadir_one.csv.lmdb.ptr", kind: "file", bytes: 8 }],
        total_bytes: 8,
      }],
    });
    await renderWithDataSource();
    await screen.findByRole("button", { name: "Purge" });
    const callsBefore = (getResidue as Mock).mock.calls.length;
    fireEvent.click(await screen.findByRole("button", { name: "Remove" }));
    fireEvent.click(await screen.findByRole("button", { name: "Confirm removal" }));
    await waitFor(() => expect(getResidue as Mock).toHaveBeenCalledTimes(callsBefore + 1));
    expect(await screen.findByText(/Data for datadir_one is still on disk/)).toBeInTheDocument();
  });

  it("a 409 from removeSource shows the envelope message and the detail reason separately, then restores the button (review P1-1)", async () => {
    // message 与 detail 是两个不同的字符串(message 只说文件已放回,原因在 detail)
    (removeSource as Mock).mockRejectedValue(Object.assign(
      new Error("removal of one rejected; declaration file restored"),
      { status: 409, code: "source_not_removable", detail: "still referenced by other.yaml" },
    ));
    await renderWithDataSource();
    fireEvent.click(await screen.findByRole("button", { name: "Remove" }));
    fireEvent.click(screen.getByRole("button", { name: "Confirm removal" }));
    expect(await screen.findByText(/removal of one rejected; declaration file restored/)).toBeInTheDocument();
    expect(screen.getByText(/still referenced by other\.yaml/)).toBeInTheDocument();
    expect(await screen.findByRole("button", { name: "Remove" })).toBeInTheDocument();
  });

  it("while a removal is in flight the confirm area stays with both buttons disabled, Rescan/Update are disabled, and removeSource is called once (review P1-2)", async () => {
    const d = deferred<RescanResult>();
    (removeSource as Mock).mockReturnValue(d.promise);
    await renderWithDataSource();
    fireEvent.click(await screen.findByRole("button", { name: "Remove" }));
    const callsBefore = (removeSource as Mock).mock.calls.length;
    fireEvent.click(screen.getByRole("button", { name: "Confirm removal" }));
    expect(removeSource).toHaveBeenCalledTimes(callsBefore + 1);
    expect(screen.getByRole("button", { name: "Confirm removal" })).toBeDisabled();
    expect(screen.getByRole("button", { name: "Cancel" })).toBeDisabled();
    expect(screen.getByRole("button", { name: "Rescan" })).toBeDisabled();
    const rowLi = screen.getByRole("button", { name: "Confirm removal" }).closest("li")!;
    expect(within(rowLi).getByRole("button", { name: "Update" })).toBeDisabled();
    expect(screen.getByRole("switch", { name: "Toggle datadir_one" })).toBeDisabled();
    d.resolve(rescan({ files: [file({ file: "sources.d/one.yaml", status: "removed" })] }));
    await screen.findByText("one.yaml");
    expect(await screen.findByRole("button", { name: "Rescan" })).toBeEnabled();
  });

  it("during an in-flight removal a second confirm click does not re-call removeSource and Refresh all is disabled (review P2-a)", async () => {
    const d = deferred<RescanResult>();
    (removeSource as Mock).mockReturnValue(d.promise);
    await renderWithDataSource();
    fireEvent.click(await screen.findByRole("button", { name: "Remove" }));
    const callsBefore = (removeSource as Mock).mock.calls.length;
    fireEvent.click(screen.getByRole("button", { name: "Confirm removal" }));
    expect(removeSource).toHaveBeenCalledTimes(callsBefore + 1);
    fireEvent.click(screen.getByRole("button", { name: "Confirm removal" }));
    expect(removeSource).toHaveBeenCalledTimes(callsBefore + 1);
    expect(screen.getByRole("button", { name: /Refresh all/i })).toBeDisabled();
    d.resolve(rescan({ files: [file({ file: "sources.d/one.yaml", status: "removed" })] }));
    await screen.findByText("one.yaml");
  });

  it("while a rescan is in flight the remove entry is disabled and a pending confirm cannot fire (review P2-b/P2-c)", async () => {
    const d = deferred<RescanResult>();
    (rescanSources as Mock).mockReturnValue(d.promise);
    await renderWithDataSource();
    fireEvent.click(await screen.findByRole("button", { name: "Remove" }));
    fireEvent.click(await screen.findByRole("button", { name: "Rescan" }));
    const callsBefore = (removeSource as Mock).mock.calls.length;
    const confirm = screen.getByRole("button", { name: "Confirm removal" });
    expect(confirm).toBeDisabled();
    fireEvent.click(confirm);
    expect(removeSource).toHaveBeenCalledTimes(callsBefore);
    d.resolve(rescan());
    await waitFor(() => expect(screen.getByRole("button", { name: "Rescan" })).toBeEnabled());
  });

  it("the panel is replaced (not stacked) by the next rescan", async () => {
    (rescanSources as Mock).mockResolvedValueOnce(rescan({ files: [file({ file: "sources.d/a.yaml" })] }));
    (rescanSources as Mock).mockResolvedValueOnce(rescan({ files: [file({ file: "sources.d/b.yaml" })] }));
    renderPage();
    const btn = await screen.findByRole("button", { name: "Rescan" });
    fireEvent.click(btn);
    await screen.findByText("a.yaml");
    fireEvent.click(btn);
    await screen.findByText("b.yaml");
    expect(screen.queryByText("a.yaml")).toBeNull();
  });

  it("pins the rescan/remove strings in both locales (copy-sync roster)", () => {
    expect(translate("zh-CN", "sources.rescan")).toBe("重新扫描");
    expect(translate("en", "sources.rescan")).toBe("Rescan");
    expect(translate("zh-CN", "sources.remove")).toBe("移除");
    expect(translate("en", "sources.remove")).toBe("Remove");
    expect(translate("zh-CN", "sources.removeConfirm")).toBe("确认移除");
    expect(translate("en", "sources.removeConfirm")).toBe("Confirm removal");
    expect(translate("zh-CN", "sources.removeCancel")).toBe("取消");
    expect(translate("en", "sources.removeCancel")).toBe("Cancel");
    expect(translate("zh-CN", "sources.rescan.empty")).toBe("没有扫到任何源文件（数据目录为空）");
    expect(translate("en", "sources.rescan.empty")).toBe("No source files were found (the data directory is empty)");
    expect(translate("zh-CN", "sources.rescan.changed")).toBe("变更的源：");
    expect(translate("en", "sources.rescan.changed")).toBe("Changed sources: ");
  });
});

// ── #1999:留档状态点(行首状态点右边的琥珀色第二个点)────────────

describe("retention lag mark (#1999)", () => {
  it.each([
    ["behind", { state: "behind", archived_epoch: 11, keys_epoch: 12, age_s: 8640 } as RetentionLag,
      "Retention behind: key store epoch 12, archived epoch 11, 2.4 h behind"],
    ["interrupted", { state: "interrupted", archived_epoch: 2, keys_epoch: 2, age_s: null } as RetentionLag,
      "Retention archive interrupted: the last archive round did not finish"],
    ["long_running", { state: "long_running", archived_epoch: 2, keys_epoch: 2, age_s: 9000 } as RetentionLag,
      "Retention archive running too long: this round has been running for 2.5 h"],
  ])("renders amber dot with title for %s", async (state, lag, title) => {
    vi.mocked(getSources).mockResolvedValueOnce([
      src("lag_src", { retention_lag: lag }),
    ]);
    const { container } = renderPage();
    await expandGroup();
    const dot = container.querySelector(`[data-retention-lag="${state}"]`);
    expect(dot).not.toBeNull();
    expect(dot).toHaveClass("bg-amber-400");
    expect(dot!.getAttribute("title")).toBe(title);
  });

  it("renders an orange dot for anomaly with zh/en title (#1999 R1, fifth visible state)", async () => {
    vi.mocked(getSources).mockResolvedValueOnce([
      src("anomaly_src", { retention_lag: { state: "anomaly", archived_epoch: 3, keys_epoch: 2, age_s: 300 } as RetentionLag }),
    ]);
    const { container } = renderPage();
    await expandGroup();
    const dot = container.querySelector('[data-retention-lag="anomaly"]');
    expect(dot).not.toBeNull();
    // 与 behind 的琥珀(bg-amber-400)错开:anomaly 用橙(bg-orange-400)
    expect(dot).toHaveClass("bg-orange-400");
    expect(dot!.getAttribute("title")).toBe(
      "Retention epoch anomaly: the archived epoch is newer than the key store epoch — usually the archive was just committed and the key store has not caught up yet",
    );
  });

  it("renders no dot for ok / null / missing retention_lag", async () => {
    vi.mocked(getSources).mockResolvedValueOnce([
      src("ok_src", { retention_lag: { state: "ok", archived_epoch: 2, keys_epoch: 2, age_s: 5 } }),
      src("null_src", { retention_lag: null }),
      src("absent_src"),
    ]);
    const { container } = renderPage();
    await expandGroup();
    expect(container.querySelector("[data-retention-lag]")).toBeNull();
  });

  it("keeps the original status dot; both dots share the same parent cell", async () => {
    vi.mocked(getSources).mockResolvedValueOnce([
      src("stale_src", {
        health: { name: "stale_src", loaded: true, record_count: 1, covered_ips: 1, last_updated: null, is_stale: true, error: null } as Partial<SourceHealth> as SourceHealth,
        retention_lag: { state: "behind", archived_epoch: 1, keys_epoch: 2, age_s: 7200 },
      }),
    ]);
    const { container } = renderPage();
    await expandGroup();
    const statusDot = container.querySelector('[data-status="stale"]');
    const lagDot = container.querySelector('[data-retention-lag="behind"]');
    expect(statusDot).not.toBeNull();
    expect(lagDot).not.toBeNull();
    expect(lagDot!.parentElement).toBe(statusDot!.parentElement);
    expect(lagDot).toHaveClass("bg-amber-400");
  });

  it("pins the zh/en copy of all three retention titles verbatim", async () => {
    const { readFileSync } = await import("node:fs");
    const { join } = await import("node:path");
    const load = (f: string): Record<string, string> =>
      JSON.parse(readFileSync(join(process.cwd(), "src/i18n/locales", f), "utf8"));
    const zhCN = load("zh-CN.json");
    const en = load("en.json");
    expect(zhCN["sources.retention.behind"]).toBe("留档落后：键库纪元 {keys}，留档纪元 {archived}，已落后 {hours} 小时");
    expect(en["sources.retention.behind"]).toBe("Retention behind: key store epoch {keys}, archived epoch {archived}, {hours} h behind");
    expect(zhCN["sources.retention.interrupted"]).toBe("留档归档中断：上一轮归档没有跑完");
    expect(en["sources.retention.interrupted"]).toBe("Retention archive interrupted: the last archive round did not finish");
    expect(zhCN["sources.retention.longRunning"]).toBe("留档归档进行过久：这一轮已进行 {hours} 小时");
    expect(en["sources.retention.longRunning"]).toBe("Retention archive running too long: this round has been running for {hours} h");
    expect(zhCN["sources.retention.anomaly"]).toBe("留档纪元异常：留档纪元比键库纪元新，通常是归档刚提交、键库还没跟上");
    expect(en["sources.retention.anomaly"]).toBe("Retention epoch anomaly: the archived epoch is newer than the key store epoch — usually the archive was just committed and the key store has not caught up yet");
  });
});
