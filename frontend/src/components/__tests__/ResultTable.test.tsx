import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { screen, fireEvent, within, waitFor, act } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { renderWithI18n } from "../../test/i18nTestUtils";
import { ensureOpenCC } from "../../i18n/opencc";
import { ResultTable } from "../ResultTable";
import { resetLookupKeyCache } from "../lookupKeyCache";
import { resetRelatedCache } from "../relatedCache";
import * as translateModule from "../../i18n/translate";
import * as threatDisplayModule from "../threatDisplay";
import type { ClassificationAssessment, LookupKeyResponse, LookupResult, ObservableResult, RelatedLookupResponse, RelatedObjectRef } from "../../api";

const mf = <T,>(value: T, confidence = 95) => ({
  value, confidence, algorithm: "cascade" as const,
  sources: [{ source: "geo", value, reliability: 0.9, authoritative: true }],
});

// #854 评审修批 S-6:ScoreLegend 展开态写 localStorage,不清会让后面的 describe
// 都在「图例已展开」状态下渲染(今天不红,防将来顺序耦合)。
afterEach(() => localStorage.clear());

const reserved: LookupResult = {
  ip: "10.0.0.1",
  country: mf("N/A", 0), city: mf("N/A", 0), asn: mf(0, 0), as_name: mf("N/A", 0),
  ip_range: mf("N/A", 0), is_isp: false, classifications: {},
  is_reserved: true,
};

describe("ResultTable reserved rows", () => {
  it("renders 保留地址 verdict for a reserved IP", () => {
    renderWithI18n(<ResultTable results={[reserved]} />);
    expect(screen.getAllByText("Reserved").length).toBeGreaterThanOrEqual(1);
  });
});

const lowConf: LookupResult = {
  ip: "203.0.113.5", country: mf("US", 50), city: mf("Mountain View", 50), asn: mf(64500, 50),
  as_name: mf("Example", 50), ip_range: mf("203.0.113.0/24", 50),
  is_isp: false, classifications: {},
};

describe("Expand low-confidence rows toggle", () => {
  it("expands on first click, collapses on second", async () => {
    renderWithI18n(<ResultTable results={[lowConf]} />);
    // collapsed initially – detail panel not shown
    expect(screen.queryByText("Threat details")).not.toBeInTheDocument();

    const expand = screen.getByRole("button", { name: /expand low-confidence rows/i });
    fireEvent.click(expand);
    expect(await screen.findByText("Threat details")).toBeInTheDocument();

    // button flipped to Collapse; clicking it collapses
    const collapse = screen.getByRole("button", { name: /collapse low-confidence rows/i });
    fireEvent.click(collapse);
    expect(screen.getByRole("button", { name: /expand low-confidence rows/i })).toBeInTheDocument();
  });
});

describe("ResultTable city column", () => {
  it("shows city value directly in the table without expanding", () => {
    renderWithI18n(<ResultTable results={[lowConf]} />);
    expect(screen.getByRole("columnheader", { name: "City" })).toBeInTheDocument();
    expect(screen.getByText("Mountain View")).toBeInTheDocument();
    // still collapsed — city visible without the detail panel
    expect(screen.queryByText("Threat details")).not.toBeInTheDocument();
  });

  it("renders '-' for a row without city data", () => {
    const noCity: LookupResult = {
      ip: "198.51.100.7", country: mf("DE"), city: mf("N/A", 0), asn: mf(3320, 90),
      as_name: mf("DTAG", 90), ip_range: mf("198.51.100.0/24", 90),
      is_isp: false, classifications: {},
    };
    renderWithI18n(<ResultTable results={[noCity]} />);
    const row = screen.getByText("198.51.100.7").closest("tr")!;
    expect(within(row).getAllByText("-").length).toBeGreaterThanOrEqual(1);
    expect(within(row).queryByText("N/A")).not.toBeInTheDocument();
  });
});

describe("ResultTable service badge", () => {
  // 折并(2026-10-11 五裁,同 IpDetailPanel):正文只显角色词,证人逐行进 title
  it("folds same-role statements into one chip, witnesses in the title", () => {
    const dns: LookupResult = {
      ip: "8.8.8.8",
      country: mf("US"), city: mf("Mountain View"), asn: mf(15169), as_name: mf("Google"),
      ip_range: mf("8.8.8.0/24"), is_isp: true, classifications: {},
      attributes: { service: [
        { source: "dns_public", value: "dns", native_type: "google" },
        { source: "infra_services", value: "dns", native_type: "Google Public DNS" },
        { source: "cloud_ranges", value: "cloud", native_type: "Google" },
      ] },
    };
    renderWithI18n(<ResultTable results={[dns]} />);
    const tds = screen.getByText("8.8.8.8").closest("tr")!.querySelectorAll("td");
    // #821:dns 两证人厂商不一致 → 只显角色词(i18n);cloud 一致 → 显示名
    expect(within(tds[6]).getAllByText("DNS")).toHaveLength(1);
    expect(within(tds[6]).getByText("Google Cloud")).toBeInTheDocument();
    // #868:正文分两段(AssetStrip 身份牌),title 挪在牌外框,按 title 找牌再验证人
    const dnsBadge = within(tds[6]).getByTitle(/dns_public · google/);
    expect(dnsBadge.getAttribute("title")).toContain("infra_services · Google Public DNS");
  });

  it("keeps the cdn-notice title on a folded cdn chip when threat.is_cdn (no separate CDN edge badge)", () => {
    const cdn: LookupResult = {
      ...baseResult, ip: "104.16.132.229",
      threat: { verdict: "benign", confidence: 0, types: [], is_cdn: true },
      attributes: { service: [{ source: "cdn_edges", value: "cdn", native_type: "Cloudflare" }] },
    };
    renderWithI18n(<ResultTable results={[cdn]} />);
    const tds = screen.getByText("104.16.132.229").closest("tr")!.querySelectorAll("td");
    // #868:正文分两段(角色 + 厂商),title 仍在牌外框(cdn.notice 语义锚不变)
    const chip = within(tds[6]).getByTitle(/banning not recommended/);
    expect(within(chip).getByText("CDN")).toBeInTheDocument();
    expect(within(chip).getByText("Cloudflare")).toBeInTheDocument();
    expect(within(tds[6]).queryByText("CDN edge")).not.toBeInTheDocument();
  });

  // #868 身份牌(#838 设计稿 §2 方向 A):角色、厂商分两段渲染——角色词
  // sky-300 medium、厂商名 foreground semibold,同一块 border-border 牌内。
  // 变异锚:厂商名并回角色同一个 span(不分两段)→ 本用例红。
  it("asset chip renders role and vendor as two segments in one identity badge (#868)", () => {
    renderWithI18n(<ResultTable results={[{ ...baseResult, ip: "104.16.132.229",
      threat: { verdict: "benign", confidence: 0, types: [], is_cdn: true },
      attributes: { service: [{ source: "cdn_edges", value: "cdn", native_type: "Cloudflare" }] } }]} />);
    const badge = screen.getByTitle(/banning not recommended/);
    expect(badge).toHaveClass("rounded-sm", "border", "border-border", "bg-background", "font-sans");
    expect(within(badge).getByText("CDN")).toHaveClass("font-medium", "text-sky-300");
    expect(within(badge).getByText("Cloudflare")).toHaveClass("font-semibold", "text-foreground");
    // #871 P1-1:sr-only 分隔恢复旧拼接读屏文本流(DOM textContent = `CDN · Cloudflare`)
    expect(badge.textContent).toBe("CDN · Cloudflare");
  });

  // #871 S-1/S-3:组前缩进退役后的两组行为——前面无威胁芯片时资产牌顶格,
  // 前有威胁芯片时也不再加 ml-1.5(组间只靠容器 gap-1 分隔)。
  it("asset strip sits flush with no indent when no threat chips precede (#871)", () => {
    renderWithI18n(<ResultTable results={[{ ...baseResult, ip: "104.16.132.229",
      threat: { verdict: "benign", confidence: 0, types: [], is_cdn: true },
      attributes: { service: [{ source: "cdn_edges", value: "cdn", native_type: "Cloudflare" }] } }]} />);
    const badge = screen.getByTitle(/banning not recommended/);
    const strip = badge.parentElement!;
    // 顶格:标签列里没有先于 strip 的元素,且类名里不再有任何缩进
    expect(strip.previousElementSibling).toBeNull();
    expect(strip).toHaveAttribute("class", "inline-flex flex-wrap items-stretch");
  });

  it("asset strip takes no group indent even when threat chips precede (#871)", () => {
    renderWithI18n(<ResultTable results={[{ ...baseResult, ip: "5.9.0.1",
      classifications: { proxy: { ...caProxy } },
      attributes: { service: [{ source: "cdn_edges", value: "cdn", native_type: "Cloudflare" }] } }]} />);
    const tds = screen.getByText("5.9.0.1").closest("tr")!.querySelectorAll("td");
    expect(within(tds[6]).getByText("Proxy")).toBeInTheDocument();
    expect(within(tds[6]).getByText("CDN")).toBeInTheDocument();
    // 组间只靠 gap-1 分隔,strip 本身不再收 ml-1.5(S-1;牌子内的段间隔距 ml-1.5 不在此列)
    const strip = within(tds[6]).getByTitle(/cdn_edges · Cloudflare/).parentElement!;
    expect(strip).toHaveAttribute("class", "inline-flex flex-wrap items-stretch");
  });
});

// --- spec §3 richness display ---

const baseResult: LookupResult = {
  ip: "203.0.113.10", country: mf("US", 90), city: mf("Anytown", 90), asn: mf(64500, 90),
  as_name: mf("Example Net", 90), ip_range: mf("203.0.113.0/24", 90),
  is_isp: false, classifications: {},
};

const caProxy: ClassificationAssessment = {
  type: "proxy", verdict: "informational", detected: true, confidence: 60,
  algorithm: "voting", corroborated: false, reporter_total: 1,
  verdict_conflict: false, has_archive: false, malware_names: [], details: [], sources: [],
};

describe("ResultTable richness display", () => {
  it("label-column family short name reads the backend summary token (detail_families), not per-source familyShort (详情增量票 4)", () => {
    // 变异钉子:familyShort 会剥 trojan. 前缀 →「agent」;后端词元表不认 trojan.,
    // token 仍是 trojan.agent。改回逐源 familyShort 则本条红。
    const r = { ...baseResult, ip: "203.0.113.44",
      classifications: { c2_server: { ...caProxy, type: "c2_server", verdict: "malicious",
        malware_names: ["trojan.agent"], detail_families: ["trojan.agent"] } } };
    renderWithI18n(<ResultTable results={[r]} />);
    expect(screen.getByText("·trojan.agent")).toBeInTheDocument();
    expect(screen.queryByText("·agent")).not.toBeInTheDocument();
  });
  it("renders CDN edge badge in the tags column when threat.is_cdn (fallback: no cdn service chip)", () => {
    renderWithI18n(<ResultTable results={[{ ...baseResult, ip: "104.16.132.229",
      threat: { verdict: "benign", confidence: 0, types: [], is_cdn: true } }]} />);
    const tds = screen.getByText("104.16.132.229").closest("tr")!.querySelectorAll("td");
    // #871 S-3:回退徽章钉成身份牌单段牌子(与 AssetStrip 同框类名)
    expect(within(tds[6]).getByText("CDN edge")).toBeInTheDocument();
    expect(within(tds[6]).getByText("CDN edge")).toHaveClass("rounded-sm", "border-border", "font-sans");
  });

  it("renders invalid badge when row error", () => {
    renderWithI18n(<ResultTable results={[{ ...baseResult, ip: "not-an-ip", error: "invalid IP format" }]} />);
    expect(screen.getByText("Invalid")).toBeInTheDocument();
  });

  it("shows VPN badge alongside proxy classification", () => {
    const r = { ...baseResult, ip: "216.24.217.1",
      classifications: { proxy: { ...caProxy, detected: true, confidence: 60 } },
      attributes: { is_vpn: [{ source: "x4bnet_vpn", value: true, native_type: "VPN" }] } };
    renderWithI18n(<ResultTable results={[r]} />);
    const row = screen.getByText("216.24.217.1").closest("tr")!;
    expect(within(row).getByText("VPN")).toBeInTheDocument();
    expect(within(row).getByText("Proxy")).toBeInTheDocument(); // classification tag still shown
  });

  it("tags column shows the carrier chip; operator column keeps only the as_domain subtitle", () => {
    const r = { ...baseResult, ip: "39.144.0.1",
      attributes: { carrier: [{ source: "cn_isp", value: "中国移动" }],
                   as_domain: [{ source: "ipinfo_lite", value: "chinamobile.com" }] } };
    renderWithI18n(<ResultTable results={[r]} />);
    expect(screen.getByRole("columnheader", { name: "Operator" })).toBeInTheDocument();
    const tds = screen.getByText("39.144.0.1").closest("tr")!.querySelectorAll("td");
    // #868:carrier 拆两段(角色词 + 值),拼接串不再上屏
    expect(within(tds[6]).getByText("Carrier")).toBeInTheDocument();
    expect(within(tds[6]).getByText("中国移动")).toBeInTheDocument();
    expect(within(tds[4]).getByText("chinamobile.com")).toBeInTheDocument();
    expect(within(tds[4]).queryByText(/Carrier: 中国移动/)).not.toBeInTheDocument();
  });

  // #486 收编后两侧同构器(assetChips):本条与 IpDetailPanel.test.tsx 的镜像
  // 断言用同一期望串,钉「两边悬停明细顺序相同」(来源 · 原始类型)。
  it("asset chip hover detail is `source · native_type` (same builder as IpDetailPanel)", () => {
    renderWithI18n(<ResultTable results={[{ ...baseResult, ip: "42.4.4.4",
      attributes: { is_hosting: [{ source: "ipinfo_hosting", value: true, native_type: "hosting" }] } }]} />);
    expect(screen.getByTitle("ipinfo_hosting · hosting")).toBeInTheDocument();
  });

  it("shows the is_tor asset chip when no covering classification exists (control)", () => {
    renderWithI18n(<ResultTable results={[{ ...baseResult, ip: "1.2.3.4",
      attributes: { is_tor: [{ source: "peerdb", value: true, native_type: "tor" }] } }]} />);
    expect(screen.getByTitle("peerdb · tor")).toBeInTheDocument();
  });

  it("suppresses the is_tor asset chip when a tor classification covers it", () => {
    renderWithI18n(<ResultTable results={[{ ...baseResult, ip: "5.6.7.8",
      classifications: { tor: { ...caProxy, type: "tor" } },
      attributes: { is_tor: [{ source: "peerdb", value: true, native_type: "tor" }] } }]} />);
    // tor classification 已渲染同型标签,资产 chip 不得重复
    expect(screen.queryByTitle("peerdb · tor")).not.toBeInTheDocument();
  });

  // #869(修批 P2-2 措辞):service dns 芯片在场 → classification dns 不再单出
  // ——service 带厂商名时是信息超集;双证人厂商不一致时两枚同为裸角色词,
  // 更是纯重复。唯一调用点在 ThreatTags(详情面板证据面不压,P1-1)。
  // 变异锚:删 ThreatTags 过滤里的 !classificationCoveredByService → 本条红)
  it("suppresses the dns classification badge when a service dns chip exists (#869)", () => {
    renderWithI18n(<ResultTable results={[{ ...baseResult, ip: "8.8.4.4",
      classifications: { dns: { ...caProxy, type: "dns" } },
      attributes: { service: [{ source: "dns_public", value: "dns", native_type: "Google" }] } }]} />);
    const tds = screen.getByText("8.8.4.4").closest("tr")!.querySelectorAll("td");
    // 只剩 service 一枚:classification 徽章(裸 DNS)退场,身份牌 = DNS + Google 两段
    expect(within(tds[6]).getAllByText("DNS")).toHaveLength(1);
    expect(within(tds[6]).getByText("Google")).toBeInTheDocument();
    expect(within(tds[6]).getByTitle("dns_public · Google")).toBeInTheDocument();
  });

  it("renders the dns classification badge when no service dns chip exists (control, #869)", () => {
    renderWithI18n(<ResultTable results={[{ ...baseResult, ip: "9.9.9.9",
      classifications: { dns: { ...caProxy, type: "dns" } } }]} />);
    const tds = screen.getByText("9.9.9.9").closest("tr")!.querySelectorAll("td");
    expect(within(tds[6]).getAllByText("DNS")).toHaveLength(1);
    expect(within(tds[6]).queryByTitle(/dns_public/)).not.toBeInTheDocument();
  });

  // #869 修批 P2-3:角色专一——非 dns 的 service 芯片不盖 dns 分类,
  // DNS 徽章与 NTP 牌并存(变异锚:some 判据换成 length > 0 → 本条红)
  it("renders the dns classification badge alongside an ntp service chip (#869)", () => {
    renderWithI18n(<ResultTable results={[{ ...baseResult, ip: "8.8.8.8",
      classifications: { dns: { ...caProxy, type: "dns" } },
      attributes: { service: [{ source: "infra_services", value: "ntp", native_type: "Google NTP" }] } }]} />);
    const tds = screen.getByText("8.8.8.8").closest("tr")!.querySelectorAll("td");
    expect(within(tds[6]).getAllByText("DNS")).toHaveLength(1);
    expect(within(tds[6]).getByText("NTP")).toBeInTheDocument();
    expect(within(tds[6]).getByTitle("infra_services · Google NTP")).toBeInTheDocument();
  });

  // #875(#874 评审 P2-4):infra_services 对 curated NTP 行同样双出 service=ntp
  // 与 classification_type=ntp,照 #869 同款覆盖——琥珀 NTP 分类徽章退场,
  // 标签列只剩身份牌(变异锚:删 SERVICE_ROLE_COVERS_CLASSIFICATION 的 ntp 行 → 本条红)
  it("suppresses the ntp classification badge when a service ntp chip exists (#875)", () => {
    renderWithI18n(<ResultTable results={[{ ...baseResult, ip: "129.6.15.28",
      classifications: { ntp: { ...caProxy, type: "ntp" } },
      attributes: { service: [{ source: "infra_services", value: "ntp", native_type: "Google NTP" }] } }]} />);
    const tds = screen.getByText("129.6.15.28").closest("tr")!.querySelectorAll("td");
    // 只剩身份牌(role 词 NTP + 厂商 Google NTP 两段);classification 徽章(裸 NTP)退场
    expect(within(tds[6]).getAllByText("NTP")).toHaveLength(1);
    expect(within(tds[6]).getByText("Google NTP")).toBeInTheDocument();
    expect(within(tds[6]).getByTitle("infra_services · Google NTP")).toBeInTheDocument();
  });

  it("renders the ntp classification badge when no service ntp chip exists (control, #875)", () => {
    renderWithI18n(<ResultTable results={[{ ...baseResult, ip: "129.6.15.29",
      classifications: { ntp: { ...caProxy, type: "ntp" } } }]} />);
    const tds = screen.getByText("129.6.15.29").closest("tr")!.querySelectorAll("td");
    expect(within(tds[6]).getByText("NTP")).toBeInTheDocument();
    expect(within(tds[6]).queryByTitle(/infra_services/)).not.toBeInTheDocument();
  });
});

// --- spec 2026-09-06: archive amber signal (has_archive → 黄灯,不动 conflict 红灯) ---

describe("ResultTable archive signal", () => {
  it("renders amber incl. archive badge in ThreatTags when has_archive", () => {
    const r: LookupResult = { ...baseResult,
      classifications: { proxy: { ...caProxy, has_archive: true } } };
    renderWithI18n(<ResultTable results={[r]} />);
    const row = screen.getByText("203.0.113.10").closest("tr")!;
    expect(within(row).getByText("incl. archive")).toBeInTheDocument();
  });

  it("appends the archive suffix to the verdict-cell tooltip", async () => {
    // A1 (2026-10-03, 移植 4049f692):informational 不再进判断列徽章,归档 tooltip 覆盖改骑 benign。
    const r: LookupResult = { ...baseResult,
      classifications: { proxy: { ...caProxy, verdict: "benign", has_archive: true } } };
    renderWithI18n(<ResultTable results={[r]} />);
    // tooltip 内容聚焦后才挂载(Base UI 按需渲染),无 role,只能按文本断言
    const badge = await focusBadgeByTab(screen.getByText("Benign"));
    expect(badge).toHaveFocus();
    expect(await screen.findByText("Benign · incl. archive")).toBeVisible();
  });

  it("shows no archive badge or tooltip suffix when has_archive is false", async () => {
    // A1 (2026-10-03, 移植 4049f692):informational 不再进判断列徽章,该用例改骑 benign。
    const r: LookupResult = { ...baseResult,
      classifications: { proxy: { ...caProxy, verdict: "benign" } } };
    renderWithI18n(<ResultTable results={[r]} />);
    expect(screen.queryByText("incl. archive")).not.toBeInTheDocument();
    const badge = await focusBadgeByTab(screen.getByText("Benign"));
    expect(badge).toHaveFocus();
    // 徽章与 tooltip 内容同串,Base UI 1.8 弹层不带 role,按 registry 槽位定位弹层容器
    const popup = await screen.findByText("Benign", { selector: "[data-slot='tooltip-content']" });
    expect(popup).toBeVisible();
    expect(popup).toHaveTextContent(/^Benign$/);
  });
});

// --- 键盘可达(shadcn/Base UI 迁移核心卖点):徽章 tabIndex=0,tab 聚焦即开 tooltip ---

// U3 后表头(×8)与行 tr 也入 tab 序:input+3 工具钮+8 表头+行都在徽章前,tab 上限放宽到 24
async function focusBadgeByTab(badge: HTMLElement): Promise<HTMLElement> {
  for (let i = 0; i < 24 && document.activeElement !== badge; i += 1) {
    await userEvent.tab();
  }
  return badge;
}

describe("ResultTable keyboard tooltips", () => {
  it("userEvent.tab() reaches a threat badge and opens its tooltip", async () => {
    const r: LookupResult = { ...baseResult,
      classifications: { proxy: { ...caProxy, verdict: "malicious" } } };
    renderWithI18n(<ResultTable results={[r]} />);
    const row = screen.getByText("203.0.113.10").closest("tr")!;
    const badge = await focusBadgeByTab(within(row).getByText("Proxy"));
    expect(badge).toHaveFocus();
    // ThreatTags 组串: "<label>: <verdict>, conf <n>"
    expect(await screen.findByText("Proxy: Malicious, conf 60")).toBeVisible();
  });
});

// --- #887 A1:可聚焦芯片保 tabIndex(保 #843 键盘 tooltip 通路),高度提 min-h-6 ---
// jsdom 量不了几何,钉类名;变异核:去掉任一 min-h-6 本用例红。
describe("ResultTable chip hit targets (#887 A1)", () => {
  it("focusable chips (verdict / classification / archive / conflict / reserved) carry min-h-6 and keep tabindex", () => {
    const r: LookupResult = { ...baseResult,
      classifications: { proxy: { ...caProxy, verdict: "malicious", has_archive: true, verdict_conflict: true } } };
    // 修批 S-5:reserved 判定芯片(threatSummary 的 is_reserved 早期返回分支)
    // 同属可聚焦判定芯片,进同一条用例钉住——单独渲染一行 dedicated 断言
    const reservedRow: LookupResult = { ...baseResult, ip: "10.0.0.1", is_reserved: true };
    renderWithI18n(<ResultTable results={[r, reservedRow]} />);
    const row = screen.getByText("203.0.113.10").closest("tr")!;
    for (const label of ["Malicious", "Proxy", "incl. archive", "⚠Conflict"]) {
      const chip = within(row).getByText(label);
      expect(chip).toHaveAttribute("tabindex", "0");
      expect(chip.className).toContain("min-h-6");
    }
    const resChip = within(screen.getByText("10.0.0.1").closest("tr")!).getByText("Reserved");
    expect(resChip).toHaveAttribute("tabindex", "0");
    expect(resChip.className).toContain("min-h-6");
  });

  // #887 C2:冻结带(640–1023)运营商/城市文本收到 8rem,省略号回到可视窗;
  // 其余宽度维持原 16/12rem(类名钉法同 A1,jsdom 无几何)。
  // 修批 P2-2:截断单元含 (置信度) 后缀——钉结构而非样式:后缀必须落在
  // 截断单元内,拆开截断单元本用例红(变异核)。
  // 修批 P2-4:审计 C2 主对象是运营商列,as_name 与 as_domain 行的窄宽类
  // 名一并钉住——去掉任一处 8rem 本用例红。
  it("freeze-band truncation units (city / operator+conf / as_domain) narrow to 8rem and keep the conf suffix inside", () => {
    const r: LookupResult = { ...baseResult,
      as_name: mf("Brisbane (10", 100),
      city: mf("Mountain View", 100),
      attributes: { as_domain: [{ source: "ipinfo_lite", value: "brisbane.example.com" }] } };
    renderWithI18n(<ResultTable results={[r]} />);
    const row = screen.getByText("203.0.113.10").closest("tr")!;
    // 城市:值文本的内层 span,截断单元是其父层(maxClass 在外层)
    const cityUnit = within(row).getByText("Mountain View").parentElement!;
    expect(cityUnit.className).toContain("sm:max-lg:max-w-[8rem]");
    expect(cityUnit.className).toContain("max-w-[12rem]");
    expect(within(cityUnit).getByText("(100)")).toBeTruthy(); // 后缀在同一截断单元内
    // 运营商名:同构——单元含 8rem 窄档 + 16rem 原宽,后缀 (100) 在单元内
    const asUnit = within(row).getByText("Brisbane (10").parentElement!;
    expect(asUnit.className).toContain("sm:max-lg:max-w-[8rem]");
    expect(asUnit.className).toContain("max-w-[16rem]");
    expect(within(asUnit).getByText("(100)")).toBeTruthy();
    // as_domain 行(无后缀)自身就是截断单元,同样钉窄档
    const domainSpan = within(row).getByText("brisbane.example.com");
    expect(domainSpan.className).toContain("sm:max-lg:max-w-[8rem]");
    expect(domainSpan.className).toContain("max-w-[16rem]");
  });

  // #887 C2:判定冻结面左缘阴影(向左渐隐)只在冻结带生效(th + td);
  // 实现是 td 的 ::before 渐变条(border-collapse 下盒阴影不渲染,见组件注释)。
  it("frozen verdict face casts a left fade shadow in the freeze band (th + td)", () => {
    renderWithI18n(<ResultTable results={[baseResult]} />);
    const th = screen.getByRole("columnheader", { name: /^Verdict/ });
    expect(th.className).toContain("sm:max-xl:before:bg-gradient-to-l");
    const td = screen.getByText("203.0.113.10").closest("tr")!.children[5];
    expect(td.className).toContain("sm:max-xl:before:bg-gradient-to-l");
  });
});

// --- U3: 排序表头键盘可达 + aria-sort 三态;行展开键盘路径;分页 aria-label ---

const sortByIpTwo: LookupResult[] = [
  { ...baseResult, ip: "203.0.113.9" },
  { ...baseResult, ip: "203.0.113.2" },
];

describe("sort header aria-sort + keyboard (U3)", () => {
  it("all 8 columnheaders start at aria-sort=none", () => {
    renderWithI18n(<ResultTable results={sortByIpTwo} />);
    const headers = screen.getAllByRole("columnheader");
    expect(headers).toHaveLength(8);
    headers.forEach((h) => expect(h).toHaveAttribute("aria-sort", "none"));
  });

  it("click flips none→ascending→descending; inactive columns stay none", () => {
    renderWithI18n(<ResultTable results={sortByIpTwo} />);
    const ip = screen.getByRole("columnheader", { name: /^IP/ });
    fireEvent.click(ip);
    expect(ip).toHaveAttribute("aria-sort", "ascending");
    expect(screen.getByRole("columnheader", { name: /^ASN/ })).toHaveAttribute("aria-sort", "none");
    fireEvent.click(ip);
    expect(ip).toHaveAttribute("aria-sort", "descending");
  });

  it("Enter/Space keydown on the focused header sorts for real (row order flips)", () => {
    renderWithI18n(<ResultTable results={sortByIpTwo} />);
    const ip = screen.getByRole("columnheader", { name: /^IP/ });
    expect(ip).toHaveAttribute("tabindex", "0"); // focusable
    const firstIp = () => document.querySelector("tbody tr td")?.textContent;
    expect(firstIp()).toBe("203.0.113.9"); // 输入序(未排序)
    ip.focus();
    fireEvent.keyDown(ip, { key: "Enter" });
    expect(ip).toHaveAttribute("aria-sort", "ascending");
    expect(firstIp()).toBe("203.0.113.2");
    fireEvent.keyDown(ip, { key: " " });
    expect(ip).toHaveAttribute("aria-sort", "descending");
    expect(firstIp()).toBe("203.0.113.9");
  });
});

// --- #854: ScoreLegend 默认收起 + 「低置信优先」激活时 aria-sort 同步 ---

describe("ScoreLegend collapse (#854)", () => {
  beforeEach(() => localStorage.clear());
  afterEach(() => localStorage.clear());

  it("默认收起:说明文字不在 DOM,按钮 aria-expanded=false(变异 ①锚:改成默认展开本条红)", () => {
    renderWithI18n(<ResultTable results={[baseResult]} />);
    expect(screen.queryByText(/multiple sources each score/i)).not.toBeInTheDocument();
    const btn = screen.getByRole("button", { name: /How scores work/i });
    expect(btn).toHaveAttribute("aria-expanded", "false");
    // 修批 P1-1:24px 点击目标地板;S-9:aria-controls 指向折叠态不在 DOM 的 id
    expect(btn).toHaveClass("min-h-6");
    expect(btn).toHaveAttribute("aria-controls", "score-legend");
  });

  it("点开在 DOM + aria-expanded=true + localStorage 写 1;再点收 + 写 0", () => {
    renderWithI18n(<ResultTable results={[baseResult]} />);
    const btn = screen.getByRole("button", { name: /How scores work/i });
    fireEvent.click(btn);
    expect(screen.getByText(/multiple sources each score/i)).toBeInTheDocument();
    expect(btn).toHaveAttribute("aria-expanded", "true");
    expect(localStorage.getItem("ipradar.legend.open")).toBe("1");
    // 修批 S-9:aria-controls 的目标 id 真实存在
    expect(document.getElementById("score-legend")).toBeInTheDocument();
    fireEvent.click(btn);
    expect(screen.queryByText(/multiple sources each score/i)).not.toBeInTheDocument();
    expect(localStorage.getItem("ipradar.legend.open")).toBe("0");
  });

  it("localStorage=1 → 展开态跨会话恢复", () => {
    localStorage.setItem("ipradar.legend.open", "1");
    renderWithI18n(<ResultTable results={[baseResult]} />);
    expect(screen.getByText(/multiple sources each score/i)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /How scores work/i })).toHaveAttribute("aria-expanded", "true");
  });
});

describe("低置信优先 aria-sort 同步 (#854,评审 #852 范围外观察;修批 P2-1 改全列 none)", () => {
  it("激活时:全列 aria-sort=none、排序箭头不在(实际排序 lowestConfidence 与任何单列无关);按钮 aria-pressed=true", () => {
    renderWithI18n(<ResultTable results={sortByIpTwo} />);
    const btn = screen.getByRole("button", { name: /Low confidence first/i });
    expect(btn).toHaveAttribute("aria-pressed", "false");
    fireEvent.click(btn);
    expect(btn).toHaveAttribute("aria-pressed", "true");
    for (const name of [/^IP/, /^Verdict/]) {
      const th = screen.getByRole("columnheader", { name });
      expect(th).toHaveAttribute("aria-sort", "none");
      expect(th.textContent).not.toMatch(/[↑↓]/);
    }
  });

  it("先按 IP 排序再激活低置信优先:旧 sortKey 声明与箭头都清掉(评审报告 :108 原始 bug);取消后恢复", () => {
    renderWithI18n(<ResultTable results={sortByIpTwo} />);
    const ip = screen.getByRole("columnheader", { name: /^IP/ });
    fireEvent.click(ip);
    expect(ip).toHaveAttribute("aria-sort", "ascending");
    fireEvent.click(screen.getByRole("button", { name: /Low confidence first/i }));
    expect(ip).toHaveAttribute("aria-sort", "none");
    expect(ip.textContent).not.toMatch(/[↑↓]/);
    expect(screen.getByRole("columnheader", { name: /^Verdict/ })).toHaveAttribute("aria-sort", "none");
    fireEvent.click(screen.getByRole("button", { name: /Low confidence first/i }));
    expect(ip).toHaveAttribute("aria-sort", "ascending");
  });
});

describe("row expansion keyboard path (U3)", () => {
  it("Enter expands the focused row; Space collapses it", async () => {
    renderWithI18n(<ResultTable results={[baseResult]} />);
    const row = screen.getByText("203.0.113.10").closest("tr")!;
    expect(row).toHaveAttribute("tabindex", "0");
    expect(row).toHaveAttribute("aria-expanded", "false");
    row.focus();
    fireEvent.keyDown(row, { key: "Enter" });
    expect(await screen.findByText("Threat details")).toBeInTheDocument();
    expect(row).toHaveAttribute("aria-expanded", "true");
    fireEvent.keyDown(row, { key: " " });
    await waitFor(() => expect(screen.queryByText("Threat details")).not.toBeInTheDocument());
    expect(row).toHaveAttribute("aria-expanded", "false");
  });
});

describe("pagination a11y (U3)", () => {
  const many: LookupResult[] = Array.from({ length: 60 }, (_, i) => ({
    ...baseResult, ip: `203.0.113.${i + 1}`,
  }));

  it("prev/next expose aria-labels and page through for real", () => {
    renderWithI18n(<ResultTable results={many} />);
    const prev = screen.getByRole("button", { name: "Previous page" });
    const next = screen.getByRole("button", { name: "Next page" });
    expect(prev).toBeDisabled();
    const firstIp = () => document.querySelector("tbody tr td")?.textContent;
    expect(firstIp()).toBe("203.0.113.1");
    fireEvent.click(next);
    expect(prev).toBeEnabled();
    expect(firstIp()).toBe("203.0.113.51"); // 第二页首行
    expect(screen.getByText("2 / 2")).toBeInTheDocument();
  });

  it("page-size select is labelled", () => {
    renderWithI18n(<ResultTable results={many} />);
    expect(screen.getByRole("combobox", { name: "Per page" })).toBeInTheDocument();
  });
});

describe("ResultTable pagination reset (#2195 P3)", () => {
  const many: LookupResult[] = Array.from({ length: 60 }, (_, i) => ({
    ...baseResult, ip: `203.0.113.${i + 1}`,
  }));
  const firstIp = () => document.querySelector("tbody tr td")?.textContent;

  it("屏上这批行的代次变了才回第 1 页;同代次上屏新数组、等待期旧表都保留页码", () => {
    const { rerender } = renderWithI18n(<ResultTable results={many} querySeq={1} />);
    fireEvent.click(screen.getByRole("button", { name: "Next page" }));
    expect(firstIp()).toBe("203.0.113.51");
    // 同代次流式上屏新数组:页码保持
    rerender(<ResultTable results={[...many]} querySeq={1} />);
    expect(firstIp()).toBe("203.0.113.51");
    // 新代次第一批新数组上屏:回第 1 页
    rerender(<ResultTable results={[...many]} querySeq={2} />);
    expect(firstIp()).toBe("203.0.113.1");
    // 同代次再换新数组:页码保持(先翻到第 2 页再上屏)
    fireEvent.click(screen.getByRole("button", { name: "Next page" }));
    rerender(<ResultTable results={[...many]} querySeq={2} />);
    expect(firstIp()).toBe("203.0.113.51");
  });

  it("代次分支:页码状态超过末页时夹回末页(状态守卫;可达缩水 = 流被截断或 done 时占位槽退役)——行数再涨回,页码保持被夹位置", () => {
    const { rerender } = renderWithI18n(<ResultTable results={many} querySeq={1} />);
    fireEvent.click(screen.getByRole("button", { name: "Next page" }));
    expect(firstIp()).toBe("203.0.113.51");
    // 同代次行数缩水:状态页 1 超过末页 0,夹回末页,状态与显示一致
    // (真实流程里 done 之后同代次行数不会涨回,下面这段是状态守卫,不是可达路径)
    rerender(<ResultTable results={many.slice(0, 10)} querySeq={1} />);
    expect(firstIp()).toBe("203.0.113.1");
    // 行数涨回来(同代次新数组):不许跳回原高页码
    rerender(<ResultTable results={[...many]} querySeq={1} />);
    expect(firstIp()).toBe("203.0.113.1");
  });

  it("新代次第一批新数组上屏:归零不被同渲染的夹页覆盖(150 行第 3 页 → 60 行落第 1 页)", () => {
    const big: LookupResult[] = Array.from({ length: 150 }, (_, i) => ({
      ...baseResult, ip: `203.0.113.${i + 1}`,
    }));
    const { rerender } = renderWithI18n(<ResultTable results={big} querySeq={1} />);
    fireEvent.click(screen.getByRole("button", { name: "Next page" }));
    fireEvent.click(screen.getByRole("button", { name: "Next page" }));
    expect(firstIp()).toBe("203.0.113.101");
    // 新查询 60 行(2 页)第一批新数组上屏:归零 setPage(0) 与夹页同一次渲染
    // 入队时,归零必须胜出——落第 1 页,不是旧页码夹出来的第 2 页
    rerender(<ResultTable results={many} querySeq={2} />);
    expect(firstIp()).toBe("203.0.113.1");
  });

  it("不传 querySeq 时按数组变化重置页码(缺省口径不变)", () => {
    const { rerender } = renderWithI18n(<ResultTable results={many} />);
    fireEvent.click(screen.getByRole("button", { name: "Next page" }));
    expect(firstIp()).toBe("203.0.113.51");
    rerender(<ResultTable results={[...many]} />);
    expect(firstIp()).toBe("203.0.113.1");
  });
});

// --- C1: score-semantics legend + per-field hover (Task 6) ---
// #854:图例默认收起(见上 ScoreLegend collapse 组),本组先点开再断言;
// 展开行算法标记的 hover 从语义句改算法名(AlgorithmIcon 两语 title/aria-label)。

const openLegend = () =>
  fireEvent.click(screen.getByRole("button", { name: /How scores work/i }));

describe("score-semantics legend", () => {
  beforeEach(() => localStorage.clear());

  it("renders exactly the four live algorithm entries", () => {
    renderWithI18n(<ResultTable results={[baseResult]} />);
    openLegend();
    // #852 评审 P2-3:posterior/calibration 两句白话化
    expect(screen.getByText(/merge by reliability/i)).toBeInTheDocument();
    // #846 M3:share/fixed 文案换人话("share:/fixed:" 前缀 + 一句白话)
    expect(screen.getByText(/multiple agreeing sources/i)).toBeInTheDocument();
    expect(screen.getByText(/score is its reliability/i)).toBeInTheDocument();
    expect(screen.getByText(/base score from source count/i)).toBeInTheDocument();
  });

  it("omits legacy cascade/pcr6 entries (R9: live algorithms only)", () => {
    renderWithI18n(<ResultTable results={[baseResult]} />);
    openLegend();
    expect(screen.queryByText(/legacy/i)).not.toBeInTheDocument();
    expect(screen.queryByText(/cascade/i)).not.toBeInTheDocument();
    expect(screen.queryByText(/pcr6/i)).not.toBeInTheDocument();
  });

  it("每条 = 图标 + 算法名 — 语义句(修批 P2-2:图例与 hover 面板的算法名对得上号)", () => {
    renderWithI18n(<ResultTable results={[baseResult]} />);
    openLegend();
    const entry = screen.getByText(/merge by reliability/i).closest("span")!.parentElement!;
    // 算法名在前(与语义句同串,算法名来自词条 algorithm.logodds)
    expect(entry.textContent).toMatch(/^Posterior — /);
    // 图标 = AlgorithmIcon(role=img + 算法名 aria-label)
    expect(within(entry).getByRole("img", { name: "Posterior" })).toBeInTheDocument();
  });

  it("expanded field rows carry the two-language algorithm-name marker (AlgorithmIcon)", () => {
    const r: LookupResult = {
      ...baseResult,
      asn: {
        value: 64500, confidence: 90, algorithm: "logodds",
        sources: [{ source: "iptoasn", value: 64500, reliability: 0.9, authoritative: false }],
      },
    };
    renderWithI18n(<ResultTable results={[r]} />);
    fireEvent.click(screen.getByText("203.0.113.10"));
    // #854:AlgorithmIcon 出口 —— role=img + 两语算法名 aria-label(旧断言是
    // 「语义句 title 计数 >1」,随 title 语义迁移失效)
    expect(screen.getAllByRole("img", { name: "Posterior" }).length).toBeGreaterThan(0);
  });
});

describe("ResultTable STIX export (fetch+blob, Q1-B companion)", () => {
  const lowConfSingle: LookupResult = {
    ip: "203.0.113.5", country: mf("US", 50), city: mf("Mountain View", 50), asn: mf(64500, 50),
    as_name: mf("Example", 50), ip_range: mf("203.0.113.0/24", 50),
    is_isp: false, classifications: {},
  };

  it("downloads via fetch → blob → object URL (same-origin passes the Origin/Referer gate)", async () => {
    const downloads: string[] = [];
    const clickSpy = vi
      .spyOn(HTMLAnchorElement.prototype, "click")
      .mockImplementation(function (this: HTMLAnchorElement) { downloads.push(this.download); });
    const createObjectURL = vi.fn(() => "blob:stix-mock");
    const revokeObjectURL = vi.fn();
    const urlCreateSpy = vi.spyOn(URL, "createObjectURL").mockImplementation(createObjectURL);
    const urlRevokeSpy = vi.spyOn(URL, "revokeObjectURL").mockImplementation(revokeObjectURL);
    const fetchMock = vi.fn().mockResolvedValue({
      ok: true,
      blob: async () => new Blob(["{}"], { type: "application/json" }),
    });
    vi.stubGlobal("fetch", fetchMock);

    renderWithI18n(<ResultTable results={[lowConfSingle]} />);
    fireEvent.click(screen.getByRole("button", { name: /Export STIX/i }));

    // #1017 裁定 ③:IP 行也走统一端点 GET /api/stix/bundle?q=(导出的 bundle 带
    // 团伙对象和署名链接);文件名维持 IP 行旧口径 stix-<ip>.json。
    await waitFor(() => expect(fetchMock).toHaveBeenCalledWith(
      "/api/stix/bundle?q=203.0.113.5",
      { headers: { "x-ipradar-client": "web" } },
    ));  // apiFetch:demo 守卫与其它查询同规
    await waitFor(() => expect(createObjectURL).toHaveBeenCalled());
    expect(downloads).toEqual(["stix-203.0.113.5.json"]);
    expect(revokeObjectURL).toHaveBeenCalledWith("blob:stix-mock");

    clickSpy.mockRestore();
    urlCreateSpy.mockRestore();
    urlRevokeSpy.mockRestore();
    vi.unstubAllGlobals();
  });

  // #846 M1:失败不再 window.alert,改结果区上方 role=alert 提示条(✕ 手动关闭);
  // #852 评审修批 P2-2:401 走会话过期专属文案,状态码留 title
  it("failure shows in-panel alert row (en), window.alert stays silent", async () => {
    const alertSpy = vi.spyOn(window, "alert").mockImplementation(() => {});
    const fetchMock = vi.fn().mockResolvedValue({ ok: false, status: 401 });
    vi.stubGlobal("fetch", fetchMock);
    renderWithI18n(<ResultTable results={[lowConfSingle]} />);
    fireEvent.click(screen.getByRole("button", { name: /Export STIX/i }));
    await waitFor(() =>
      expect(screen.getByRole("alert")).toHaveTextContent("Your session has expired — refresh the page"),
    );
    expect(alertSpy).not.toHaveBeenCalled();
    // 状态码留 title(P2-2)
    expect(screen.getByRole("alert")).toHaveAttribute("title", "HTTP 401");
    // ✕ 手动关闭
    fireEvent.click(screen.getByRole("button", { name: /Close/i }));
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
    alertSpy.mockRestore();
    vi.unstubAllGlobals();
  });

  it("failure shows in-panel alert row (zh 同键对称)", async () => {
    const alertSpy = vi.spyOn(window, "alert").mockImplementation(() => {});
    const fetchMock = vi.fn().mockResolvedValue({ ok: false, status: 500 });
    vi.stubGlobal("fetch", fetchMock);
    renderWithI18n(<ResultTable results={[lowConfSingle]} />, { locale: "zh-CN" });
    // #852 评审 P2-7:新文案「低置信优先」「关闭」补断言
    expect(screen.getByRole("button", { name: "低置信优先" })).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: /导出 STIX/i }));
    await waitFor(() => expect(screen.getByRole("alert")).toHaveTextContent("STIX 导出失败,请重试"));
    expect(screen.getByRole("button", { name: "关闭" })).toBeInTheDocument();
    expect(alertSpy).not.toHaveBeenCalled();
    alertSpy.mockRestore();
    vi.unstubAllGlobals();
  });

  // #852 评审 P2-7:成功后清行(重试成功撤掉残留失败条)没有用例,补
  it("retry success clears the stale alert row", async () => {
    const fetchMock = vi.fn()
      .mockResolvedValueOnce({ ok: false, status: 500 })
      .mockResolvedValueOnce({
        ok: true,
        blob: async () => new Blob(["{}"], { type: "application/json" }),
      });
    vi.stubGlobal("fetch", fetchMock);
    const urlCreateSpy = vi.spyOn(URL, "createObjectURL").mockReturnValue("blob:stix-mock");
    const urlRevokeSpy = vi.spyOn(URL, "revokeObjectURL").mockImplementation(() => {});
    const clickSpy = vi
      .spyOn(HTMLAnchorElement.prototype, "click")
      .mockImplementation(() => {});
    renderWithI18n(<ResultTable results={[lowConfSingle]} />);
    fireEvent.click(screen.getByRole("button", { name: /Export STIX/i }));
    await waitFor(() => expect(screen.getByRole("alert")).toBeInTheDocument());
    fireEvent.click(screen.getByRole("button", { name: /Export STIX/i }));
    await waitFor(() => expect(fetchMock).toHaveBeenCalledTimes(2));
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
    clickSpy.mockRestore();
    urlCreateSpy.mockRestore();
    urlRevokeSpy.mockRestore();
    vi.unstubAllGlobals();
  });
});

// --- scanner 厂商自报段标签(scanner_ranges native_categories → 标签列 chip)---

describe("ResultTable scanner vendor tag", () => {
  const caScanner = (details: ClassificationAssessment["details"]): ClassificationAssessment => ({
    type: "scanner", verdict: "malicious", detected: true, confidence: 90,
    algorithm: "logodds", corroborated: true, reporter_total: 0,
    verdict_conflict: false, has_archive: false, malware_names: [],
    details, sources: [],
  });

  it("renders the 自报段 vendor chip in the tags column (source in title)", () => {
    const r: LookupResult = { ...baseResult, ip: "162.142.125.11",
      classifications: { scanner: caScanner([
        { source: "scanner_ranges", reliability: 0.9, verdict: "malicious",
          native_categories: ["研究扫描 · Censys(自报段)"] },
        { source: "sw_scanners", reliability: 0.55, verdict: "malicious" },
      ]) } };
    renderWithI18n(<ResultTable results={[r]} />);
    const tds = screen.getByText("162.142.125.11").closest("tr")!.querySelectorAll("td");
    // 默认 en:chip 文案跟 locale 走(2026-10-26 用户裁「适配多语言」)
    const chip = within(tds[6]).getByText("Research scanning · Censys (self-declared range)");
    expect(chip.getAttribute("title")).toContain("scanner_ranges");
    expect(within(tds[6]).getByText("Scanner")).toBeInTheDocument();  // 分类 chip 仍在
  });

  it("localizes the vendor chip per locale (zh-CN byte-identical / zh-TW derived)", async () => {
    await ensureOpenCC();  // 转换器同步就绪再渲染(生产路径 = Provider 异步武装后重渲染)
    const r: LookupResult = { ...baseResult, ip: "162.142.125.11",
      classifications: { scanner: caScanner([
        { source: "scanner_ranges", reliability: 0.9, verdict: "malicious",
          native_categories: ["研究扫描 · Censys(自报段)"] },
      ]) } };
    const cases = [
      ["zh-CN", "研究扫描 · Censys(自报段)"],
      ["zh-TW", "研究掃描 · Censys(自報段)"],
    ] as const;
    for (const [locale, expected] of cases) {
      const { unmount } = renderWithI18n(<ResultTable results={[r]} />, { locale });
      const tds = screen.getByText("162.142.125.11").closest("tr")!.querySelectorAll("td");
      expect(within(tds[6]).getByText(expected)).toBeInTheDocument();
      unmount();
    }
  });

  it("does not surface native labels from other scanner sources (noise guard)", () => {
    const r: LookupResult = { ...baseResult, ip: "40.124.175.29",
      classifications: { scanner: caScanner([
        { source: "sw_scanners", reliability: 0.55, verdict: "malicious",
          native_categories: ["12 · Stretchoid(3)"] },
      ]) } };
    renderWithI18n(<ResultTable results={[r]} />);
    const row = screen.getByText("40.124.175.29").closest("tr")!;
    expect(within(row).getByText("Scanner")).toBeInTheDocument();
    expect(within(row).queryByText("12 · Stretchoid(3)")).not.toBeInTheDocument();
  });

  it("renders no vendor chip when scanner_ranges has no native_categories", () => {
    const r: LookupResult = { ...baseResult, ip: "203.0.113.77",
      classifications: { scanner: caScanner([
        { source: "scanner_ranges", reliability: 0.9, verdict: "malicious" },
      ]) } };
    renderWithI18n(<ResultTable results={[r]} />);
    const row = screen.getByText("203.0.113.77").closest("tr")!;
    expect(within(row).queryByText(/自报段/)).not.toBeInTheDocument();
  });
});

// --- A1 (2026-10-03, 移植 4049f692):informational verdict 退位判断列,与 clean 同形渲染 '-' ---
// 判断列只保留有指控立场的 verdict;informational 仍进标签列(分类 chip)与详情面板(源级徽章)。

describe("VerdictCell informational demotion (A1)", () => {
  it("informational-only row (hasThreats=true) renders '-' in the verdict column, no badge", () => {
    const r: LookupResult = { ...baseResult, ip: "203.0.113.10",
      classifications: { proxy: caProxy } };  // informational + detected + conf 60 → hasThreats=true
    renderWithI18n(<ResultTable results={[r]} />);
    const tds = screen.getByText("203.0.113.10").closest("tr")!.querySelectorAll("td");
    expect(within(tds[5]).getByText("-")).toBeInTheDocument();
    expect(screen.queryByText("Informational")).not.toBeInTheDocument();
  });

  it("classification chip stays in the tags column (no regression outside the verdict cell)", () => {
    const r: LookupResult = { ...baseResult, ip: "203.0.113.10",
      classifications: { proxy: caProxy } };
    renderWithI18n(<ResultTable results={[r]} />);
    const tds = screen.getByText("203.0.113.10").closest("tr")!.querySelectorAll("td");
    expect(within(tds[6]).getByText("Proxy")).toBeInTheDocument();
  });

  it("malicious row keeps its badge (control)", () => {
    const r: LookupResult = { ...baseResult, ip: "203.0.113.11",
      classifications: { proxy: { ...caProxy, verdict: "malicious" } } };
    renderWithI18n(<ResultTable results={[r]} />);
    const tds = screen.getByText("203.0.113.11").closest("tr")!.querySelectorAll("td");
    expect(within(tds[5]).getByText("Malicious")).toBeInTheDocument();
  });
});

describe("ResultTable placeholder rows (#827 streaming)", () => {
  const renderStreaming = (props?: Partial<Parameters<typeof ResultTable>[0]>) =>
    renderWithI18n(
      <ResultTable
        results={props?.results ?? [null, lowConf, null]}
        placeholderIps={props?.placeholderIps}
        streaming={props?.streaming}
      />,
    );

  it("renders a placeholder row (IP label + Querying, aria-busy) for null slots", () => {
    renderStreaming({ placeholderIps: ["9.9.9.9"] });
    expect(screen.getByText("9.9.9.9")).toBeInTheDocument();
    expect(screen.getByText("#3")).toBeInTheDocument();   // 无清单槽位只显序号
    expect(screen.getAllByText("Querying...")).toHaveLength(2);
    const ph = screen.getByText("9.9.9.9").closest("tr")!;
    expect(ph).toHaveAttribute("aria-busy", "true");
    expect(within(ph).getByText("Querying...")).toBeInTheDocument();
  });

  it("falls back to #idx labels when no input list is given", () => {
    renderStreaming();
    expect(screen.getByText("#1")).toBeInTheDocument();
    expect(screen.getByText("#3")).toBeInTheDocument();
    expect(screen.getAllByText("Querying...")).toHaveLength(2);
  });

  it("marks the table container aria-busy while streaming", () => {
    const { container } = renderStreaming({ streaming: true });
    expect(container.querySelector("[aria-busy='true']")).not.toBeNull();
    const { container: c2 } = renderStreaming();
    expect(c2.querySelector("div[aria-busy]")).toBeNull();
  });

  it("pagination counts placeholder slots: mid-stream 3/5 shows «/ 5» (#827 fix P2-1)", () => {
    // 分页器口径与 pageRows 一致——含占位槽的全表(此前 total=已回来行数,
    // 「1–3 / 3」与 5 个表槽矛盾)。改回 sorted.length 这条红。
    renderStreaming({ results: [lowConf, lowConf, lowConf, null, null], streaming: true });
    expect(screen.getByText(/\/ 5$/)).toBeInTheDocument();
  });

  it("pushes placeholders after real rows when a sort is active, keeps input order otherwise", () => {
    // 无视图态:占位保持输入位置(1、3)
    const { unmount } = renderStreaming({ placeholderIps: ["9.9.9.1", "203.0.113.5", "9.9.9.3"] });
    const order = () =>
      screen.getAllByRole("row").slice(1).map((r) => r.querySelector("td")?.textContent);
    expect(order()).toEqual(["9.9.9.1", "203.0.113.5", "9.9.9.3"]);
    unmount();
    // 排序激活:占位退到真实行后面(无字段可排序)
    renderStreaming({ placeholderIps: ["9.9.9.1", "203.0.113.5", "9.9.9.3"] });
    fireEvent.click(screen.getByRole("columnheader", { name: "IP" }));
    expect(order()).toEqual(["203.0.113.5", "9.9.9.1", "9.9.9.3"]);
  });

  it("summary counts skip placeholder rows", () => {
    const highConf: LookupResult = {
      ip: "203.0.113.5", country: mf("US"), city: mf("Mountain View"), asn: mf(64500),
      as_name: mf("Example"), ip_range: mf("203.0.113.0/24"),
      is_isp: false, classifications: {},
    };
    renderWithI18n(<ResultTable results={[null, highConf, null]} placeholderIps={["9.9.9.1", "203.0.113.5", "9.9.9.3"]} />);
    // SummaryBar 只看已回来的行:1 条全高置信
    expect(screen.getByText("All 1 geo/ASN high conf")).toBeInTheDocument();
  });
});

// #843:th/tr tabIndex=0 可聚焦却无焦点样式 → 键盘用户看不到焦点在哪。
// 表格在 overflow-auto 滚动容器内,外画环会被裁,用 #817 S-8 的内画轮廓
// 形态(outline-2 -outline-offset-2),色走 D-13 统一语义令牌 outline-ring。
// jsdom 不算 Tailwind,这里钉类名存在(变异:删任一类 → 本用例红)。
describe("ResultTable keyboard focus (#843)", () => {
  it("th 与数据行聚焦后带内画焦点环类名(outline-ring)", () => {
    const row: LookupResult = {
      ip: "203.0.113.5", country: mf("US"), city: mf("Mountain View"), asn: mf(64500),
      as_name: mf("Example"), ip_range: mf("203.0.113.0/24"),
      is_isp: false, classifications: {},
    };
    renderWithI18n(<ResultTable results={[row]} />);
    const th = screen.getByRole("columnheader", { name: "IP" });
    th.focus();
    expect(th.className).toContain("focus-visible:outline-2");
    expect(th.className).toContain("focus-visible:-outline-offset-2");
    expect(th.className).toContain("focus-visible:outline-ring");
    const tr = screen.getByText("203.0.113.5").closest("tr")!;
    tr.focus();
    expect(tr.className).toContain("focus-visible:outline-2");
    expect(tr.className).toContain("focus-visible:-outline-offset-2");
    expect(tr.className).toContain("focus-visible:outline-ring");
  });

  // #853b 追加修批(S-8 裁决「冻结格自己画焦点态」):行聚焦时三块不透明
  // 冻结格(IP 左/判定/标签右)经 group-focus-visible 各画与 tr 同款内画
  // 轮廓,把被实心底盖住的行环补完整;带 sm:(<640px 不冻结时 tr 环可见,
  // td 再画会双线)。jsdom 钉类名存在,变异:删该类 → 本用例红。
  it("行聚焦时冻结格带 group-focus-visible 内画环类名(#853b)", () => {
    const row: LookupResult = {
      ip: "203.0.113.5", country: mf("US"), city: mf("Mountain View"), asn: mf(64500),
      as_name: mf("Example"), ip_range: mf("203.0.113.0/24"),
      is_isp: false, classifications: {},
    };
    renderWithI18n(<ResultTable results={[row]} />);
    const tr = screen.getByText("203.0.113.5").closest("tr")!;
    tr.focus();
    const tds = tr.querySelectorAll("td");
    for (const td of [tds[0], tds[5], tds[6]]) {
      expect(td).toHaveClass(
        "sm:group-focus-visible:outline-2",
        "sm:group-focus-visible:-outline-offset-2",
        "sm:group-focus-visible:outline-ring",
      );
    }
  });
});

// #844:768 宽容器首屏判定/标签不可见——IP 列 sticky 左、判定/标签 sticky 右,
// 其余列随容器 overflow-auto 横滚。jsdom 量不了布局,钉类名/结构契约
// (sticky 类 + 横滚容器);删 sticky 类本用例即红(变异验收锚点)。
// #853 评审修批 P1-1:冻结类全带 sm:(<640px 不冻结 = master 行为);
// P1-2①:两个 180 收成 table 变量 --frozen-tag;P2-2:补 w-max、
// w-(--frozen-tag)、不透明底色三条承重类断言。
describe("ResultTable narrow-width sticky columns (#844)", () => {
  it("pins IP left and verdict+tags right over a horizontally scrollable container", () => {
    const { container } = renderWithI18n(<ResultTable results={[lowConf]} />);
    const table = screen.getByRole("table");
    // 容器真横滚(表超宽时的兑底面,#844 前提);P2-2:w-max 钉表不限容器宽
    expect(table.parentElement).toHaveClass("overflow-auto");
    expect(table).toHaveClass("w-max", "[--frozen-tag:180px]");
    // 表头:IP sticky 左;判定钉在 right-(--frozen-tag)(标签列定宽的冻结叠加位),
    // 标签钉在 right-0——两列同时常驻首屏右缘不重叠;全部带 sm:(P1-1)
    expect(screen.getByRole("columnheader", { name: "IP" })).toHaveClass("sm:sticky", "sm:left-0", "sm:bg-zinc-900");
    expect(screen.getByRole("columnheader", { name: "Verdict" })).toHaveClass("sm:sticky", "sm:right-(--frozen-tag)", "sm:bg-zinc-900");
    expect(screen.getByRole("columnheader", { name: "Tags" })).toHaveClass("sm:sticky", "sm:right-0", "w-(--frozen-tag)", "sm:bg-zinc-900");
    // 表体同步:首列 sticky 左,判定/标签两格 sticky 右(各自偏移位);
    // P2-2:冻结格不透明底色钉住(否则横滚时下方内容透出)
    expect(container.querySelector("tbody td.sm\\:sticky.sm\\:left-0")).not.toBeNull();
    expect(container.querySelector("tbody td.sm\\:sticky.sm\\:right-\\(--frozen-tag\\)")).not.toBeNull();
    expect(container.querySelector("tbody td.sm\\:sticky.sm\\:right-0")).not.toBeNull();
    expect(container.querySelector("tbody td.sm\\:bg-zinc-950")).not.toBeNull();
    // P1-2②:标签格在 180px 内折行,不撑开、不盖判定
    expect(container.querySelector("tbody td.w-\\(--frozen-tag\\).max-w-\\(--frozen-tag\\).whitespace-normal")).not.toBeNull();
  });
});

// ── #678 切法一 F1a:混合结果表(cut1/api-contract.md §2)──
const obsDomain: ObservableResult = {
  key: "evil.com",
  key_type: "domain",
  raw: "EVIL.com.",   // 用户原串(与规范键不同写法,验证 title 通道)
  classifications: {},
  error: null,
};
const obsUrl: ObservableResult = {
  key: "http://cdn.example.net/a.js",
  key_type: "url",
  raw: "HTTP://Cdn.Example.NET/a.js",   // 与域名行键无公共子串,便于筛选断言
  classifications: {},
  error: null,
};
const obsHash: ObservableResult = {
  key: "d41d8cd98f00b204e9800998ecf8427e",
  key_type: "hash",
  raw: "D41D8CD98F00B204E9800998ECF8427E",
  classifications: {},
  error: null,
};
// F1a 评审 P2②:带证据的非 IP 行夹具(classifications 至少一票)——旧夹具全是
// 空 classifications,判定/标签列的展示路径没被钉住。
const malBlacklist: ClassificationAssessment = {
  type: "blacklist", verdict: "malicious", detected: true, confidence: 80,
  algorithm: "logodds", corroborated: true, reporter_total: 3,
  verdict_conflict: false, has_archive: false, malware_names: ["Family.X"],
  details: [{ source: "spamhaus", verdict: "malicious", reliability: 0.9 }],
  sources: [{ source: "spamhaus", value: "evil.com", reliability: 0.9, authoritative: true }],
};
const obsDomainWithEvidence: ObservableResult = {
  ...obsDomain,
  classifications: { blacklist: malBlacklist },
};
const ipA: LookupResult = {
  ip: "8.8.8.8", country: mf("US"), city: mf("Mountain View"), asn: mf(15169),
  as_name: mf("Google"), ip_range: mf("8.8.8.0/24"), is_isp: false, classifications: {},
};
const ipB: LookupResult = { ...ipA, ip: "1.1.1.1" };

// #678 F1b:详情面板展开时 lookupKey(GET /api/lookup?q=,契约 §3)与
// 非 IP 行 STIX 导出(GET /api/stix/bundle?q=,契约 §4)都走 global fetch;
// 按 URL 前缀分流的桩(lookupKey 恒回 resolver.configured=false + related)。
// #1017 B3:第三个参数 relatedObjects 桩住 /api/lookup?q= 的 related_objects
// (undefined = 老后端不回这个键,[] = 回空列表,两种空态分开测)。
// #1103 R4:关系段(面板挂载即发 GET /api/lookup/related)的缺省桩回应 ——
// domain 形状、subdomain-of ok total=0(渲染「未查询到关联数据」(#1246)
// 空态,不吵别的用例断言);要断言条目 / 失败的用例显式传 relatedResp。
const EMPTY_DOMAIN_RELATED: RelatedLookupResponse = {
  key: { type: "domain", value: "evil.com", raw: "evil.com" },
  groups: [{ kind: "subdomain-of", status: "ok", source_kind: "derived",
    total: 0, offset: 0, limit: 20, returned: 0, items: [] }],
};

// #1103 R4:旧「关联项」段唯一内容(subdomain-of 一条)的关系段形状 ——
// 断言条目渲染 / 点击透传 / 无 handler 纯文本的用例共用。
const SUBDOMAIN_OF_RELATED: RelatedLookupResponse = {
  key: { type: "domain", value: "evil.com", raw: "evil.com" },
  groups: [{ kind: "subdomain-of", status: "ok", source_kind: "derived",
    total: 1, offset: 0, limit: 20, returned: 1,
    items: [{ direction: "out", relation: "subdomain-of", source: "psl",
      target: { type: "domain", value: "example.com" } }] }],
};

const routeFetch = (
  related: LookupKeyResponse["related"],
  lookupOk = true,
  relatedObjects?: LookupKeyResponse["related_objects"],
  // 修批 P2-6 守卫(#1019):老后端可能整键不给 resolver——桩出这个形状
  omitResolver = false,
  // #1103 R4:关系段回应;"failed" = 模拟 /api/lookup/related 失败
  relatedResp: RelatedLookupResponse | "failed" = EMPTY_DOMAIN_RELATED,
) => {
  const fetchMock = vi.fn((input: RequestInfo | URL) => {
    const url = String(input);
    if (url.startsWith("/api/lookup/related")) {
      if (relatedResp === "failed") {
        return Promise.resolve({
          ok: false,
          status: 500,
          json: async () => ({ error: { code: "internal", message: "boom" } }),
        });
      }
      return Promise.resolve({ ok: true, json: async () => relatedResp });
    }
    if (url.startsWith("/api/lookup?q=")) {
      // 修批 P2-1:lookupOk=false 模拟单键查询 500(失败态用例);
      // requestJson 非 2xx 会读响应体再抛(throwApiError),json 要能给。
      if (!lookupOk) {
        return Promise.resolve({
          ok: false,
          status: 500,
          json: async () => ({ error: { code: "internal", message: "boom" } }),
        });
      }
      const body: Record<string, unknown> = {
        key: { type: "domain", value: "evil.com", raw: "EVIL.com." },
        result: { key: "evil.com", key_type: "domain", raw: "EVIL.com.", classifications: {}, attributes: {}, threat: {}, error: null },
        related,
        resolver: { configured: false, reachable: null },
      };
      if (relatedObjects !== undefined) body.related_objects = relatedObjects;
      if (omitResolver) delete body.resolver;
      return Promise.resolve({ ok: true, json: async () => body });
    }
    return Promise.resolve({ ok: true, blob: async () => new Blob(["{}"], { type: "application/json" }) });
  });
  vi.stubGlobal("fetch", fetchMock);
  return fetchMock;
};

describe("ResultTable mixed batch (#678 切法一 F1a)", () => {
  // 修批 P2-1:面板的模块级查询缓存跨用例泄漏,每个用例先清(真实页面语义:
  // 缓存只在一个页面生命周期内有效);#1103 R4:关系段缓存同一口径。
  beforeEach(() => { resetLookupKeyCache(); resetRelatedCache(); });
  it("混合批(#1018):三个标签带个数;默认 IP 视图非 IP 行不在表;域名 · URL 视图有「类型」列、规范键 title 原串;哈希行只属哈希视图", () => {
    renderWithI18n(<ResultTable results={[ipA, ipB, obsDomain, obsUrl, obsHash]} />);
    // 三个标签且个数正确(只列有行的种类)
    expect(screen.getByRole("tab", { name: "IP 2" })).toBeInTheDocument();
    expect(screen.getByRole("tab", { name: "Domain · URL 2" })).toBeInTheDocument();
    expect(screen.getByRole("tab", { name: "File hash 1" })).toBeInTheDocument();
    // 默认停在 IP 视图:非 IP 行不在表里
    expect(screen.queryByText("evil.com")).not.toBeInTheDocument();
    expect(screen.getByText("8.8.8.8")).toBeInTheDocument();
    // 切到域名 · URL 视图:类型列 + 规范键(title=原串)+ 类型徽章
    fireEvent.click(screen.getByRole("tab", { name: "Domain · URL 2" }));
    expect(screen.getByRole("columnheader", { name: "Type" })).toBeInTheDocument();
    const row = screen.getByText("evil.com").closest("tr")!;
    expect(within(row).getByTitle("EVIL.com.")).toBeInTheDocument();   // 原串走 title
    // F1b:首列单元格不换行(评审 F1a 目视项的 DOM 断言)
    expect(within(row).getByText("evil.com")).toHaveClass("whitespace-nowrap");
    expect(within(row).getByText("Domain")).toBeInTheDocument();       // 行首类型
    // 域名行的 主机/路径/查询串 + 判定 + 标签 + 首见/末见 = 恰好 7 个 -(修批 P2-4:
    // 旧 ≥5 钉不住——坏两格仍绿)
    expect(within(row).getAllByText("-").length).toBe(7);
    expect(screen.getByText("http://cdn.example.net/a.js")).toBeInTheDocument();
    // 哈希行只属文件哈希视图
    fireEvent.click(screen.getByRole("tab", { name: "File hash 1" }));
    expect(screen.getByText("d41d8cd98f00b204e9800998ecf8427e")).toBeInTheDocument();
    expect(screen.queryByText("evil.com")).not.toBeInTheDocument();
  });

  it("混合批:IP 行渲染不受影响(IP 专属值照常、类型格留空)", () => {
    renderWithI18n(<ResultTable results={[ipA, obsDomain]} />);
    const row = screen.getByText("8.8.8.8").closest("tr")!;
    expect(within(row).getByText("Mountain View")).toBeInTheDocument();
    expect(within(row).getByText("8.8.8.0/24")).toBeInTheDocument();
  });

  it("纯 IP 批:没有「类型」列,也没有视图标签(表头与 master 一致)", () => {
    renderWithI18n(<ResultTable results={[ipA, ipB]} />);
    expect(screen.queryByRole("columnheader", { name: "Type" })).not.toBeInTheDocument();
    // #1018:只有一种内容时不出现标签
    expect(screen.queryByRole("tablist")).not.toBeInTheDocument();
  });

  it("非 IP 行展开:详情面板(键信息 + 情报证据 + 解析记录空态,F1b)", async () => {
    // 修批 P2-5:断言确实向 /api/lookup?q=<规范键> 发了请求(分得清「返回空」与「没发」)
    const fetchMock = routeFetch([]);
    vi.stubGlobal("fetch", fetchMock);
    renderWithI18n(<ResultTable results={[obsDomainWithEvidence]} />);
    fireEvent.click(screen.getByText("evil.com"));
    // 证据段:分类行(类别标签 + 判定 + 置信度)与逐源行(源名)都在面板内
    const panel = (await screen.findByText("Intel evidence")).closest("tr")!;
    expect(within(panel).getByText("Blacklist")).toBeInTheDocument();
    expect(within(panel).getAllByText("Malicious").length).toBeGreaterThanOrEqual(1);   // 判定芯片 + 逐源判定
    expect(within(panel).getByText("spamhaus")).toBeInTheDocument();
    // 顶部:类型 + 规范键(title=原串)+ 原串行(raw ≠ 规范键才显)
    expect(within(panel).getByTitle("EVIL.com.")).toBeInTheDocument();
    expect(within(panel).getByText("Original input")).toBeInTheDocument();
    // 解析记录空态(切法一 resolver.configured 恒 false)
    expect(within(panel).getByText("Resolver not configured")).toBeInTheDocument();
    expect(fetchMock).toHaveBeenCalledWith(
      expect.stringContaining("/api/lookup?q=evil.com"),
      expect.anything(),
    );
    vi.unstubAllGlobals();
  });

  it("零证据非 IP 行展开:空态一句,不含「干净」语义(无证据≠清白)", async () => {
    vi.stubGlobal("fetch", routeFetch([]));
    const en = renderWithI18n(<ResultTable results={[obsDomain]} />);
    fireEvent.click(screen.getByText("evil.com"));
    const empty = await screen.findByText("No evidence for this key in the local intel sources yet.");
    expect(empty.textContent).not.toMatch(/clean|no threats|benign/i);
    en.unmount();
    const zh = renderWithI18n(<ResultTable results={[obsDomain]} />, { locale: "zh-CN" });
    fireEvent.click(screen.getByText("evil.com"));
    expect(await screen.findByText("本地情报源里目前没有这个查询对象的证据")).toBeInTheDocument();
    zh.unmount();
    vi.unstubAllGlobals();
  });

  it("关系段接线:Relations 标题上屏、发 /api/lookup/related?q=<规范键>、点条目回调带 target.value(#1103 R4)", async () => {
    const onRelated = vi.fn();
    const fetchMock = routeFetch([], true, undefined, false, SUBDOMAIN_OF_RELATED);
    vi.stubGlobal("fetch", fetchMock);
    renderWithI18n(<ResultTable results={[obsDomain]} onRelatedKeyQuery={onRelated} />);
    fireEvent.click(screen.getByText("evil.com"));
    expect(await screen.findByText("Relations")).toBeInTheDocument();
    // 旧「关联项」段收并:标题不再单独出现(变异锚点:旧段少删一行本条红)
    expect(screen.queryByText("Related keys")).not.toBeInTheDocument();
    // 旧段 i18n 键删净:缺键会渲染成字面量键名,一并否定(变异锚点:恢复 JSX 不恢复 en 键本条红)
    expect(screen.queryByText(/^result\.related\./)).not.toBeInTheDocument();
    await waitFor(() =>
      expect(fetchMock.mock.calls.some((c) => String(c[0]) === "/api/lookup/related?q=evil.com")).toBe(true),
    );
    // 条目可点,回调带 target.value(旧段同语义,来源换成关系段)
    fireEvent.click(await screen.findByRole("button", { name: /example\.com/ }));
    expect(onRelated).toHaveBeenCalledWith("example.com");
    vi.unstubAllGlobals();
  });

  it("旧「Related keys」段收并不再出现在 DOM;关系段按组渲染诚实空态(设计稿 §7.2 用例 15,#1103 R4)", async () => {
    vi.stubGlobal("fetch", routeFetch([]));   // 缺省 relatedResp = subdomain-of ok total=0
    renderWithI18n(<ResultTable results={[obsDomain]} />);
    fireEvent.click(screen.getByText("evil.com"));
    await screen.findByText("Relations");
    // 旧段不管数据有无都不再出现
    expect(screen.queryByText("Related keys")).not.toBeInTheDocument();
    // 旧段 i18n 键删净:缺键会渲染成字面量键名,一并否定
    expect(screen.queryByText(/^result\.related\./)).not.toBeInTheDocument();
    // 空组诚实空态(无证据≠清白口径:不说「干净」)
    expect(screen.getByText("No related data found")).toBeInTheDocument();
    vi.unstubAllGlobals();
  });

  // ── #1017 Ransomware.live:详情面板「关联对象」段(B3 §4.3)──
  // 形状 = design.md §5 + 主会话裁定:键 → 团伙关系词是 "indicates",
  // relationship_id 是发布者关系 id(非空)。测试全用桩数据(本地没有能
  // 返回该字段的后端),真返回样例出来后由主会话对一遍。
  const rwGroup: RelatedObjectRef = {
    source: "ransomware_live",
    relationship_type: "indicates",
    direction: "out",
    relationship_id: "relationship--aaa",
    object: {
      stix_type: "intrusion-set",
      stix_id: "intrusion-set--c7d2b718-0000-0000-0000-000000000000",
      name: "akira",
      description: "The Akira ransomware group.",
      first_seen: "2023-03-01T00:00:00Z",
      aliases: ["Pandora"],
      tool_types: [],
      external_references: [
        { source_name: "ransomware.live", url: "https://www.ransomware.live/group/akira" },
        { source_name: "mitre-attack", external_id: "G1024", url: "https://attack.mitre.org/groups/G1024/" },
      ],
    },
  };
  const rwTechnique: RelatedObjectRef = {
    source: "ransomware_live",
    relationship_type: "uses",
    direction: "out",
    relationship_id: "relationship--bbb",
    object: {
      stix_type: "attack-pattern",
      stix_id: "attack-pattern--1111",
      name: "Exploit Public-Facing Application",
      description: null,
      first_seen: null,
      aliases: [],
      tool_types: [],
      external_references: [
        { source_name: "mitre-attack", external_id: "T1212", url: "https://attack.mitre.org/techniques/T1212/" },
      ],
    },
  };
  const rwTool: RelatedObjectRef = {
    source: "ransomware_live",
    relationship_type: "uses",
    direction: "out",
    relationship_id: "relationship--ccc",
    object: {
      stix_type: "tool",
      stix_id: "tool--2222",
      name: "Mimikatz",
      description: null,
      first_seen: null,
      aliases: [],
      tool_types: ["exploitation"],
      external_references: [],
    },
  };
  const rwLineage: RelatedObjectRef = {
    source: "ransomware_live",
    relationship_type: "derived-from",
    direction: "out",
    relationship_id: "relationship--ddd",
    object: {
      stix_type: "intrusion-set",
      stix_id: "intrusion-set--3333",
      name: "lockbit5",
      description: null,
      first_seen: null,
      aliases: [],
      tool_types: [],
      external_references: [],
    },
  };

  it("关联对象段:团伙 / 技术与工具 / 承继与署名依次渲染(#1017)", async () => {
    vi.stubGlobal("fetch", routeFetch([], true, [rwGroup, rwTechnique, rwTool, rwLineage]));
    const { container } = renderWithI18n(<ResultTable results={[obsDomain]} />);
    fireEvent.click(screen.getByText("evil.com"));
    expect(await screen.findByText("Related objects")).toBeInTheDocument();
    expect(screen.getByText("Group")).toBeInTheDocument();   // 团伙小标题
    // #1018 评审修批 P2-2:非 IP 面板里「关联对象」段与面板其余段同色——
    // 不再是写死的 IP 绿条(删除本断言即红:变异锚点)
    expect(container.querySelector('[class*="from-(--kind-ip)"]')).toBeNull();
    expect(container.querySelector('[class*="from-(--kind-domain)"]')).not.toBeNull();
    // 修批追加:面板顶部类型徽章同用该种类强调色(不再是灰底)
    expect(within(screen.getByText("Related objects").closest("tr")!).getByText("Domain")).toHaveClass(
      "bg-(--kind-domain-soft)", "text-(--kind-domain)",
    );
    const groupLink = screen.getByRole("link", { name: "akira" }) as HTMLAnchorElement;
    expect(groupLink.href).toBe("https://www.ransomware.live/group/akira");
    expect(document.body.textContent ?? "").toContain("Aliases: Pandora");
    expect(document.body.textContent ?? "").toContain("First seen 2023");
    const mitreGroup = screen.getByRole("link", { name: "[G1024]" }) as HTMLAnchorElement;
    expect(mitreGroup.href).toBe("https://attack.mitre.org/groups/G1024/");
    const techniqueId = screen.getByRole("link", { name: "[T1212]" }) as HTMLAnchorElement;
    const techniqueName = screen.getByRole("link", { name: "Exploit Public-Facing Application" }) as HTMLAnchorElement;
    expect(techniqueId.href).toBe("https://attack.mitre.org/techniques/T1212/");
    expect(techniqueName.href).toBe("https://attack.mitre.org/techniques/T1212/");
    expect(screen.getByText("tool")).toBeInTheDocument();     // 工具 chip
    expect(screen.getByText("Mimikatz")).toBeInTheDocument();
    expect(document.body.textContent ?? "").toContain("derived from lockbit5");
    const attribution = screen.getByRole("link", { name: "Source: Ransomware.live" }) as HTMLAnchorElement;
    expect(attribution.href).toBe("https://www.ransomware.live/");
    vi.unstubAllGlobals();
  });

  it("只有团伙、没有 uses / derived-from 时团伙照常渲染(#1017;变异哨兵:团伙段不依赖技术与工具段)", async () => {
    vi.stubGlobal("fetch", routeFetch([], true, [rwGroup]));
    renderWithI18n(<ResultTable results={[obsDomain]} />);
    fireEvent.click(screen.getByText("evil.com"));
    expect(await screen.findByText("Related objects")).toBeInTheDocument();
    expect(screen.getByText("Group")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "akira" })).toBeInTheDocument();
    expect(screen.queryByText(/Techniques & tools/)).not.toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Source: Ransomware.live" })).toBeInTheDocument();
    vi.unstubAllGlobals();
  });

  it("关联对象段:技术与工具默认前 12 行,展开全部 / 收起(#1017)", async () => {
    const manyUses: RelatedObjectRef[] = Array.from({ length: 15 }, (_, i) => ({
      source: "ransomware_live",
      relationship_type: "uses",
      direction: "out",
      relationship_id: `relationship--u${i}`,
      object: {
        stix_type: "attack-pattern",
        stix_id: `attack-pattern--u${i}`,
        name: `Technique ${i + 1}`,
        description: null,
        first_seen: null,
        aliases: [],
        tool_types: [],
        external_references: [],
      },
    }));
    vi.stubGlobal("fetch", routeFetch([], true, [rwGroup, ...manyUses]));
    renderWithI18n(<ResultTable results={[obsDomain]} />);
    fireEvent.click(screen.getByText("evil.com"));
    expect(await screen.findByText("Techniques & tools (15)")).toBeInTheDocument();
    expect(screen.getAllByText(/^Technique \d+$/)).toHaveLength(12);
    expect(screen.queryByText("Technique 13")).not.toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: /Show all \(15\)/ }));
    expect(screen.getAllByText(/^Technique \d+$/)).toHaveLength(15);
    // 名字用「▾ Collapse」精确匹配,别撞低置信行的「Collapse low-confidence rows」
    fireEvent.click(screen.getByRole("button", { name: /▾ Collapse/ }));
    expect(screen.getAllByText(/^Technique \d+$/)).toHaveLength(12);
    vi.unstubAllGlobals();
  });

  it("related_objects 为空或缺失:没有关联对象段(#1017)", async () => {
    vi.stubGlobal("fetch", routeFetch([], true, []));
    const empty = renderWithI18n(<ResultTable results={[obsDomain]} />);
    fireEvent.click(screen.getByText("evil.com"));
    await screen.findByText("Intel evidence");
    expect(screen.queryByText("Related objects")).not.toBeInTheDocument();
    empty.unmount();
    vi.stubGlobal("fetch", routeFetch([]));   // 桩不给 related_objects(老后端形状)
    const missing = renderWithI18n(<ResultTable results={[obsDomain]} />);
    fireEvent.click(screen.getByText("evil.com"));
    await screen.findByText("Intel evidence");
    expect(screen.queryByText("Related objects")).not.toBeInTheDocument();
    missing.unmount();
    vi.unstubAllGlobals();
  });

  it("单键查询失败:没有关联对象段;旧「相关键暂不可用」代报行已删,失败由各段自理(#1017;#1103 R4)", async () => {
    vi.stubGlobal("fetch", routeFetch([], false));
    renderWithI18n(<ResultTable results={[obsDomain]} />);
    fireEvent.click(screen.getByText("evil.com"));
    // 旧「关联项」段的失败行不再存在(变异锚点:旧段少删一行本条红);
    // 解析记录段自己报「暂时取不到」,关系段由 RelationsSection 自理
    expect(await screen.findByText("Resolution records could not be loaded right now.")).toBeInTheDocument();
    expect(screen.queryByText("Related keys could not be loaded right now.")).not.toBeInTheDocument();
    expect(screen.queryByText("Related objects")).not.toBeInTheDocument();
    vi.unstubAllGlobals();
  });

  it("非 IP 单行:顶栏 STIX 导出可用,走 /api/stix/bundle?q=<键>(契约 §4)", async () => {
    const fetchMock = routeFetch([]);
    const downloads: string[] = [];
    const clickSpy = vi
      .spyOn(HTMLAnchorElement.prototype, "click")
      .mockImplementation(function (this: HTMLAnchorElement) { downloads.push(this.download); });
    const urlCreateSpy = vi.spyOn(URL, "createObjectURL").mockReturnValue("blob:stix-mock");
    const urlRevokeSpy = vi.spyOn(URL, "revokeObjectURL").mockImplementation(() => {});
    renderWithI18n(<ResultTable results={[obsDomain]} />);
    const btn = screen.getByRole("button", { name: /Export STIX/i });
    expect(btn).toBeEnabled();   // F1a 时禁用,F1b 接上统一端点后放开
    fireEvent.click(btn);
    await waitFor(() => expect(fetchMock).toHaveBeenCalledWith(
      "/api/stix/bundle?q=evil.com",
      { headers: { "x-ipradar-client": "web" } },
    ));
    await waitFor(() => expect(downloads).toEqual(["stix-evil.com-fcde8088.json"]));
    expect(urlRevokeSpy).toHaveBeenCalledWith("blob:stix-mock");
    clickSpy.mockRestore();
    urlCreateSpy.mockRestore();
    urlRevokeSpy.mockRestore();
    vi.unstubAllGlobals();
  });

  it("非 IP STIX 文件名:非安全字符换 - 连续 - 合并接 8 位摘要,查询参数照 encodeURIComponent(修批 P2-2)", async () => {
    const fetchMock = routeFetch([]);
    const downloads: string[] = [];
    const clickSpy = vi
      .spyOn(HTMLAnchorElement.prototype, "click")
      .mockImplementation(function (this: HTMLAnchorElement) { downloads.push(this.download); });
    vi.spyOn(URL, "createObjectURL").mockReturnValue("blob:stix-mock");
    vi.spyOn(URL, "revokeObjectURL").mockImplementation(() => {});
    renderWithI18n(<ResultTable results={[obsUrl]} />);
    fireEvent.click(screen.getByRole("button", { name: /Export STIX/i }));
    await waitFor(() => expect(fetchMock).toHaveBeenCalledWith(
      "/api/stix/bundle?q=http%3A%2F%2Fcdn.example.net%2Fa.js",
      expect.anything(),
    ));
    await waitFor(() => expect(downloads).toEqual(["stix-http-cdn.example.net-a.js-281a9940.json"]));
    clickSpy.mockRestore();
    vi.unstubAllGlobals();
  });

  it("非 IP STIX 文件名:http 环境(crypto.subtle 不存在)导出仍成功(修批追加:#985)", async () => {
    const fetchMock = routeFetch([]);
    const downloads: string[] = [];
    const clickSpy = vi
      .spyOn(HTMLAnchorElement.prototype, "click")
      .mockImplementation(function (this: HTMLAnchorElement) { downloads.push(this.download); });
    vi.spyOn(URL, "createObjectURL").mockReturnValue("blob:stix-mock");
    vi.spyOn(URL, "revokeObjectURL").mockImplementation(() => {});
    // 模拟局域网 http 自托管(非安全上下文):crypto.subtle 为 undefined
    const subtle = Object.getOwnPropertyDescriptor(globalThis.crypto, "subtle");
    Object.defineProperty(globalThis.crypto, "subtle", { value: undefined, configurable: true });
    try {
      renderWithI18n(<ResultTable results={[obsUrl]} />);
      fireEvent.click(screen.getByRole("button", { name: /Export STIX/i }));
      await waitFor(() => expect(fetchMock).toHaveBeenCalledWith(
        "/api/stix/bundle?q=http%3A%2F%2Fcdn.example.net%2Fa.js",
        expect.anything(),
      ));
      await waitFor(() => expect(downloads).toEqual(["stix-http-cdn.example.net-a.js-281a9940.json"]));
    } finally {
      if (subtle) Object.defineProperty(globalThis.crypto, "subtle", subtle);
      clickSpy.mockRestore();
      vi.unstubAllGlobals();
    }
  });

  it("非 IP STIX 文件名:尾码区分截断后同名——只差第 65 位之后字符的两个键文件名不同(修批追加:#985 变异哨兵)", async () => {
    const fetchMock = routeFetch([]);
    // 两个键只差第 101 个字符:截断线(slug 前 64 字,清洗后 “://”→“-” 前移 2 位)之后,
    // slug 完全相同,文件名只能靠尾哈希区分
    const keyA = `https://example.com/${"p".repeat(300)}`;
    const keyB = keyA.slice(0, 100) + "b" + keyA.slice(101);
    const downloads: string[] = [];
    const clickSpy = vi
      .spyOn(HTMLAnchorElement.prototype, "click")
      .mockImplementation(function (this: HTMLAnchorElement) { downloads.push(this.download); });
    const urlCreateSpy = vi.spyOn(URL, "createObjectURL").mockReturnValue("blob:stix-mock");
    const urlRevokeSpy = vi.spyOn(URL, "revokeObjectURL").mockImplementation(() => {});
    const mkRow = (key: string): ObservableResult => ({
      key,
      key_type: "url",
      raw: "(长 URL)",
      classifications: {},
      error: null,
    });
    const first = renderWithI18n(<ResultTable results={[mkRow(keyA)]} />);
    fireEvent.click(screen.getByRole("button", { name: /Export STIX/i }));
    await waitFor(() => expect(downloads.length).toBe(1));
    first.unmount();
    renderWithI18n(<ResultTable results={[mkRow(keyB)]} />);
    fireEvent.click(screen.getByRole("button", { name: /Export STIX/i }));
    await waitFor(() => expect(downloads.length).toBe(2));
    expect(downloads[0]).not.toBe(downloads[1]);
    expect(fetchMock).toHaveBeenCalledTimes(2);
    clickSpy.mockRestore();
    urlCreateSpy.mockRestore();
    urlRevokeSpy.mockRestore();
    vi.unstubAllGlobals();
  });

  it("非 IP STIX 文件名:300 字符 URL 键 → 文件名 < 100 字符且不含 / : ? #(修批 P2-2)", async () => {
    const longUrl: ObservableResult = {
      key: `https://cdn.example.net/${"p".repeat(276)}`,   // 300 字符
      key_type: "url",
      raw: "(长 URL)",
      classifications: {},
      error: null,
    };
    const fetchMock = routeFetch([]);
    const downloads: string[] = [];
    const clickSpy = vi
      .spyOn(HTMLAnchorElement.prototype, "click")
      .mockImplementation(function (this: HTMLAnchorElement) { downloads.push(this.download); });
    vi.spyOn(URL, "createObjectURL").mockReturnValue("blob:stix-mock");
    vi.spyOn(URL, "revokeObjectURL").mockImplementation(() => {});
    renderWithI18n(<ResultTable results={[longUrl]} />);
    fireEvent.click(screen.getByRole("button", { name: /Export STIX/i }));
    await waitFor(() => expect(downloads.length).toBe(1));
    const name = downloads[0]!;
    expect(name.length).toBeLessThan(100);
    expect(name).not.toMatch(/[:/?#]/);
    expect(name).toMatch(/^stix-.*\.json$/);
    expect(fetchMock).toHaveBeenCalledWith(`/api/stix/bundle?q=${encodeURIComponent(longUrl.key)}`, expect.anything());
    clickSpy.mockRestore();
    vi.unstubAllGlobals();
  });

  it("单查失败:旧「暂时取不到」代报职责移交,关系段走自己的端点照常渲染(修批 P2-1,#1103 R4)", async () => {
    const fetchMock = routeFetch([], false);
    vi.stubGlobal("fetch", fetchMock);
    renderWithI18n(<ResultTable results={[obsDomainWithEvidence]} />);
    fireEvent.click(screen.getByText("evil.com"));
    // 单查(lookupKey)500:证据段照常(行自带数据,不因查询失败消失)
    const panel = (await screen.findByText("Intel evidence")).closest("tr")!;
    expect(within(panel).getByText("Blacklist")).toBeInTheDocument();
    // 旧段失败文案不再出现;关系段不依赖单查,空组空态上屏
    expect(screen.queryByText("Related keys could not be loaded right now.")).not.toBeInTheDocument();
    expect(await screen.findByText("Relations")).toBeInTheDocument();
    expect(screen.getByText(/No related data found/)).toBeInTheDocument();
    // 确实发过单查请求(分得清「失败」与「没发」)
    expect(fetchMock).toHaveBeenCalledWith(
      expect.stringContaining("/api/lookup?q=evil.com"),
      expect.anything(),
    );
    vi.unstubAllGlobals();
  });

  it("单查失败缓存 10 秒过期:期内收起再展开不重发,过 11 秒重发(终审 P2-6;断言走解析记录段失败行,#1103 R4 起旧关联项失败行已删)", async () => {
    const fetchMock = routeFetch([], false);
    renderWithI18n(<ResultTable results={[obsDomainWithEvidence]} />);
    // 面板展开后键在行内与面板各出现一次,getByText 会撞多元素——用行元素
    // 的键盘路径(Enter 展开 / Space 收起,U3)控制开合。
    const row = screen.getByText("evil.com").closest("tr")!;
    fireEvent.keyDown(row, { key: "Enter" });
    await screen.findByText("Resolution records could not be loaded right now.");
    fireEvent.keyDown(row, { key: " " });                   // 收起
    await waitFor(() => expect(screen.queryByText("Intel evidence")).not.toBeInTheDocument());
    const lookupCalls = () =>
      fetchMock.mock.calls.filter(([u]) => String(u).includes("/api/lookup?q=evil.com")).length;
    expect(lookupCalls()).toBe(1);

    vi.useFakeTimers();
    try {
      // 10 秒内(用例换新缓存、未过期):再展开不发请求。初值惰性取自
      // 缓存(同步渲染 failed 态),无异步可等——直接断言。
      fireEvent.keyDown(row, { key: "Enter" });              // 再展开
      expect(screen.getByText("Resolution records could not be loaded right now.")).toBeInTheDocument();
      expect(lookupCalls()).toBe(1);
      fireEvent.keyDown(row, { key: " " });                  // 收起

      // 过 11 秒:失败条目失效,再展开重新请求(删 getCachedLookup 的
      // 过期判断本条红,变异③)。假定时器下不能再用 findBy/waitFor
      // (waitFor 的轮询定时器被冻结),act 冲微任务后同步断言。
      await act(async () => { vi.advanceTimersByTime(11_000); });
      fireEvent.keyDown(row, { key: "Enter" });              // 再展开
      await act(async () => {});
      expect(screen.getByText("Resolution records could not be loaded right now.")).toBeInTheDocument();
      expect(lookupCalls()).toBe(2);
    } finally {
      vi.useRealTimers();
    }
    vi.unstubAllGlobals();
  });

  it("没有 onRelatedKeyQuery:关系条目是纯文本 span 不是按钮(修批 P2-4,#1103 R4)", async () => {
    vi.stubGlobal("fetch", routeFetch([], true, undefined, false, SUBDOMAIN_OF_RELATED));
    renderWithI18n(<ResultTable results={[obsDomain]} />);
    fireEvent.click(screen.getByText("evil.com"));
    expect(await screen.findByText(/example\.com/)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /example\.com/ })).not.toBeInTheDocument();
    vi.unstubAllGlobals();
  });

  it("非 IP 行带证据:判定/标签列照常显示(不只空 classifications 夹具)", () => {
    renderWithI18n(<ResultTable results={[obsDomainWithEvidence]} />);
    const row = screen.getByText("evil.com").closest("tr")!;
    // 判定列:worst verdict 芯片「Malicious 80」(threatSummary 本地推导)
    expect(within(row).getByText("Malicious")).toBeInTheDocument();
    expect(within(row).getByText("80")).toBeInTheDocument();
    // 标签列:classifications 芯片「Blacklist」(detected && confidence > 0)
    expect(within(row).getByText("Blacklist")).toBeInTheDocument();
  });

  it("非排序列表头不可聚焦(无动作不挂 tabIndex);其余列头可聚焦不变(#1018:域名 · URL 视图)", () => {
    renderWithI18n(<ResultTable results={[ipA, obsDomain]} />);
    fireEvent.click(screen.getByRole("tab", { name: "Domain · URL 1" }));
    const typeHeader = screen.getByRole("columnheader", { name: "Type" });
    expect(typeHeader.getAttribute("tabindex")).toBeNull();
    expect(screen.getByRole("columnheader", { name: "Query" }).getAttribute("tabindex")).toBe("0");
  });

  it("筛选只作用于当前视图(#1018):域名 · URL 视图内匹配规范键与原串;输入 IP 出「没有匹配」不跳回 IP 行", () => {
    renderWithI18n(<ResultTable results={[ipA, obsDomain, obsUrl]} />);
    fireEvent.click(screen.getByRole("tab", { name: "Domain · URL 2" }));
    const filter = screen.getByPlaceholderText("Filter by domain, URL...");
    fireEvent.change(filter, { target: { value: "EVIL.com" } });
    expect(screen.getByText("evil.com")).toBeInTheDocument();          // 原串命中规范键行
    expect(screen.queryByText("http://cdn.example.net/a.js")).not.toBeInTheDocument();
    fireEvent.change(filter, { target: { value: "cdn.example.net" } });
    expect(screen.getByText("http://cdn.example.net/a.js")).toBeInTheDocument();  // 规范键命中
    expect(screen.queryByText("evil.com")).not.toBeInTheDocument();
    // 在域名视图里输入一个 IP:出「没有匹配」,而不是跳回 IP 行
    fireEvent.change(filter, { target: { value: "8.8.8.8" } });
    expect(screen.getByText("No results matching \"8.8.8.8\"")).toBeInTheDocument();
    expect(screen.queryByText("8.8.8.8")).not.toBeInTheDocument();
  });
});

// ── #1018(#678 刀 B):三视图 ──
const shaHash: ObservableResult = {
  key: "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
  key_type: "hash",
  raw: "(sha256)",
  classifications: {},
  error: null,
};

describe("ResultTable three views (#1018)", () => {
  beforeEach(() => { resetLookupKeyCache(); resetRelatedCache(); });

  it("域名 · URL 视图:域名在前 URL 在后,两组都有行时两条组标题;URL 三列 = urlParts 结果", () => {
    const { container } = renderWithI18n(<ResultTable results={[ipA, obsUrl, obsDomain]} />);
    fireEvent.click(screen.getByRole("tab", { name: "Domain · URL 2" }));
    expect(screen.getByRole("columnheader", { name: "Host" })).toBeInTheDocument();
    expect(screen.getByRole("columnheader", { name: "Path" })).toBeInTheDocument();
    expect(screen.getByRole("columnheader", { name: "Query string" })).toBeInTheDocument();
    // 行序:组标题(域名) → 域名行 → 组标题(URL) → URL 行(变异哨兵:反转会红)
    const rows = Array.from(container.querySelectorAll("tbody tr")).map((tr) => tr.textContent ?? "");
    expect(rows).toHaveLength(4);
    expect(rows[0]).toContain("Domains 1");
    expect(rows[1]).toContain("evil.com");
    expect(rows[2]).toContain("URLs 1");
    expect(rows[3]).toContain("http://cdn.example.net/a.js");
    const urlRow = screen.getByText("http://cdn.example.net/a.js").closest("tr")!;
    expect(within(urlRow).getByText("cdn.example.net")).toBeInTheDocument();
    expect(within(urlRow).getByText("/a.js")).toBeInTheDocument();
    // 查询串为空 → -(修批 P2-4:URL 行恰好 5 个 —— 查询串 / 判定 / 标签 / 首见 / 末见)
    expect(within(urlRow).getAllByText("-").length).toBe(5);
  });

  it("只有域名没有 URL(或反之):没有组标题;单种类无标签", () => {
    renderWithI18n(<ResultTable results={[obsDomain, obsDomainWithEvidence]} />);
    expect(screen.queryByText(/^Domains /)).not.toBeInTheDocument();
    expect(screen.queryByText(/^URLs /)).not.toBeInTheDocument();
    expect(screen.queryByRole("tablist")).not.toBeInTheDocument();
    expect(screen.getAllByText("evil.com").length).toBe(2);
  });

  it("文件哈希视图:算法列取键前缀大写;对不上前缀写 -;没有类型列", () => {
    renderWithI18n(<ResultTable results={[shaHash, obsHash]} />);
    expect(screen.getByRole("columnheader", { name: "Algorithm" })).toBeInTheDocument();
    expect(screen.getByText("SHA256")).toBeInTheDocument();
    const row = screen.getByText("d41d8cd98f00b204e9800998ecf8427e").closest("tr")!;
    // 修批 P2-4:恰好 5 个 -(算法 / 判定 / 标签 / 首见 / 末见);旧 ≥1 在算法格
    // 渲染成空白时照绿,钉不住「对不上前缀写 -」
    expect(within(row).getAllByText("-").length).toBe(5);
    expect(screen.queryByRole("columnheader", { name: "Type" })).not.toBeInTheDocument();
  });

  it("颜色(#1018):选中标签带该种类变量;展开面板区块带对应变量(URL/域名=domain、哈希=hash)", async () => {
    vi.stubGlobal("fetch", routeFetch([]));
    const { container } = renderWithI18n(<ResultTable results={[obsDomain, shaHash]} />);
    fireEvent.click(screen.getByRole("tab", { name: "Domain · URL 1" }));
    expect(screen.getByRole("tab", { name: "Domain · URL 1" }).className).toContain("bg-(--kind-domain)");
    // 展开 → 详情区块渐变起点带 --kind-domain
    fireEvent.click(screen.getByText("evil.com"));
    await screen.findByText("Intel evidence");
    expect(container.querySelector('[class*="from-(--kind-domain)"]')).not.toBeNull();
    fireEvent.click(screen.getByRole("tab", { name: "File hash 1" }));
    expect(screen.getByRole("tab", { name: "File hash 1" }).className).toContain("bg-(--kind-hash)");
    fireEvent.click(screen.getByTitle(shaHash.key));   // 修批:哈希首列 title = 完整规范键(原是原串)
    expect(container.querySelector('[class*="from-(--kind-hash)"]')).not.toBeNull();
    vi.unstubAllGlobals();
  });

  // ── #1018 评审修批(B1)──

  it("换批回退(修批 P2-3):渲染期派生——没点过标签时始终用「第一个有行种类」(旧实现停在自动落的视图,本条先红)", () => {
    const { rerender } = renderWithI18n(<ResultTable results={[obsDomain]} />);
    // 单种类:自动落域名 · URL,无标签
    expect(screen.getByText("evil.com")).toBeInTheDocument();
    expect(screen.queryByRole("tablist")).not.toBeInTheDocument();
    // IP 行回来(用户从未点过标签)→ 回到 IP 视图(顺序 IP → 域名 · URL → 文件哈希)
    rerender(<ResultTable results={[ipA, obsDomain]} />);
    expect(screen.getByText("8.8.8.8")).toBeInTheDocument();
    expect(screen.queryByText("evil.com")).not.toBeInTheDocument();
    expect(screen.getByRole("tab", { name: "IP 1" })).toHaveAttribute("aria-selected", "true");
  });

  it("换批回退(修批 P2-3):从 [ipA, obsDomain] 换成 [obsDomain, shaHash] 落到域名 · URL 且 IP 标签消失", () => {
    const { rerender } = renderWithI18n(<ResultTable results={[ipA, obsDomain]} />);
    rerender(<ResultTable results={[obsDomain, shaHash]} />);
    expect(screen.getByRole("tab", { name: "Domain · URL 1" })).toHaveAttribute("aria-selected", "true");
    expect(screen.queryByRole("tab", { name: "IP 1" })).not.toBeInTheDocument();
    expect(screen.getByText("evil.com")).toBeInTheDocument();
    expect(screen.queryByText(shaHash.key)).not.toBeInTheDocument();
  });

  it("哈希视图首列:预算 72 字、xl 起放宽到 34rem、title 给完整规范键(修批主会话看图项)", () => {
    renderWithI18n(<ResultTable results={[shaHash]} />);
    const span = screen.getByText(shaHash.key);
    expect(span).toHaveClass("xl:max-w-[34rem]");
    // title = 完整规范键(旧实现给原串;窄断点仍截断,宽断点 71 字全显)
    expect(span).toHaveAttribute("title", shaHash.key);
  });

  it("域名 · URL 视图主机/路径/查询串三列不折行、7rem 上限截断、title 给完整值(修批主会话看图项)", () => {
    renderWithI18n(<ResultTable results={[obsUrl]} />);
    const host = screen.getByText("cdn.example.net");
    expect(host).toHaveClass("whitespace-nowrap", "truncate", "max-w-[7rem]");
    expect(host).toHaveAttribute("title", "cdn.example.net");
    expect(screen.getByText("/a.js")).toHaveClass("whitespace-nowrap", "truncate");
    expect(screen.getByText("/a.js")).toHaveAttribute("title", "/a.js");
  });

  it("分页按数据行算,组标题不占页容量、不计进 total(修批 P2-5)", () => {
    const domains = Array.from({ length: 30 }, (_, i) => ({
      ...obsDomain, key: `d${i}.example.com`, raw: `D${i}.Example.COM`,
    }));
    const urls = Array.from({ length: 22 }, (_, i) => ({
      ...obsUrl, key: `http://u${i}.example.net/a`, raw: `HTTP://U${i}.Example.NET/A`,
    }));
    renderWithI18n(<ResultTable results={[...domains, ...urls]} />);
    // 52 条数据行,页大小 50:total = 52(旧实现把两条组标题算成 54,本条先红)
    expect(screen.getByText("1–50 / 52")).toBeInTheDocument();
    // 第二页:剩 2 条 URL 行(urls[20]/[21]),页内仍插 URL 组标题(数据行分页,标题页内派生)
    fireEvent.click(screen.getByRole("button", { name: "Next page" }));
    expect(screen.getByText("URLs 22")).toBeInTheDocument();
    expect(screen.getByText("http://u20.example.net/a")).toBeInTheDocument();
    expect(screen.getByText("http://u21.example.net/a")).toBeInTheDocument();
  });

  it("筛选计数分母 = 当前视图行数(修批 P2-6);IP 视图分母仍是整批", () => {
    renderWithI18n(<ResultTable results={[ipA, ipB, obsDomain, obsUrl]} />);
    fireEvent.click(screen.getByRole("tab", { name: "Domain · URL 2" }));
    fireEvent.change(screen.getByPlaceholderText("Filter by domain, URL..."), { target: { value: "evil" } });
    expect(screen.getByText("1 of 2")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("tab", { name: "IP 2" }));
    fireEvent.change(screen.getByPlaceholderText("Filter by IP, org, country, range..."), { target: { value: "8.8.8.8" } });
    expect(screen.getByText("1 of 4")).toBeInTheDocument();
  });

  it("单视图(kinds<2)时表格容器不挂 role=tabpanel / id(修批 P2-8)", () => {
    const { container } = renderWithI18n(<ResultTable results={[obsDomain, obsDomainWithEvidence]} />);
    expect(container.querySelector("[role='tabpanel']")).toBeNull();
  });

  it("排序之后域名组和 URL 组仍各自连续、域名在前(评审备注 12)", () => {
    const { container } = renderWithI18n(<ResultTable results={[obsUrl, ipA, obsDomain]} />);
    fireEvent.click(screen.getByRole("tab", { name: "Domain · URL 2" }));
    // 升序;再点一次降序(URL 键排在域名前)。选中列头带排序箭头 → 可及名 "Query↑",
    // 用 /Query(↑|↓)?$/ 两发都钉住(「Query string」带空格不匹配)
    fireEvent.click(screen.getByRole("columnheader", { name: /^Query(↑|↓)?$/ }));
    fireEvent.click(screen.getByRole("columnheader", { name: /^Query(↑|↓)?$/ }));
    // 降序下 sorted = [URL, 域名],但组序不变:域名组在前、各组连续
    const rows = Array.from(container.querySelectorAll("tbody tr")).map((tr) => tr.textContent ?? "");
    expect(rows).toHaveLength(4);
    expect(rows[0]).toContain("Domains 1");
    expect(rows[1]).toContain("evil.com");
    expect(rows[2]).toContain("URLs 1");
    expect(rows[3]).toContain("http://cdn.example.net/a.js");
  });

  it("单键查询响应缺 resolver 键:按「未配置解析器」显示,不白屏(修批守卫,#1019)", async () => {
    vi.stubGlobal("fetch", routeFetch([], true, undefined, true));
    renderWithI18n(<ResultTable results={[obsDomain]} />);
    fireEvent.click(screen.getByText("evil.com"));
    expect(await screen.findByText("Resolver not configured")).toBeInTheDocument();
    vi.unstubAllGlobals();
  });
});

// --- #1320(#1308 评审尾巴 P2-2/P2-3):排序实际顺序钉死用例 ---
// #1308 把 sorted useMemo 从「逐对现场调取值函数」改成「先算排序键再比较」,
// 当时「顺序与改前相同」只靠读代码确认;这两条用例把行为钉进测试。
const hashGroup1320: ClassificationAssessment = {
  type: "c2_server", verdict: "malicious", detected: true, confidence: null,
  algorithm: "none", corroborated: true, reporter_total: 1,
  verdict_conflict: false, has_archive: false, malware_names: ["win.vidar"],
  details: [{ source: "threatfox", verdict: "malicious", reliability: 0.8 }],
  sources: [{ source: "threatfox", value: true, reliability: 0.8, authoritative: false }],
};
const scoredRow = (ip: string, conf: number): LookupResult => ({
  ip, country: mf("US", conf), city: mf("X", conf), asn: mf(64500, conf),
  as_name: mf("Example", conf), ip_range: mf("203.0.113.0/24", conf),
  is_isp: false, classifications: {},
});
const hashUnscored: ObservableResult = {
  key: "d41d8cd98f00b204e9800998ecf8427e",
  key_type: "hash",
  raw: "D41D8CD98F00B204E9800998ECF8427E",
  classifications: { c2_server: hashGroup1320 },
  conclusion: "malicious",
  reporting_source_count: 1,
  error: null,
};

function ipRowOrder(ips: string[] = ["203.0.113.4", "203.0.113.9"]): string[] {
  // 按 DOM 行序(不按查找顺序):单趟扫行,行文本里含哪个 IP 就记哪个。
  const order: string[] = [];
  screen.getAllByRole("row").forEach((r, i) => {
    const hit = ips.find((ip) => r.textContent?.includes(ip));
    if (hit) order.push(`${hit}@${i}`);
  });
  return order;
}

describe("低置信优先实际顺序 (#1320,#1308 尾巴 P2-3)", () => {
  it("开低置信优先后,两行有分数的行按分数升序;不打分的哈希行单独走哈希视图(输入顺序故意倒着给)", () => {
    // 行形状说明:#1018 起结果表按种类分流三视图,哈希行只在「文件哈希」
    // 视图出现,IP 视图的排序面 = 有分数的行;哈希行不打分(lowestConfidence
    // 回 null,排序键 null → ∞)在排序里永远落在有分数的行后面——这一面由
    // scripts/bench_resulttable_sort.mts 在 5 万行合成批上逐行校验(哈希行
    // 全部落在队尾),本用例钉住组件真实 DOM 里「有分数行升序 + 哈希行不混进
    // IP 视图」的实际顺序。
    renderWithI18n(<ResultTable results={[scoredRow("203.0.113.9", 80), scoredRow("203.0.113.4", 20), hashUnscored]} />);
    fireEvent.click(screen.getByRole("button", { name: /Low confidence first/i }));
    // 20 分行应排在 80 分行前面(输入是 80 在前,升序说明真的按分数排了)
    const order = ipRowOrder();
    expect(order).toEqual(["203.0.113.4@1", "203.0.113.9@2"]);
    // 哈希行不打分,不混进 IP 视图;切到哈希视图仍渲染
    expect(screen.queryByText(/d41d8cd98f00b204e9800998ecf8427e/i)).not.toBeInTheDocument();
    fireEvent.click(screen.getByRole("tab", { name: /File hash 1/i }));
    expect(screen.getByText(/d41d8cd98f00b204e9800998ecf8427e/i)).toBeInTheDocument();
  });
});

describe("混合类型比较 (#1320,#1308 尾巴 P2-3)", () => {
  it("ASN 列一行数字一行字符串:字符串 ASN 取值落 0,升序时排最前,升序/降序都确定不崩", () => {
    // LookupResult.asn.value 允许 number | string(api.ts),真实批里两种都有;
    // 组件 fieldValue 的 asn 分支把字符串落成数字 0,两边都是数字,比较器走
    // 相减,这是数字比较,换机器不变。钉住升序时字符串行(取值 0)排最前、
    // 降序互为倒序(decorate 版预计算键后同一比较器,行为不变)。
    const numAsn: LookupResult = { ...scoredRow("203.0.113.1", 90), asn: mf(64500, 90) };
    const strAsn: LookupResult = { ...scoredRow("203.0.113.2", 90), asn: mf("AS64500", 90) };
    renderWithI18n(<ResultTable results={[strAsn, numAsn]} />);
    const th = screen.getByRole("columnheader", { name: /^ASN/ });
    // 字符串 ASN 取值落 0,0 小于 64500,所以升序 = 字符串行在前,与 ICU 无关。
    fireEvent.click(th);
    expect(ipRowOrder(["203.0.113.1", "203.0.113.2"]).map((s) => s.split("@")[0])).toEqual(["203.0.113.2", "203.0.113.1"]);
    fireEvent.click(th);
    expect(ipRowOrder(["203.0.113.1", "203.0.113.2"]).map((s) => s.split("@")[0])).toEqual(["203.0.113.1", "203.0.113.2"]);
    expect(th).toHaveAttribute("aria-sort", "descending");
  });
});

// P2-1(review-1473):#1447 属性槽的芯片出现在结果表行里(设计稿 §4「前端
// (PR B)」:结果表:新槽的芯片出现在行里)。行芯片与详情面板走同一构造器
// assetChips;悬停 title = 来源名。#678 F1a 起 ResultTable 收非 IP 行。
describe("ResultTable observable row asset chips (#1447)", () => {
  const domainResult: ObservableResult = {
    key: "example.com",
    key_type: "domain",
    raw: "example.com",
    classifications: {},
    attributes: { domain_reg_date: [{ source: "smet_nrd", value: "2026-12-19" }] },
    error: null,
  };

  it("domain row with domain_reg_date shows Registered chip with the date in the tags column; hover title is the source", () => {
    renderWithI18n(<ResultTable results={[domainResult]} />);
    const chip = screen.getByText("Registered");
    expect(chip).toBeInTheDocument();
    expect(screen.getByText("2026-12-19")).toBeInTheDocument();
    // 悬停来源名:AssetChip 渲染成带 title 的元素(detail = 来源)
    expect(chip.closest("[title]")).toHaveAttribute("title", "smet_nrd");
  });
});

// --- #2195 P1 行记忆化回归(评审 R1-3 / R2-1):探针 = translate 调用计数
// (任何组件体渲染都会经 t 触发 translate;ResultTable 表头在函数体里直接调 t)
// + threatSummary 调用计数(IpRow / ObservableRow 每次行体渲染各调一次)。
// 用例一:同 props 重渲染,ResultTable 的 memo 整个跳过,两个计数都不动;
// 去掉 ResultTable 的 memo 后表体重走 → translate 计数上涨(证红)。
// 用例二(#2195 P1 R2-1):mount 后 rerender 传 streaming,props 变了表体
// 必重渲染(translate 上涨,当活性证明);results 数组与行对象引用没变,
// memo(IpRow) 应拦住行体 → threatSummary 计数不动;去掉 memo(IpRow) 应红。
// 用例三(R3-5):同用例二但走非 IP 视图(域名行 → ObservableRow),
// memo(ObservableRow) 也得有自己的红路;去掉 memo(ObservableRow) 应红。
describe("P1 行记忆化 (#2195):重渲染不重渲染表与行", () => {
  afterEach(() => vi.restoreAllMocks());

  it("rerender with identical props leaves table and row render counts unchanged", () => {
    const translateSpy = vi.spyOn(translateModule, "translate");
    const summarySpy = vi.spyOn(threatDisplayModule, "threatSummary");
    const results = [ipA, lowConf];
    const view = renderWithI18n(<ResultTable results={results} />);
    // 活性守卫(R2-1):探针确实挂上了,0→0 的假绿先排除
    expect(translateSpy.mock.calls.length).toBeGreaterThan(0);
    expect(summarySpy.mock.calls.length).toBeGreaterThan(0);
    const translateAfterMount = translateSpy.mock.calls.length;
    const summaryAfterMount = summarySpy.mock.calls.length;
    view.rerender(<ResultTable results={results} />);
    expect(translateSpy.mock.calls.length).toBe(translateAfterMount);
    expect(summarySpy.mock.calls.length).toBe(summaryAfterMount);
    // 表仍在:行没被卸载,重渲染只是被 memo 拦住
    expect(screen.getByText("8.8.8.8")).toBeInTheDocument();
  });

  it("rerender with streaming re-renders the table but not memoized rows (red without memo(IpRow))", () => {
    const translateSpy = vi.spyOn(translateModule, "translate");
    const summarySpy = vi.spyOn(threatDisplayModule, "threatSummary");
    const results = [ipA, lowConf];
    const view = renderWithI18n(<ResultTable results={results} />);
    // 活性守卫(R3-2):mount 时 spy 确实调到了,0→0 的假绿先排除
    expect(summarySpy.mock.calls.length).toBeGreaterThan(0);
    const translateAfterMount = translateSpy.mock.calls.length;
    const summaryAfterMount = summarySpy.mock.calls.length;
    view.rerender(<ResultTable results={results} streaming />);
    // 活性证明:props 变了,表体确实重新渲染了
    expect(translateSpy.mock.calls.length).toBeGreaterThan(translateAfterMount);
    // 行对象引用没变,memo(IpRow) 应拦住行体,threatSummary 不再被调
    expect(summarySpy.mock.calls.length).toBe(summaryAfterMount);
    expect(screen.getByText("8.8.8.8")).toBeInTheDocument();
  });

  it("rerender with streaming re-renders the table but not memoized observable rows (red without memo(ObservableRow))", () => {
    const translateSpy = vi.spyOn(translateModule, "translate");
    const summarySpy = vi.spyOn(threatDisplayModule, "threatSummary");
    // 域名行走 ObservableRow(R3-5):非 IP 视图的行 memo 是本 PR 引入的,
    // 它自己的红路要单独证,不能靠 IP 视图的用例代劳。
    const results: ObservableResult[] = [{
      key: "example.com", key_type: "domain", raw: "example.com",
      classifications: {}, attributes: {}, error: null,
    }];
    const view = renderWithI18n(<ResultTable results={results} />);
    // 活性守卫:mount 时 ObservableRow 体调到了 threatSummary
    expect(summarySpy.mock.calls.length).toBeGreaterThan(0);
    const translateAfterMount = translateSpy.mock.calls.length;
    const summaryAfterMount = summarySpy.mock.calls.length;
    view.rerender(<ResultTable results={results} streaming />);
    // 活性证明:props 变了,表体确实重新渲染了
    expect(translateSpy.mock.calls.length).toBeGreaterThan(translateAfterMount);
    // 行对象引用没变,memo(ObservableRow) 应拦住行体,threatSummary 不再被调
    expect(summarySpy.mock.calls.length).toBe(summaryAfterMount);
    expect(screen.getByText("example.com")).toBeInTheDocument();
  });
});
