import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { screen, within, fireEvent } from "@testing-library/react";
import { renderWithI18n } from "../../test/i18nTestUtils";
import { IpDetailPanel } from "../IpDetailPanel";
import { resetRelatedCache } from "../relatedCache";
import { setReverseCooldown } from "../reverseLookup";
import type { LookupResult, RelatedLookupResponse } from "../../api";

// #1055 R3:IpDetailPanel 挂载即经 RelationsSection 发 GET /api/lookup/related
// (共享匿名限流桶)。本文件原先无 fetch 桩:Node 22 + jsdom 下未桩的相对地址
// fetch 会抛 TypeError,还会把 "8.8.8.8" 写进模块级失败记账污染后续用例。
// 统一桩成 3 个空组的合法回应,不动任何旧断言;模块级缓存 / 冷却每用例复位。
const emptyRelated: RelatedLookupResponse = {
  key: { type: "ipv4", value: "8.8.8.8", raw: "8.8.8.8" },
  groups: [
    { kind: "resolved-by", status: "off", source_kind: "dns", returned: 0, items: [] },
    { kind: "urls-at", status: "not_applicable", source_kind: "revindex", returned: 0, items: [] },
    { kind: "family", status: "ok", source_kind: "revindex", total: 0, returned: 0, items: [] },
  ],
};

beforeEach(() => {
  resetRelatedCache();
  setReverseCooldown(0);
  vi.stubGlobal("fetch", vi.fn((input: RequestInfo | URL) => {
    const url = String(input);
    if (url.startsWith("/api/lookup/related")) {
      return Promise.resolve({ ok: true, json: async () => emptyRelated });
    }
    return Promise.resolve({ ok: true, json: async () => ({}) });
  }));
});

afterEach(() => {
  vi.unstubAllGlobals();
});

const mf = <T,>(value: T, confidence = 95) => ({
  value, confidence, algorithm: "cascade" as const,
  sources: [{ source: "geo", value, reliability: 0.9, authoritative: true }],
});

const r: LookupResult = {
  ip: "8.8.8.8",
  country: mf("US"),
  city: mf("Mountain View"),
  asn: mf(15169),
  as_name: mf("Google"),
  ip_range: mf("8.8.8.0/24"),
  is_isp: true,
  classifications: {
    c2_server: {
      type: "c2_server", verdict: "malicious", detected: true, confidence: 92,
      algorithm: "corroboration", corroborated: true, reporter_total: 3,
      verdict_conflict: false, has_archive: false, malware_names: ["win.vidar"],
      details: [{ source: "otx", verdict: "malicious", reliability: 0.9 }], sources: [],
    },
  },
  attributes: {},
};

describe("IpDetailPanel", () => {
  it("renders Z1 identity fields", () => {
    renderWithI18n(<IpDetailPanel r={r} />);
    expect(screen.getByText("Country")).toBeInTheDocument();
    // FieldDetail renders the value both in the header row and in each source row;
    // the mf() fixture reuses the same value for both, so use getAllByText here.
    expect(screen.getAllByText("US")[0]).toBeInTheDocument();
    expect(screen.getByText("ASN")).toBeInTheDocument();
    expect(screen.getByText("Operator")).toBeInTheDocument();
    expect(screen.getByText("Range")).toBeInTheDocument();
  });

  it("renders the 威胁明细 section with the classification block", () => {
    renderWithI18n(<IpDetailPanel r={r} />);
    expect(screen.getByText("Threat details")).toBeInTheDocument();
    expect(screen.getByText("C2")).toBeInTheDocument();
    expect(screen.getByText(/3 reporters/)).toBeInTheDocument();
  });

  // 详情增量票 4:跨组最早首见/最晚末见小字,放威胁明细块标题旁
  it("renders cross-group earliest first seen / latest last seen beside the section title", () => {
    const withDates: LookupResult = {
      ...r,
      classifications: {
        c2_server: { ...r.classifications.c2_server,
          detail_first_seen: "2026-01-05T08:30:00", detail_last_seen: "2026-06-01T00:00:00" },
        malware: { type: "malware", verdict: "malicious", detected: true, confidence: 80,
          algorithm: "corroboration", corroborated: false, reporter_total: 1,
          verdict_conflict: false, has_archive: false, malware_names: [],
          detail_first_seen: "2025-12-01T00:00:00", detail_last_seen: "2026-07-12T00:00:00",
          details: [], sources: [] },
      },
    };
    renderWithI18n(<IpDetailPanel r={withDates} />);
    expect(screen.getByText(/Earliest first seen 2025-12-01/)).toBeInTheDocument();
    expect(screen.getByText(/Latest last seen 2026-07-12/)).toBeInTheDocument();
    // 到天:完整 ISO 时刻不上屏
    expect(screen.queryByText(/08:30:00/)).toBeNull();
  });

  it("renders no cross-group dates when no classification carries summary keys", () => {
    renderWithI18n(<IpDetailPanel r={r} />);
    expect(screen.queryByText(/Earliest first seen/)).toBeNull();
    expect(screen.queryByText(/Latest last seen/)).toBeNull();
  });

  it("shows 未命中 when there are no classifications", () => {
    const clean = { ...r, classifications: {} };
    renderWithI18n(<IpDetailPanel r={clean} />);
    expect(screen.getByText("No hits")).toBeInTheDocument();
  });

  it("renders city row between country and ASN with zh suffix", () => {
    const withCity: LookupResult = {
      ...r,
      city: mf("Mountain View"),
      city_zh: "山景城",
    };
    renderWithI18n(<IpDetailPanel r={withCity} />);
    expect(screen.getByText("City")).toBeInTheDocument();
    expect(screen.getAllByText("Mountain View").length).toBeGreaterThan(0);
    expect(screen.getByText("· 山景城")).toBeInTheDocument();
    const rows = screen.getAllByText(/Mountain View/);
    const countryIdx = screen.getByText("Country").compareDocumentPosition(
      screen.getByText("City"),
    ) & Node.DOCUMENT_POSITION_FOLLOWING;
    expect(countryIdx).toBeTruthy();
    expect(rows.length).toBeGreaterThan(0);
  });

  it("groups divergent answers with counts, winner first (single row asserts)", () => {
    const grouped: LookupResult = {
      ...r,
      country: {
        value: "CN", confidence: 75, algorithm: "voting",
        sources: [
          { source: "cn_isp", value: "CN", reliability: 0.85, authoritative: false },
          { source: "geolite", value: "CN", reliability: 0.85, authoritative: false },
          { source: "iptoasn", value: "CN", reliability: 0.8, authoritative: false },
          { source: "other", value: "US", reliability: 0.4, authoritative: false },
        ],
      },
    };
    renderWithI18n(<IpDetailPanel r={grouped} />);
    expect(screen.getByText("CN (3)")).toBeInTheDocument();
    expect(screen.getByText("US (1)")).toBeInTheDocument();
  });

  it("renders logodds alternatives posteriors next to each group", () => {
    const logodds: LookupResult = {
      ...r,
      country: {
        value: "HK", confidence: 46, algorithm: "logodds",
        sources: [
          { source: "s1", value: "HK", reliability: 0.66, authoritative: false },
          { source: "s2", value: "HK", reliability: 0.66, authoritative: false },
          { source: "s3", value: "US", reliability: 0.66, authoritative: false },
          { source: "s4", value: "US", reliability: 0.66, authoritative: false },
        ],
        alternatives: [
          { value: "HK", probability: 45.8 },
          { value: "US", probability: 45.8 },
        ],
      },
    };
    renderWithI18n(<IpDetailPanel r={logodds} />);
    expect(screen.getByText("HK (2)")).toBeInTheDocument();
    expect(screen.getByText("US (2)")).toBeInTheDocument();
    expect(screen.getAllByText("45.8%").length).toBe(2);
  });

  it("does not group when single valid source", () => {
    renderWithI18n(<IpDetailPanel r={r} />);
    expect(screen.queryByText(/\(\d\)/)).toBeNull();
  });
});

describe("IpDetailPanel abuse_contact 下挂行 (context sub-lines)", () => {
  const withAbuse = (context?: Record<string, string>): LookupResult => ({
    ...r,
    abuse_contact: {
      value: "abuse@dxc.com", confidence: 85, algorithm: "authority",
      sources: [
        { source: "rir_abuse", value: "abuse@dxc.com", reliability: 0.85, authoritative: true },
      ],
      context: context ?? null,
    },
  });

  it("renders four labeled sub-lines with timestamps sliced to YYYY-MM-DD", () => {
    renderWithI18n(
      <IpDetailPanel
        r={withAbuse({
          contact_name: "DXC Technology Abuse-C Team",
          notify: "ipaddr@dxc.com",
          created: "2002-06-19T09:53:29Z",
          last_modified: "2025-02-13T15:47:12Z",
        })}
      />,
    );
    expect(screen.getByText("Abuse Contact")).toBeInTheDocument();
    expect(screen.getByText("Contact: DXC Technology Abuse-C Team")).toBeInTheDocument();
    expect(screen.getByText("Notify: ipaddr@dxc.com")).toBeInTheDocument();
    expect(screen.getByText("Registered: 2002-06-19")).toBeInTheDocument();
    expect(screen.getByText("Last Maintained: 2025-02-13")).toBeInTheDocument();
    // 时间戳截断钉死:完整 ISO 串不得出现在任何文本节点
    expect(screen.queryByText(/09:53:29/)).toBeNull();
    expect(screen.queryByText(/15:47:12/)).toBeNull();
  });

  it("renders the registry description sub-line when descr is in context (详情增量 1)", () => {
    renderWithI18n(
      <IpDetailPanel r={withAbuse({ descr: "Research and development network" })} />,
    );
    expect(screen.getByText("Registry description: Research and development network")).toBeInTheDocument();
    // 中文标签映射同键
    renderWithI18n(
      <IpDetailPanel r={withAbuse({ descr: "科研与开发网络" })} />,
      { locale: "zh-CN" },
    );
    expect(screen.getByText("注册描述: 科研与开发网络")).toBeInTheDocument();
  });

  it("renders no sub-lines when context is absent", () => {
    renderWithI18n(<IpDetailPanel r={withAbuse()} />);
    expect(screen.getByText("Abuse Contact")).toBeInTheDocument();
    for (const label of ["Contact:", "Notify:", "Registered:", "Last Maintained:"]) {
      expect(screen.queryByText(new RegExp(`^${label}`))).toBeNull();
    }
  });

  it("skips absent context keys (宁少算: 缺席键不造)", () => {
    renderWithI18n(<IpDetailPanel r={withAbuse({ contact_name: "DXC Abuse-C" })} />);
    expect(screen.getByText("Contact: DXC Abuse-C")).toBeInTheDocument();
    expect(screen.queryByText(/^Notify:/)).toBeNull();
    expect(screen.queryByText(/^Registered:/)).toBeNull();
    expect(screen.queryByText(/^Last Maintained:/)).toBeNull();
  });

  it("renders no abuse block at all when abuse_contact is absent", () => {
    renderWithI18n(<IpDetailPanel r={r} />);
    expect(screen.queryByText("Abuse Contact")).toBeNull();
    expect(screen.queryByText(/^Contact:/)).toBeNull();
  });
});

describe("as_domain org suffix", () => {
  it("appends the registrar domain after the org value when present", () => {
    const withDomain: LookupResult = {
      ...r,
      attributes: {
        as_domain: [{ source: "ipinfo_lite", value: "google.com" }],
      } as LookupResult["attributes"],
    };
    renderWithI18n(<IpDetailPanel r={withDomain} />);
    expect(screen.getByText("· google.com")).toBeInTheDocument();
  });
  it("renders no suffix element when as_domain is absent", () => {
    renderWithI18n(<IpDetailPanel r={r} />);
    expect(screen.queryByText("google.com")).not.toBeInTheDocument();
  });
});

describe("service chip 折并(grill 2026-10-11 五裁 b/a/a/a/a)", () => {
  const svc = (source: string, value: string, native: string) =>
    ({ source, value, native_type: native });

  it("同值双源折并为单 chip,证人逐行进悬停", () => {
    renderWithI18n(<IpDetailPanel r={{ ...r, attributes: {
      service: [svc("dns_public", "dns", "google"),
                 svc("infra_services", "dns", "Google Public DNS")],
    } as LookupResult["attributes"] }} />);
    // 单 chip;i18n 角色词(#821:两证人厂商不一致 → 正文不带厂商);证人不灭失,全在悬停
    expect(screen.getAllByText("DNS")).toHaveLength(1);
    // #868:正文分两段(AssetStrip),title 挪在身份牌外框,按 title 找牌再验证人
    const badge = screen.getByTitle(/dns_public · google/);
    expect(badge.getAttribute("title")).toContain("infra_services · Google Public DNS");
  });

  it("单证人同形态:厂商进正文(#821),证人串进悬停(无 ≥2 特例)", () => {
    renderWithI18n(<IpDetailPanel r={{ ...r, attributes: {
      service: [svc("cdn_edges", "cdn", "CloudFront")],
    } as LookupResult["attributes"] }} />);
    // #868:正文 = 角色 + 厂商两段(身份牌),title 仍在牌外框(#821 判据/串不变)
    const badge = screen.getByTitle("cdn_edges · CloudFront");
    expect(within(badge).getByText("CDN")).toBeInTheDocument();
    expect(within(badge).getByText("CloudFront")).toBeInTheDocument();
    // #871 P1-1:sr-only 分隔恢复旧拼接读屏文本流(textContent = `CDN · CloudFront`)
    expect(badge.textContent).toBe("CDN · CloudFront");
  });

  it("异值各立 chip", () => {
    renderWithI18n(<IpDetailPanel r={{ ...r, attributes: {
      service: [svc("infra_services", "dns", "Google Public DNS"),
                 svc("infra_services", "ntp", "Google NTP")],
    } as LookupResult["attributes"] }} />);
    // #868:各立 chip 同为身份牌,正文 = 角色 + 厂商两段
    expect(screen.getByTitle("infra_services · Google Public DNS")).toBeInTheDocument();
    expect(within(screen.getByTitle("infra_services · Google NTP")).getByText("NTP")).toBeInTheDocument();
    expect(within(screen.getByTitle("infra_services · Google NTP")).getByText("Google NTP")).toBeInTheDocument();
  });
});

// #486 收编后两侧同构器(assetChips):本组与 ResultTable.test.tsx 的镜像
// 断言用同一期望串,钉「两边悬停明细顺序相同」。统一前本面板是
// `native · source`(与结果表相反),现统一为 `来源 · 原始类型`。
describe("asset chips 同构器(#486):明细顺序与压制", () => {
  it("布尔资产悬停明细 = `来源 · 原始类型`(与结果表同串)", () => {
    renderWithI18n(<IpDetailPanel r={{ ...r, attributes: {
      is_hosting: [{ source: "ipinfo_hosting", value: true, native_type: "hosting" }],
    } as LookupResult["attributes"] }} />);
    expect(screen.getByTitle("ipinfo_hosting · hosting")).toBeInTheDocument();
  });

  it("无同型分类时 is_tor chip 照常出(对照)", () => {
    renderWithI18n(<IpDetailPanel r={{ ...r, attributes: {
      is_tor: [{ source: "peerdb", value: true, native_type: "tor" }],
    } as LookupResult["attributes"] }} />);
    expect(screen.getByTitle("peerdb · tor")).toBeInTheDocument();
  });

  it("is_tor 被 tor classification 压制(#486 统一判据)", () => {
    renderWithI18n(<IpDetailPanel r={{ ...r,
      classifications: { tor: { type: "tor", verdict: "informational", detected: true,
        confidence: 60, algorithm: "voting", corroborated: false, reporter_total: 1,
        verdict_conflict: false, has_archive: false, malware_names: [], details: [], sources: [] } },
      attributes: { is_tor: [{ source: "peerdb", value: true, native_type: "tor" }] } } as unknown as LookupResult} />);
    // tor classification 在场(威胁明细区渲染),资产 chip 不重复
    expect(screen.queryByTitle("peerdb · tor")).not.toBeInTheDocument();
  });

  // #869 修批(P1-1 所有者裁取 b):威胁明细是证据清单,service dns 芯片在
  // 场时 dns 块照出(芯片压制只落结果表标签列;变异锚:给 classKeys 加
  // classificationCoveredByService 过滤 → 本条红)
  it("service dns 芯片在场时 classification dns 块照出(证据面不压,#869)", () => {
    const dnsCa = { type: "dns", verdict: "informational", detected: true,
      confidence: 60, algorithm: "voting", corroborated: false, reporter_total: 1,
      verdict_conflict: false, has_archive: false, malware_names: [], details: [], sources: [] };
    renderWithI18n(<IpDetailPanel r={{ ...r,
      classifications: { dns: dnsCa },
      attributes: { service: [{ source: "dns_public", value: "dns", native_type: "Google" }] } } as unknown as LookupResult} />);
    // 服务身份区有 service 芯片,威胁明细区 dns 块照出(证人行在场,
    // 不出「未命中」——裸 "DNS" 文本与 service 芯片 role 段同字,不作判据)
    expect(screen.getByTitle("dns_public · Google")).toBeInTheDocument();
    expect(screen.getByText(/1 reporter/)).toBeInTheDocument();
    expect(screen.queryByText("No hits")).not.toBeInTheDocument();
  });

  it("无 service dns 时 classification dns 照常渲染(对照,#869)", () => {
    const dnsCa = { type: "dns", verdict: "informational", detected: true,
      confidence: 60, algorithm: "voting", corroborated: false, reporter_total: 1,
      verdict_conflict: false, has_archive: false, malware_names: [], details: [], sources: [] };
    renderWithI18n(<IpDetailPanel r={{ ...r, classifications: { dns: dnsCa } } as unknown as LookupResult} />);
    expect(screen.getByText("DNS")).toBeInTheDocument();
    // S-6:证人行在场,钉住「块含证人行照出」
    expect(screen.getByText(/1 reporters/)).toBeInTheDocument();
  });

  it("classifications 为空才出「未命中」(对照,#869 P1-1)", () => {
    renderWithI18n(<IpDetailPanel r={{ ...r, classifications: {} } as unknown as LookupResult} />);
    expect(screen.getByText("No hits")).toBeInTheDocument();
  });
});

describe("abuse_contact 槽(类 3 所有权与联系,rir_abuse 前置 2026-10-18)", () => {
  const abuse = (value: string): NonNullable<LookupResult["abuse_contact"]> => ({
    value, confidence: 85, algorithm: "authority",
    sources: [{ source: "rir_abuse", value, reliability: 0.85, authoritative: true }],
  });

  it("renders the Abuse Contact block with witness attribution", () => {
    renderWithI18n(<IpDetailPanel r={{ ...r, abuse_contact: abuse("abuse@ripe.net") }} />);
    expect(screen.getByText("Abuse Contact")).toBeInTheDocument();
    expect(screen.getByText("rir_abuse")).toBeInTheDocument();
    expect(screen.getAllByText("abuse@ripe.net").length).toBeGreaterThan(0);
  });

  it("renders no block when abuse_contact is null/absent", () => {
    renderWithI18n(<IpDetailPanel r={r} />);
    expect(screen.queryByText("Abuse Contact")).not.toBeInTheDocument();
  });
});

describe("org_name 槽(注册组织名,rir_abuse 扩展前置 2026-10-18)", () => {
  const org = (value: string): NonNullable<LookupResult["org_name"]> => ({
    value, confidence: 85, algorithm: "authority",
    sources: [{ source: "rir_abuse", value, reliability: 0.85, authoritative: true }],
  });

  it("renders the Registered Org block with witness attribution", () => {
    renderWithI18n(<IpDetailPanel r={{ ...r, org_name: org("Nederlandse Spoorwegen") }} />);
    expect(screen.getByText("Registered Org")).toBeInTheDocument();
    expect(screen.getByText("rir_abuse")).toBeInTheDocument();
    expect(screen.getAllByText("Nederlandse Spoorwegen").length).toBeGreaterThan(0);
  });

  it("renders no block when org_name is null/absent", () => {
    renderWithI18n(<IpDetailPanel r={r} />);
    expect(screen.queryByText("Registered Org")).not.toBeInTheDocument();
  });
});

describe("as_org display dedupe + registration styling (2026-10-11 user report)", () => {
  const asOrg = (value: string): NonNullable<LookupResult["as_org"]> => ({
    value, confidence: 80, algorithm: "authority",
    sources: [{ source: "caida_asorg", value, reliability: 0.8, authoritative: true }],
  });

  it("folds an equal as_org into the Operator row instead of a duplicate block", () => {
    renderWithI18n(<IpDetailPanel r={{ ...r, as_org: asOrg("Google") }} />);
    expect(screen.queryByText("AS organization")).not.toBeInTheDocument();
    // 证据不灭失:caida 证人折进行内 chips,只是不再单开一块
    expect(screen.getByText("caida_asorg")).toBeInTheDocument();
  });

  it("keeps a separate AS organization block when the value differs", () => {
    renderWithI18n(<IpDetailPanel r={{ ...r, as_org: asOrg("Google LLC") }} />);
    expect(screen.getByText("AS organization")).toBeInTheDocument();
  });

  it("renders the registry allocation row inside the shared SECTION styling", () => {
    renderWithI18n(<IpDetailPanel
      r={{ ...r, registration: { registry: "apnic", alloc_date: "2008-05-20", status: "allocated", reg_country: "CN" } }} />);
    expect(screen.getByText(/apnic · 2008-05-20 · allocated · CN/)).toBeInTheDocument();
    // demo 吸收后 SECTION 上岸 master:registration 与其余区块同底(左色条+渐变),
    // 不再是裸 flex 行——2026-10-11 用户报的样式茬终验
    expect(screen.getByText("Registry allocation").closest(".border-l-2")).not.toBeNull();
  });

  // #1055 R3:关系段位置 = 威胁明细(Threat details)之后、网段(Range)之前
  it("renders the Relations section between Threat details and Range (#1055)", () => {
    renderWithI18n(<IpDetailPanel r={r} />);
    const relations = screen.getByText("Relations");
    const threat = screen.getByText("Threat details");
    const range = screen.getByText("Range");
    expect(threat.compareDocumentPosition(relations) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
    expect(relations.compareDocumentPosition(range) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
  });

  // #1055 R3:点关系条目把目标值交回透传的回调
  it("forwards a related-entry click to onRelatedKeyQuery (#1055)", async () => {
    const onPick = vi.fn();
    vi.stubGlobal("fetch", vi.fn(() => Promise.resolve({ ok: true, json: async () => ({
      key: { type: "ipv4", value: "8.8.8.8", raw: "8.8.8.8" },
      groups: [{
        kind: "urls-at", status: "ok", source_kind: "revindex",
        total: 1, offset: 0, limit: 20, returned: 1,
        items: [{
          direction: "in", relation: "hosted-on", source: "urlhaus",
          target: { type: "url", value: "http://8.8.8.8/x" },
        }],
      }],
    }) })));
    renderWithI18n(<IpDetailPanel r={r} onRelatedKeyQuery={onPick} />);
    fireEvent.click(await screen.findByRole("button", { name: /http:\/\/8\.8\.8\.8\/x/ }));
    expect(onPick).toHaveBeenCalledWith("http://8.8.8.8/x");
  });
});
