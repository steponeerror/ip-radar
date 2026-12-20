import { describe, it, expect } from "vitest";
import { assetChips, classificationCoveredByService, type AssetChip } from "../assetChips";
import type { LookupResult } from "../../api";

// #486 收编:资产 chips(挑键/压制/文案/取首条证词/悬停明细)唯一构造器。
// ResultTable(标签列)与 IpDetailPanel(服务身份区)都消费它 —— 组件两侧
// 的行为测试另有镜像断言(两边明细顺序相同);本文件钉构造器本体。

// 文案映射用真 en 词表值,断言读得懂;词表键集钉在 i18n parity 测试。
const LABELS: Record<string, string> = {
  "asset.is_tor": "Tor",
  "asset.is_proxy": "Proxy",
  "asset.is_hosting": "Hosting",
  "asset.is_vpn": "VPN",
  "asset.is_anycast": "Anycast",
  "asset.is_mobile": "Mobile carrier",
  "asset.carrier": "Carrier",
  // #1447 domain_reg_date:字符串槽(值 = ISO 日期);LABELS 收 en 词表值,
  // zh 词表值「域名注册日」由 check_copy_sync 的 canonical-each 镜像钉在本文件。
  "asset.domain_reg_date": "Registered",
  // zh 词表值「公共服务主机」在下方注释(#1511 canonical-each 镜像面)
  "asset.popular_host": "Popular service host",
  "service.cloud": "Cloud",
  "service.cdn": "CDN",
  "service.dns": "DNS",
  "service.vps": "VPS",
  "service.provider.google": "Google Cloud",
};
const t = (k: string) => LABELS[k] ?? k;

const stmt = (source: string, value: boolean | string, native_type?: string) =>
  ({ source, value, ...(native_type !== undefined ? { native_type } : {}) });

// assetChips 只读 classifications 的键集与 attributes,其余字段不触 —— 最小形状
// (classification 值用 unknown 占位:本模块只取键集)。
const chipsOf = (
  attributes?: LookupResult["attributes"],
  classifications: Record<string, unknown> = {},
): AssetChip[] => assetChips({ classifications, attributes } as unknown as LookupResult, t);

const keys = (chips: AssetChip[]) => chips.map((c) => c.key);

describe("assetChips(#486 收编:两处各一份的资产标签)", () => {
  it("压制:is_tor/is_proxy 在同型 classification 已覆盖时不出 chip", () => {
    const attr = { is_tor: [stmt("peerdb", true, "tor")], is_proxy: [stmt("x4bnet", true, "proxy")] };
    expect(keys(chipsOf(attr, { tor: {}, proxy: {} }))).toEqual([]);
    // 各自独立:只压同型,另一键不受牵连
    expect(keys(chipsOf(attr, { tor: {} }))).toEqual(["is_proxy"]);
  });

  it("不压制:无同型 classification 时 tor/proxy chip 照常出", () => {
    const got = chipsOf({ is_tor: [stmt("peerdb", true, "tor")] });
    expect(keys(got)).toEqual(["is_tor"]);
    expect(got[0].label).toBe("Tor");
    expect(got[0].detail).toBe("peerdb · tor");
  });

  it("文案映射:布尔/任播键逐键对到词表值", () => {
    const attr = {
      is_hosting: [stmt("ipinfo_hosting", true, "hosting")],
      is_vpn: [stmt("x4bnet_vpn", true, "VPN")],
      is_anycast: [stmt("bgp_tools", true, "anycast")],
      is_proxy: [stmt("x4bnet", true, "proxy")],
      is_tor: [stmt("peerdb", true, "tor")],
    };
    const got = chipsOf(attr);
    expect(got.map((c) => c.label)).toEqual(["Hosting", "VPN", "Anycast", "Proxy", "Tor"]);
  });

  it("is_mobile(#1178):布尔芯片,true 出 chip、None 不出", () => {
    const got = chipsOf({ is_mobile: [stmt("jp_mobile_carriers", true, "NTT docomo")] });
    expect(keys(got)).toEqual(["is_mobile"]);
    expect(got[0].label).toBe("Mobile carrier");
    expect(got[0].detail).toBe("jp_mobile_carriers · NTT docomo");
    expect(chipsOf({})).toEqual([]);
  });

  it("domain_reg_date(#1447):字符串槽拼值 `角色: 值`,悬停 = 来源(取首条证词)", () => {
    const got = chipsOf({ domain_reg_date: [stmt("smet_nrd", "2026-12-19")] });
    expect(got[0].label).toBe("Registered: 2026-12-19");
    expect(got[0].detail).toBe("smet_nrd");
    // #868 同型:值进 vendor 段(日期吃厂商名 semibold),role = 角色词
    expect(got[0].role).toBe("Registered");
    expect(got[0].vendor).toBe("2026-12-19");
  });

  it("carrier:正文拼值 `文案: 值`(结果表既有拼写),明细 = 证人", () => {
    const got = chipsOf({ carrier: [stmt("cn_isp", "中国移动", "isp")] });
    expect(got[0].label).toBe("Carrier: 中国移动");
    expect(got[0].detail).toBe("cn_isp · isp");
    // #868:值进 vendor 段(运营商名吃厂商名 semibold),拼接 label 只留读屏过渡
    expect(got[0].role).toBe("Carrier");
    expect(got[0].vendor).toBe("中国移动");
  });

  it("悬停明细统一 `来源 · 原始类型` 顺序;缺 native_type 只出来源", () => {
    const got = chipsOf({
      is_hosting: [stmt("ipinfo_hosting", true, "hosting")],
      is_anycast: [stmt("bgp_tools", true)],
    });
    expect(got[0].detail).toBe("ipinfo_hosting · hosting");
    expect(got[1].detail).toBe("bgp_tools");
  });

  it("取首条证词:多证人只取 stmts[0](其余证据在后端载荷,不灭失)", () => {
    const got = chipsOf({
      is_vpn: [stmt("first_src", true, "VPN"), stmt("second_src", true, "VPN")],
    });
    expect(got[0].detail).toBe("first_src · VPN");
  });

  it("service 支线:折并走 serviceFold,key 前缀协议保住 cdn 压制判据", () => {
    const got = chipsOf({
      service: [stmt("dns_public", "dns", "google"), stmt("infra_services", "dns", "Google Public DNS")],
    });
    expect(keys(got)).toEqual(["service-dns"]);
    expect(got[0].label).toBe("DNS");
    expect(got[0].detail).toContain("dns_public · google");
    expect(got[0].detail).toContain("infra_services · Google Public DNS");
  });

  it("service cloud(#821):厂商一致 → 正文=显示名,且压制 is_hosting chip", () => {
    const got = chipsOf({
      service: [stmt("cloud_ranges", "cloud", "Google")],
      is_hosting: [stmt("cloud_ranges", true, "hosting")],
    });
    expect(keys(got)).toEqual(["service-cloud"]);
    expect(got[0].label).toBe("Google Cloud");
    // #868:cloud 显示名已含角色词 → role 为 null,只出厂商名一段、不出竖线
    expect(got[0].role).toBeNull();
    expect(got[0].vendor).toBe("Google Cloud");
  });

  it("无 cloud/cdn 时 is_hosting 照出(#821 压制只对 service 标签在场生效)", () => {
    const got = chipsOf({ is_hosting: [stmt("ipinfo_hosting", true, "hosting")] });
    expect(got.map((c) => c.label)).toEqual(["Hosting"]);
  });

  it("service cdn 在场也压制 is_hosting chip(#821 补)", () => {
    const got = chipsOf({
      service: [stmt("cdn_edges", "cdn", "Cloudflare")],
      is_hosting: [stmt("insightflare_asn_blocklist", true, "hosting")],
    });
    expect(keys(got)).toEqual(["service-cdn"]);
    expect(got[0].label).toBe("CDN · Cloudflare");
    // #868:身份牌两段字段——role=角色词、vendor=厂商
    expect(got[0].role).toBe("CDN");
    expect(got[0].vendor).toBe("Cloudflare");
  });

  it("service vps 在场压制 is_hosting chip(#824):商家 ASN 机房源重复不出机房", () => {
    const got = chipsOf({
      service: [stmt("vps_providers", "vps", "BuyVM")],
      is_hosting: [stmt("insightflare_asn_blocklist", true, "hosting")],
    });
    expect(keys(got)).toEqual(["service-vps"]);
  });

  it("service vps(#824):非 cloud 角色 = `角色 · 厂商`", () => {
    const got = chipsOf({ service: [stmt("vps_providers", "vps", "BuyVM")] });
    expect(got[0].label).toBe("VPS · BuyVM");
    expect(got[0].detail).toBe("vps_providers · BuyVM");
  });

  // #869:service dns 在场 → classification dns 被覆盖(唯一调用点结果表
  // ThreatTags,详情面板不压 #869 修批 P1-1;
  // 变异锚:删 SERVICE_ROLE_COVERS_CLASSIFICATION 或 some 判据 → 本组红)
  it("classificationCoveredByService(#869):service dns 在场覆盖 dns classification", () => {
    const withDns = { service: [stmt("dns_public", "dns", "Google")] };
    expect(classificationCoveredByService(
      { classifications: {}, attributes: withDns } as unknown as LookupResult, "dns",
    )).toBe(true);
    // attributes 整体缺席也不误伤(S-1:原为重复断言,换形态)
    expect(classificationCoveredByService(
      { classifications: {} } as unknown as LookupResult, "dns",
    )).toBe(false);
  });

  it("classificationCoveredByService(#869 修批 P2-3):service ntp 在场不覆盖 dns(角色专一)", () => {
    const withNtp = { service: [stmt("infra_services", "ntp", "Google NTP")] };
    expect(classificationCoveredByService(
      { classifications: {}, attributes: withNtp } as unknown as LookupResult, "dns",
    )).toBe(false);
  });

  it("classificationCoveredByService(#875):service ntp 在场覆盖 ntp classification", () => {
    const withNtp = { service: [stmt("infra_services", "ntp", "Google NTP")] };
    expect(classificationCoveredByService(
      { classifications: {}, attributes: withNtp } as unknown as LookupResult, "ntp",
    )).toBe(true);
    // dns service 只盖 dns,不外溢 ntp(角色专一;反向钉在上一条 P2-3)
    expect(classificationCoveredByService(
      { classifications: {}, attributes: { service: [stmt("dns_public", "dns")] } } as unknown as LookupResult, "ntp",
    )).toBe(false);
  });

  it("classificationCoveredByService(#869):无 service dns 不误伤;其它 classification 不受覆盖", () => {
    const r = { classifications: {}, attributes: {} } as unknown as LookupResult;
    expect(classificationCoveredByService(r, "dns")).toBe(false);
    // service dns 在场也只覆盖 dns,不外溢到别的 classification 键
    const withDns = { classifications: {}, attributes: { service: [stmt("dns_public", "dns")] } } as unknown as LookupResult;
    expect(classificationCoveredByService(withDns, "ntp")).toBe(false);
    expect(classificationCoveredByService(withDns, "proxy")).toBe(false);
  });

  it("service vps 双源(#829):前缀表 + ASN 表同 IP 两陈述,商家一致 → 显商家,不一致 → 只显角色", () => {
    // 同商家(vps_geofeeds + vps_providers 都说 Contabo):折叠成一条带商家
    const same = chipsOf({
      service: [stmt("vps_geofeeds", "vps", "Contabo"), stmt("vps_providers", "vps", "Contabo")],
    });
    expect(same).toHaveLength(1);
    expect(same[0].label).toBe("VPS · Contabo");
    expect(same[0].detail).toBe("vps_geofeeds · Contabo\nvps_providers · Contabo");
    // 商家不一致(QuickPacket 文件里的 VirMach 前缀,行归发布方):只显 VPS
    const diff = chipsOf({
      service: [stmt("vps_geofeeds", "vps", "QuickPacket"), stmt("vps_providers", "vps", "VirMach")],
    });
    expect(diff).toHaveLength(1);
    expect(diff[0].label).toBe("VPS");
  });

  it("service cdn(#821):厂商一致 → 正文 = `CDN · 厂商`", () => {
    const got = chipsOf({ service: [stmt("cdn_edges", "cdn", "Cloudflare")] });
    expect(got[0].label).toBe("CDN · Cloudflare");
  });

  it("service cloud(#821):表外厂商回退原字符串,不猜显示名", () => {
    const got = chipsOf({ service: [stmt("cloud_ranges", "cloud", "MegaCloud")] });
    expect(got[0].label).toBe("MegaCloud");
  });

  it("白名单外键不成 chip(as_domain 走 as_org 后缀;未知键不猜)", () => {
    expect(chipsOf({
      as_domain: [stmt("ipinfo_lite", "example.com")],
      as_org: [stmt("caida", "Example Org")],
      future_key: [stmt("new_src", true, "new")],
    })).toEqual([]);
  });

  it("空 statements / 空 attributes → 不出 chip", () => {
    expect(chipsOf({ is_tor: [] })).toEqual([]);
    expect(chipsOf(undefined)).toEqual([]);
  });
});

describe("assetChips popular_host(#1511 T4 查询期打标)", () => {
  it("popular_host 陈述出 chip:角色词标签、证人进悬停、值不进 vendor 段", () => {
    const got = chipsOf({ popular_host: [stmt("popular-host", "popular-host:nike.com")] });
    expect(keys(got)).toEqual(["popular_host"]);
    expect(got[0].label).toBe("Popular service host");
    expect(got[0].vendor).toBeNull();
    expect(got[0].detail).toBe("popular-host");
  });

  it("native_type 前缀进悬停:甲/丙可分辨(评审 1540 P3-2)", () => {
    const jia = chipsOf({ popular_host: [stmt("popular-host", "popular-host:nike.com", "popular-host")] });
    expect(jia[0].detail).toBe("popular-host · popular-host");
    const bing = chipsOf({ popular_host: [stmt("popular-host", "popular-vendor-subdomain:api.anthropic.com", "popular-vendor-subdomain")] });
    expect(bing[0].detail).toBe("popular-host · popular-vendor-subdomain");
  });
});
