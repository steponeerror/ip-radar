import type { ResultEvidence } from "../api";
import type { TFn } from "../i18n";
import { normType } from "./threatDisplay";
import { foldServiceStatements, serviceChipKey } from "./serviceFold";

// 资产标签唯一构造器(#486 收编:此前 ResultTable.assetBadges 与
// IpDetailPanel.identityChips 各持一份「挑键、压制、文案映射、取首条证词、
// 悬停明细拼法」,悬停明细顺序两边相反)。service 那条支线 2026-10 已并入
// serviceFold.ts,本模块照其做法把布尔/运营商这条支线也收成一份;调用方
// (ResultTable 标签列 / IpDetailPanel 服务身份区)只留「放在页面哪个位置、
// 用什么样式」。
// csvExport.ts 的机器格式不折并不压制,有意不同构,不收编(证据不灭失)。

export interface AssetChip {
  /** 稳定 React key;service chip = serviceChipKey(前缀协议,ResultTable 的 cdn 压制判据派生自此)。 */
  key: string;
  /** 角色词(i18n 已展开);cloud 有厂商时为 null(显示名已含角色词,#868 不再前缀、不出竖线)。 */
  role: string | null;
  /** 厂商名(#821 语义:同角色全部证人一致才给出);纯角色 chip(任播/机房…)为 null。 */
  vendor: string | null;
  /** 旧拼接正文(`角色 · 厂商` / `文案: 值`,拼法与 #821 逐字同):读屏分隔 /
   *  测试锚用(#871 P2-1 更正措辞;CSV 从不读本字段,csvExport.ts 有意不同构);
   *  展示面 #868 起走 role + vendor 分段(AssetStrip),可见面不再上屏,
   *  AssetStrip 的 sr-only 分隔从本字段切中段恢复旧读屏文本流(#871 P1-1)。 */
  label: string;
  /** 悬停明细:证人 `来源 · 原始类型`(两处统一序;service 为折并逐行)。 */
  detail: string;
}

// 资产键 → 文案键白名单。as_domain 不在表内:它走 as_org 后缀呈现
// (IpDetailPanel),不成 chip。
const ASSET_LABEL_KEYS: Record<string, string> = {
  is_proxy: "asset.is_proxy",
  is_hosting: "asset.is_hosting",
  is_tor: "asset.is_tor",
  is_vpn: "asset.is_vpn",
  carrier: "asset.carrier",
  // #1447 非 IP 属性通道:domain_reg_date 是第一个「带值的字符串槽」——
  // 值 = ISO 日期(YYYY-MM-DD,设计稿 §3.1);只出属性不出指控的源
  // (smet_nrd 先例)填,verdict 为空,不进威胁判定。设计稿
  // reports/2026-12-19-1431-add-wave1/attr-channel/design.md §3.4。
  domain_reg_date: "asset.domain_reg_date",
  // #1511 T4 查询期打标:热门主域名(甲)/厂商子域(丙)命中时后端在
  // 查询期补的陈述(#1511 设计稿 §2.4),值 = 原因串(popular-host:<主机>
  // / popular-vendor-subdomain:<主机>),chip 只出角色词,悬停见证人。
  popular_host: "asset.popular_host",
  is_anycast: "asset.is_anycast",
  is_mobile: "asset.is_mobile",
};

// 「带值的槽」:值进 vendor 段(吃厂商名 semibold,像运营商名/日期这种
// 主体是名词的值),拼接 label 仍是 `文案: 值`(#486 拼法,读屏分隔不变)。
// #1447 起 domain_reg_date 入表(值 = ISO 日期),从单键 carrier 扩成小名单。
const ASSET_VALUE_SLOTS = new Set(["carrier", "domain_reg_date"]);

// Classification keys that ALSO appear as asset keys — when a classification
// of this type exists, the asset chip is suppressed to avoid duplication
// (值 → classification 键映射;is_tor↔tor、is_proxy↔proxy)。
const ASSET_DUPLICATES_CLASSIFICATION: Record<string, string> = {
  is_tor: "tor",
  is_proxy: "proxy",
};

// service 角色压制资产键(#821;2026-12-04 补 cdn,#824 补 vps):service 的
// cloud/**cdn**/vps 标签在场时,is_hosting 的「机房」chip 不再单出——
// cloud_ranges 一条陈述同时写 service="cloud" 与 is_hosting=True(云厂商 IP
// 必然双标签);CDN 段同样常被 hosting 源同时命中(如 104.16.0.1 出「CDN ·
// Cloudflare」又出「机房」);VPS 商家 ASN(#824)同理——机房源(如
// insightflare)对商家自持 ASN 也会命中「机房」,与「VPS · 商家」重复。
// is_hosting 证人仍在悬停明细与 CSV(证据不灭失);做法对照上方
// ASSET_DUPLICATES_CLASSIFICATION(同型不重复)。
const SERVICE_ROLE_SUPPRESSES_ASSET: Record<string, string> = {
  cloud: "is_hosting",
  cdn: "is_hosting",
  vps: "is_hosting",
};

// service 角色压制 classification 键(#869,ntp 同批 #875):classification 的
// 裸角色词只有标签位,service 芯片带厂商名(#821 判据)是信息超集——同角色
// service 芯片在场时同型 classification 不再单出(照 #821「同型不重复」,与上方
// SERVICE_ROLE_SUPPRESSES_ASSET 同型同处:那边压 asset 键,这边压 classification
// 键;is_tor↔tor 判例 ASSET_DUPLICATES_CLASSIFICATION 是第三个同型面)。
// 压制只落展示面:classification dns/ntp 的证人/置信度在 CSV threat_tags 列仍在
// (csvExport 有意不同构,见文件头;证据不灭失)。现 dns/ntp 两条——ntp 是
// #875(#874 评审 P2-4:infra_services 对 _curated_infra 的 ntp 段每行同样双出
// service=ntp 与 classification_type=ntp,verdict="benign",与 dns 同型重复);
// cloud/cdn 走 threat.is_cdn 旧判据(ResultTable showCdnBadge),不并。
const SERVICE_ROLE_COVERS_CLASSIFICATION: Record<string, string> = {
  dns: "dns",
  ntp: "ntp",
};

/** classification 键是否被在场 service 芯片覆盖(#869)。结果表 ThreatTags 与
 *  详情面板 threatDetails 两个调用点共用本函数,别开第二条平行路径。 */
export function classificationCoveredByService(r: ResultEvidence, type: string): boolean {
  const covered = SERVICE_ROLE_COVERS_CLASSIFICATION[normType(type)];
  return covered !== undefined
    && (r.attributes?.service ?? []).some((s) => String(s.value) === covered);
}

// 云厂商名 → i18n 显示名键(#821):native_type 归一小写命中本表才走词表
// (谷歌云/AWS 云/Azure 云/阿里云),表外(普通 IDC 等)回退原字符串,不猜。
const SERVICE_PROVIDER_KEYS: Record<string, string> = {
  aws: "aws",
  google: "google",
  azure: "azure",
  alibaba: "alibaba",
  // #823:三家官方 geofeed 新家(显示名表与 _FEEDS 的 native_type 同步;
  // native_type 原文 Vultr/Linode/DigitalOcean,归一小写命中)
  vultr: "vultr",
  linode: "linode",
  digitalocean: "digitalocean",
};

// service chip 两段(#868 设计稿 §3 清单 1,设计稿 docs/design/2026-12-04-signature-chips.md
// §2 方向 A):role + vendor 供 AssetStrip 分段渲染(角色词 sky-300 medium、厂商名
// foreground semibold,中间 1px 竖线);厂商一致的判据仍是 #821 的「同角色全部证人一致」。
// cloud 有厂商时 role = null——「谷歌云」等显示名已含角色词,只出厂商名一段、不出竖线;
// provider 为 null(厂商不一致或缺席)只显角色词,厂商全列悬停明细(宁少算,不挑赢家)。
const serviceRoleVendor = (
  role: string,
  provider: string | null,
  t: TFn,
): { role: string | null; vendor: string | null } => {
  if (!provider) return { role: t(`service.${role}`), vendor: null };
  if (role === "cloud") {
    const pkey = SERVICE_PROVIDER_KEYS[provider.toLowerCase()];
    return { role: null, vendor: pkey ? t(`service.provider.${pkey}`) : provider };
  }
  return { role: t(`service.${role}`), vendor: provider };
};

// 参数取同形证据面(#678 切法一 F1a,api.ts ResultEvidence):本函数只读
// classifications/attributes,IP 行与非 IP 行同构。
export function assetChips(r: ResultEvidence, t: TFn): AssetChip[] {
  const out: AssetChip[] = [];
  const classTypes = new Set(Object.keys(r.classifications));
  // service 先折并(#821):cloud 在场压制 is_hosting,与 attributes 键遍历序无关
  const serviceFolds = foldServiceStatements(r.attributes?.service ?? []);
  const suppressed = new Set(
    serviceFolds.flatMap((f) => SERVICE_ROLE_SUPPRESSES_ASSET[f.value] ?? []),
  );
  for (const [key, stmts] of Object.entries(r.attributes ?? {})) {
    if (key === "service") {
      // 折并(2026-10-11 五裁,规则与出处见 serviceFold.ts):正文显角色,
      // 厂商一致时带厂商(#821);证人 source · native 逐行进悬停;key 前缀
      // 常量保住 ThreatTags 的 cdn 压制判据(按 key 判,不按 label)。
      for (const { value, provider, detail } of serviceFolds) {
        const { role, vendor } = serviceRoleVendor(value, provider, t);
        // label 与 #821 拼法逐字同(serviceRoleVendor 已保证 role/vendor 至少一个非 null)
        const label = role && vendor ? `${role} · ${vendor}` : (vendor ?? role!);
        out.push({ key: serviceChipKey(value), role, vendor, label, detail });
      }
      continue;
    }
    const labelKey = ASSET_LABEL_KEYS[key];
    if (!labelKey) continue;
    if (suppressed.has(key)) continue;
    // 压制:同型 classification 徽章已覆盖(is_tor/is_proxy)则不再重复出 chip
    const covers = ASSET_DUPLICATES_CLASSIFICATION[key];
    if (covers && classTypes.has(covers)) continue;
    const first = stmts[0];
    if (!first) continue;
    let detail = first.source;
    if (first.native_type) detail += ` · ${first.native_type}`;
    const role = t(labelKey);
    // carrier 值进 vendor 段(#868:值是运营商名,吃「厂商名当主角」的 semibold;
    // 拼接 label 仍是 #486 定的 `文案: 值`,读屏分隔不变(#871 P2-1))
    const vendor = ASSET_VALUE_SLOTS.has(key) ? String(first.value) : null;
    const label = vendor ? `${role}: ${vendor}` : role;
    out.push({ key, role, vendor, label, detail });
  }
  return out;
}
