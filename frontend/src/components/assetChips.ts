import type { LookupResult } from "../api";
import type { TFn } from "../i18n";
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
  /** chip 正文(i18n 已展开;carrier 拼值为 `文案: 值`,service = 角色词,厂商一致时带厂商 #821)。 */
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
  is_anycast: "asset.is_anycast",
};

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

// service chip 正文(#821):厂商一致时带厂商——cloud 用显示名(角色词已含在
// 「谷歌云」等显示名里,不再前缀);cdn/dns/ntp 拼 `角色 · 厂商`;provider 为
// null(厂商不一致或缺席)只显角色词,厂商全列悬停明细。
const serviceLabel = (role: string, provider: string | null, t: TFn): string => {
  const roleText = t(`service.${role}`);
  if (!provider) return roleText;
  if (role === "cloud") {
    const pkey = SERVICE_PROVIDER_KEYS[provider.toLowerCase()];
    return pkey ? t(`service.provider.${pkey}`) : provider;
  }
  return `${roleText} · ${provider}`;
};

export function assetChips(r: LookupResult, t: TFn): AssetChip[] {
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
        out.push({ key: serviceChipKey(value), label: serviceLabel(value, provider, t), detail });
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
    const label = key === "carrier" ? `${t(labelKey)}: ${first.value}` : t(labelKey);
    out.push({ key, label, detail });
  }
  return out;
}
