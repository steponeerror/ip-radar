import { useState, useMemo, Fragment, memo, useCallback } from "react";
import { CircleHelp } from "lucide-react";
import { apiFetch, isUnauthorized, isObservableResult,
  type ObservableResult, type ResultEvidence, type RowResult } from "../api";
import { ObservableDetailPanel } from "./ObservableDetailPanel";
import { ErrorBoundary, RegionErrorFallback } from "./ErrorBoundary";
import { KEY_TYPE_LABEL_KEYS } from "./keyTypes";
import {
  confTextColor, VERDICT_STYLE, VERDICT_RANK, verdictLabelKey,
  conclusionLabelKey, isThreatChip,
  normType, classLabel, threatSummary, SCORE_SEMANTICS,
  localizeScannerLabel,
} from "./threatDisplay";
import { useI18n } from "../i18n";
import { IpDetailPanel } from "./IpDetailPanel";
import { AlgorithmIcon } from "./AlgorithmIcon";
import { ALGORITHMS } from "./algorithmMarkers";
import { serviceChipKey } from "./serviceFold";
import { assetChips, classificationCoveredByService, type AssetChip } from "./assetChips";
import { AssetStrip } from "./AssetStrip";
import { truncateMiddle } from "../lib/truncateMiddle";
import { ResultKindTabs } from "./ResultKindTabs";
import {
  kindOf, urlParts, hashAlgo, firstLastSeen, splitByKind, groupDomainUrl, type ResultKind,
} from "./resultKinds";
import { kindBadge } from "./detailBlockStyles";
import { Tooltip, TooltipContent, TooltipProvider, TooltipTrigger } from "./ui/tooltip";

interface ResultTableProps {
  // #827 流式上屏:查询进行中未回来的槽位为 null(占位行),回来后原位替换;
  // 流结束后由调用方整体替换为无 null 的结果数组。
  // #678 切法一 F1a:行结果含非 IP 键(RowResult = LookupResult | ObservableResult)。
  results: (RowResult | null)[];
  // 占位行首列文案(按输入 idx 对齐);文件上传路径拿不到输入清单时缺省,
  // 占位行只显示序号(#idx+1)。
  placeholderIps?: string[];
  // 流进行中(true):表格容器 aria-busy;筛选/排序激活时占位行退到已回来行的后面。
  streaming?: boolean;
  // #678 切法一 F1b:点相关键 = 把该键填进输入框并发起查询(现有查询流程,
  // LookupView 接线;缺省时相关键行只展示不可点)。
  onRelatedKeyQuery?: (key: string) => void;
  // 屏上这批行的查询代次(LookupView 传 rowsSeq:流式期间是当前这次查询的
  // 代次,最终结果是写进它的那次查询的代次)。代次变了页码回第 1 页;同代次
  // 流式期间换新数组不重置(#2195 P3)。缺省时退回按数组 identity 重置(直接
  // 渲染本组件的测试/调用方行为不变)。
  querySeq?: number;
}

// 行渲染的内部形状:null 占位展开成带输入序号的占位行(排序/筛选只作用于真实行,
// 占位行不参与排序,保持输入顺序位置或退到尾部);#1018 域名 · URL 视图两组都
// 有行时的组标题行(域名组前 / URL 组前各一条,整行 colSpan)。
type DisplayRow =
  | { kind: "result"; r: RowResult }
  | { kind: "placeholder"; idx: number; label: string }
  | { kind: "group"; which: "domain" | "url"; count: number };

type SortKey = "ip" | "asn" | "country" | "city" | "as_name" | "verdict" | "threat" | "ip_range";

// #678 切法一 F1a:非排序列(col.key 不进 SortKey,表头不挂排序交互);
// #1018 追加 host/path/query/algo/firstSeen/lastSeen(先例同「类型」列)。
type NonSortColKey = "type" | "host" | "path" | "query" | "algo" | "firstSeen" | "lastSeen";
type ColDef = { key: SortKey; label: string; className?: string }
  | { key: NonSortColKey; label: string; className?: string };

const SORT_KEYS: readonly string[] = ["ip", "asn", "country", "city", "as_name", "verdict", "threat", "ip_range"];
const isSortCol = (key: string): key is SortKey => SORT_KEYS.includes(key);

// 基础设施类标签 (anonymizing infra): neutral, not malicious.
const INFRA_TYPES = new Set(["tor", "proxy", "vpn", "hosting", "scanner_hosting"]);

// 资产 chips(挑键/压制/文案/悬停明细)唯一构造器在 assetChips.ts(#486
// 收编:本组件原持一份 assetBadges,与 IpDetailPanel.identityChips 重复,
// 悬停明细顺序两边相反);这里只留「放在标签列、用什么样式」。

const CLASS_PALETTE: Record<string, string> = {
  // 行为类 (active malice) — red/orange
  "c2_server": "bg-red-500/15 text-red-400 ring-1 ring-red-500/25",
  botnet_cc: "bg-red-500/15 text-red-400 ring-1 ring-red-500/25",
  malware: "bg-red-500/15 text-red-400 ring-1 ring-red-500/25",
  blacklist: "bg-red-500/15 text-red-400 ring-1 ring-red-500/25",
  scanner: "bg-orange-500/15 text-orange-400 ring-1 ring-orange-500/25",
  brute_force: "bg-orange-500/15 text-orange-400 ring-1 ring-orange-500/25",
  // offensive_ai_agent(#1348;Q18 2026-12-18 所有者裁):暴露的攻击工具,和 scanner「在扫」同档
  // 橙;不落红(c2 档)是拆型初衷——显式登记防兜底规则/类型名变化漂色
  offensive_ai_agent: "bg-orange-500/15 text-orange-400 ring-1 ring-orange-500/25",
  // 基础设施类 (anonymizing) — cyan/sky, neutral
  tor: "bg-cyan-500/12 text-cyan-400 ring-1 ring-cyan-500/20",
  proxy: "bg-cyan-500/12 text-cyan-400 ring-1 ring-cyan-500/20",
  vpn: "bg-cyan-500/12 text-cyan-400 ring-1 ring-cyan-500/20",
  hosting: "bg-sky-500/12 text-sky-400 ring-1 ring-sky-500/20",
};
const INFRA_FALLBACK = "bg-cyan-500/12 text-cyan-400 ring-1 ring-cyan-500/20";
const BEHAVIORAL_FALLBACK = "bg-orange-500/15 text-orange-400 ring-1 ring-orange-500/25";

function isInfra(type: string): boolean {
  const t = normType(type);
  return INFRA_TYPES.has(t) ||
    t.includes("tor") || t.includes("proxy") || t.includes("vpn") || t.includes("hosting");
}

function classPalette(type: string): string {
  const t = normType(type);
  if (CLASS_PALETTE[t]) return CLASS_PALETTE[t];
  if (t.includes("c2") || t.includes("infected")) return CLASS_PALETTE["c2_server"];
  if (t.includes("malware")) return CLASS_PALETTE["malware"];
  if (t.includes("scan")) return CLASS_PALETTE["scanner"];
  if (t.includes("brute")) return CLASS_PALETTE["brute_force"];
  return isInfra(t) ? INFRA_FALLBACK : BEHAVIORAL_FALLBACK;
}

// registry TooltipContent 默认 bg-foreground/text-background(双轨令牌反色):深色轨下是全应用唯一的亮面浮层,
// 与现有 zinc 面板语言(Modal/下拉均 bg-zinc-900 + border-zinc-800)冲突,故在使用点覆写硬编码 zinc;
// .light 作用域由 index.css 的 zinc 标尺变量重映射自动换肤。令牌核对:两轨下 zinc 组合对比度均 >12:1。
// [&>*:last-child] 对齐冻结 ui/tooltip.tsx 内硬编码 bg/fill-foreground 的 Arrow(Popup 的最后一个元素子节点)。
const TOOLTIP_CONTENT_CLASS =
  "border border-zinc-800 bg-zinc-900 text-zinc-100 [&>*:last-child]:bg-zinc-900 [&>*:last-child]:fill-zinc-900";

function VerdictCell({ summary }: { summary: ReturnType<typeof threatSummary> }) {
  const { t } = useI18n();
  const label = t(summary.fromConclusion
    ? conclusionLabelKey(summary.verdict)
    : verdictLabelKey(summary.verdict));
  const style = VERDICT_STYLE[summary.verdict] ?? VERDICT_STYLE.informational;
  // #1041:哈希行不打分,数字一律不显(confidence 恒 null)
  const showConf = (summary.verdict === "malicious" || summary.verdict === "suspicious")
    && summary.confidence !== null;
  // #1041:哈希行「未查出」的悬停说明用固定文案(「没有源列过 ≠ 干净」);
  // 其余照旧拼接(哈希行不显数字,见上一行)
  const tooltip = summary.fromConclusion && summary.verdict === "not_found"
    ? t("hashConclusion.notFoundNote")
    : summary.hasThreats
      ? `${label}${showConf ? ` ${t("common.confidence")} ${summary.confidence}` : ""}${summary.sourceCount ? ` · ${t("common.sourceCount", { n: summary.sourceCount })}` : ""}${summary.corroborated ? ` · ${t("common.corroborated")}` : ""}${summary.conflict ? ` · ${t("common.conflict")}` : ""}${summary.archive ? ` · ${t("common.archiveBadge")}` : ""}`
      : "";
  // #887 A1:芯片的选择 = 保留 tabIndex(可聚焦)并把高度提到 min-h-6——
  // #843 立的「tab 聚焦即开 tooltip」是已测行为(ResultTable.test.tsx
  // 「keyboard tooltips」组),去掉 tabindex 会让键盘用户彻底拿不到存档/
  // 冲突说明;A1 评审原话两案等价,本案保行为只提尺寸(规范 §五 A4/D-16)。
  if (summary.verdict === "reserved") {
    return (
      <Tooltip>
        <TooltipTrigger
          render={
            <span tabIndex={0}
              className={`inline-flex min-h-6 whitespace-nowrap items-center rounded px-1.5 py-0.5 text-xs font-semibold ${VERDICT_STYLE.reserved}`} />
          }
        >
          {t("verdict.reserved")}
        </TooltipTrigger>
        <TooltipContent className={TOOLTIP_CONTENT_CLASS}>{t("reserved.notice")}</TooltipContent>
      </Tooltip>
    );
  }
  // A1 (2026-10-03, 移植 4049f692):informational 是"有证据但无指控立场",不配占判断列徽章,
  // 与 hasThreats=false 同形退位渲染 '-';源级 informational 徽章(SourceDetailRow)不受影响。
  // #1041:「未查出」也画牌(hasThreats=false 但它不是空证据,是「没有源列过」);
  // informational 同旧口径退位渲染 '-'
  if ((!summary.hasThreats && summary.verdict !== "not_found") || summary.verdict === "informational")
    return <span className="text-muted-foreground text-xs">-</span>;
  return (
    <Tooltip>
      <TooltipTrigger
        render={
          <span tabIndex={0} className={`inline-flex min-h-6 whitespace-nowrap items-center gap-1 rounded px-1.5 py-0.5 text-xs font-semibold ${style}`} />
        }
      >
        {label}
        {/* #842 修批 P2-4:opacity-80 压暗后实扫 3.78:1(浅)不过线——置信度是信息文字,
           不许压暗,直接走芯片正文色(浅色红判定芯片 5.10、深色 5.10 全过) */}
        {showConf && <span className="font-mono text-xs">{summary.confidence}</span>}
      </TooltipTrigger>
      <TooltipContent className={TOOLTIP_CONTENT_CLASS}>{tooltip}</TooltipContent>
    </Tooltip>
  );
}

// scanner 厂商自报段标签(scanner_ranges 批,PR #216):标签列只显自报段声明源的
// native_categories(「研究扫描 · X(自报段)」);sw_scanners 等计数型标签仅进展开面板,
// 不进标签列(噪声守门,2026-10-26 用户裁「多加一个标签」)。去重 + 封顶 3 溢出 +N。
// 展示面经 localizeScannerLabel 跟 locale 走(2026-10-26 用户裁「适配多语言」);
// 去重键用后端原字面量,与语言无关。
const VENDOR_TAG_SOURCE = "scanner_ranges";
const VENDOR_TAG_CAP = 3;

function scannerVendorTags(r: ResultEvidence): { label: string; source: string }[] {
  const out: { label: string; source: string }[] = [];
  for (const [type, ca] of Object.entries(r.classifications)) {
    if (normType(type) !== "scanner" || !ca.detected) continue;
    for (const d of ca.details) {
      if (d.source !== VENDOR_TAG_SOURCE) continue;
      for (const nc of d.native_categories ?? []) {
        if (nc && !out.some((v) => v.label === nc)) out.push({ label: nc, source: d.source });
      }
    }
  }
  return out;
}

// 标签列 = 该 IP 全部事实类徽章的家:威胁 chips 在前、资产 chips 在后、源数/存档/冲突殿后。
// CDN 徽章合并裁定(防同列重复):threat.is_cdn 且存在 cdn-role service chip 时,不再渲染
// 独立 CDN 徽章,该 chip 的 title 换成 cdn.notice(劝禁语义进 tooltip;正文 = `CDN · 厂商`,
// #821 起厂商在正文,判据按 key 不按 label——正文已非裸角色词);
// is_cdn 无 cdn chip 时才回退渲染独立徽章(样式原逐字 #85;#868 经所有者点头同步成
// 身份牌单段牌子,见下方 showCdnBadge)。
function ThreatTags({
  r,
  summary,
  badges,
}: {
  r: ResultEvidence;
  summary: ReturnType<typeof threatSummary>;
  badges: AssetChip[];
}) {
  const { t } = useI18n();
  const keys = Object.keys(r.classifications).filter((t) => {
    const ca = r.classifications[t];
    // #869(修批 P1-1 所有者裁):service dns 芯片在场 → classification dns
    // 不再单出;唯一调用点在本处——详情面板威胁明细是证据清单,不压
    return isThreatChip(ca) && !classificationCoveredByService(r, t);
  });
  const hasCdnServiceChip = badges.some((a) => a.key === serviceChipKey("cdn"));
  const showCdnBadge = r.threat?.is_cdn && !hasCdnServiceChip;
  // #868 修批(#871 S-1,所有者裁):组前 6px 缩进(ml-1.5)退役——分组只靠
  // 结构(组内 -ml-px 连排 vs 组间容器正常 gap-1),折行也不带缩进;vendors
  // 仍只提出一次(scannerVendorTags 不跑两遍)。
  const vendors = scannerVendorTags(r);
  if (keys.length === 0 && badges.length === 0 && !showCdnBadge) {
    return <span className="text-muted-foreground text-xs">-</span>;
  }
  return (
    <span className="inline-flex flex-wrap items-center gap-1">
      {keys.map((type) => {
        const ca = r.classifications[type];
        const label = classLabel(type, t);
        // 详情增量票 4:标签列家族短名改读后端汇总第一词元(detail_families,
        // 归一 token),不再是前端 familyShort(逐源第一条的 8 前缀表)——两份前缀表
        // 不并,逐源行 familyShort 行为不动(主会话裁定 2026-12-06)。汇总为空(仅
        // 占位名如 win.unknown 被后端滤除)→ 不显示短名。
        const family = ca.detail_families?.length ? ca.detail_families[0] : null;
        // #1041:哈希组 confidence 为 null 时不拼置信度一截(悬停里不出现字符串 "null")
        const confPart = ca.confidence === null ? "" : `, ${t("common.confidence")} ${ca.confidence}`;
        const tooltip = `${label}: ${t(verdictLabelKey(ca.verdict))}${confPart}${ca.corroborated ? `, ${t("common.corroborated")}` : ""}`;
        return (
          <Tooltip key={type}>
            <TooltipTrigger
              render={<span tabIndex={0} className={`inline-flex min-h-6 items-center rounded px-1.5 py-0.5 text-xs font-medium ${classPalette(type)}`} />}
            >
              {/* #842 修批 P2-4:opacity-70 压暗后实扫 3.22/3.66:1 不过线——恶意软件名是信息
                 文字,不压暗,走芯片正文色(浅色红类芯片 6.19、深色 5.10 全过) */}
              {label}{family && <span className="ml-0.5">·{family}</span>}
            </TooltipTrigger>
            <TooltipContent className={TOOLTIP_CONTENT_CLASS}>{tooltip}</TooltipContent>
          </Tooltip>
        );
      })}
      {(() => {
        const shown = vendors.slice(0, VENDOR_TAG_CAP);
        const rest = vendors.length - shown.length;
        if (shown.length === 0) return null;
        return (
          <>
            {shown.map((v) => (
              <span key={`vendor-${v.label}`} title={v.source}
                className="rounded bg-orange-500/10 px-1.5 py-0.5 text-xs text-orange-300 ring-1 ring-orange-500/20">
                {localizeScannerLabel(v.label, t)}
              </span>
            ))}
            {rest > 0 && <span className="text-xs text-muted-foreground">+{rest}</span>}
          </>
        );
      })()}
      {/* #868:资产芯片换「身份牌」AssetStrip(设计稿 §2 方向 A):连排 + 角色/厂商
          分段;title 仍走逐 chip 悬停明细,cdn chip 换 cdn.notice(判据不动) */}
      <AssetStrip
        chips={badges}
        titleOf={(a) => (r.threat?.is_cdn && a.key === serviceChipKey("cdn") ? t("cdn.notice") : a.detail)}
      />
      {/* #868:回退徽章同步成身份牌单段牌子(无厂商 → 只有角色词一段,
          sky-300 medium 同任播/机房;所有者已点头,原样式逐字 #85 退役) */}
      {showCdnBadge && (
        <span title={t("cdn.notice")}
          className="inline-flex items-center rounded-sm border border-border bg-background px-1.5 py-0.5 font-sans text-xs font-medium text-sky-300">
          {t("verdict.cdn")}
        </span>
      )}
      {summary.sourceCount > 0 && (
        <span className="text-xs text-muted-foreground" title={t("common.sourcesHit")}>
          {t("common.sourceCount", { n: summary.sourceCount })}{summary.corroborated && <span className="ml-px text-emerald-400">✓</span>}
        </span>
      )}
      {summary.archive && (
        <Tooltip>
          <TooltipTrigger
            render={<span tabIndex={0} className="inline-flex min-h-6 items-center rounded bg-amber-500/15 px-1 py-0.5 text-xs font-medium text-amber-400 ring-1 ring-amber-500/25" />}
          >
            {t("common.archiveBadge")}
          </TooltipTrigger>
          <TooltipContent className={TOOLTIP_CONTENT_CLASS}>{t("common.archiveTooltip")}</TooltipContent>
        </Tooltip>
      )}
      {summary.conflict && (
        <Tooltip>
          <TooltipTrigger
            render={<span tabIndex={0} className="inline-flex min-h-6 items-center rounded bg-amber-500/15 px-1 py-0.5 text-xs font-medium text-amber-400 ring-1 ring-amber-500/25" />}
          >
            {t("common.conflictBadge")}
          </TooltipTrigger>
          <TooltipContent className={TOOLTIP_CONTENT_CLASS}>{t("common.conflictTooltip")}</TooltipContent>
        </Tooltip>
      )}
    </span>
  );
}

function lowestConfidence(r: RowResult): number | null {
  // #1041:文件哈希行不打分——回 null 的条件是「是哈希行」(下方修批 1 的
  // conclusion 键判据),不是「组全是 null」;null 不冒充数字(混进 Math.min
  // 会被当 0,不报错,必须显式滤)
  const numeric = Object.values(r.classifications)
    .map((c) => c.confidence)
    .filter((c): c is number => c !== null);
  // #1041 修批 1:只认哈希行(conclusion 键只有哈希行带,唯一来源是后端
  // _hash_conclusion.conclude)。零证据的域名/URL 行照旧回 0 计入低置信
  // (2026-12-08 F1a 产品口径:零证据的非 IP 行计入低置信,#1041 没有改它)。
  if (isObservableResult(r) && r.conclusion !== undefined) return null;
  const confs = [...numeric];
  if (!isObservableResult(r)) {
    confs.push(
      r.country.confidence,
      r.asn.confidence,
      r.as_name.confidence,
      r.ip_range.confidence,
    );
  }
  // #678 F1a:非 IP 行无 geo/ASN 字段,置信面只来自分类;零证据 → 0
  // (宁少算:归入低置信,不冒充高置信)。
  return confs.length ? Math.min(...confs) : 0;
}

// Q1-B 配套:同源 fetch → blob → 临时 object URL 触发下载(鉴权路径与页面
// 一致;window.open 不带 Origin/Referer,过不了同源判——这个理由是 Q1-B
// 的)。#678 F1b 给非 IP 行接了统一 STIX 导出端点;#1017 起 IP 行也走这里
// (裁定 ③)。apiFetch 附带 demo 守卫要求的 x-ipradar-client(与其它查询同规)。
// #1027 刀 A3:统一出口切到 GET /api/stix/bundle?q=<键>(新模型 bundle,
// #1025 A2 新增);老的两个 STIX 端点后端保留但界面不再调。
// #846 M1:失败不再 window.alert,由调用方在结果区上方亮提示条。
// #852 评审修批 P2-2:不再吞状态码——布尔改回传 { ok, status },
// catch 接住错误对象(网络层异常无状态码),401 由调用方走专属文案。
// #1027 刀 A3:统一出口 GET /api/stix/bundle?q=<键>——IP 行与非 IP 行都走这里
// (IP 行导出的 bundle 也要带团伙对象和署名链接);两个老端点
// /api/lookup/{ip}/stix 与 /api/stix?q= 后端保留给已有插件与旧集成。filename 可覆写:IP 行维持
// 旧口径 stix-<ip>.json;缺省用 stixKeyFilename(键清洗 + 尾哈希,见下)。
// 修批 P2-2:文件名不用整键——URL 键最长 2048 字符,超 255 字节被浏览器截断,
// `?` 在 Windows 下载时被改写。清洗:非 [A-Za-z0-9._-] 换 -、连续 - 合并、
// 截前 64 字,再接规范键的 8 位十六进制散列——截断后的尾哈希保区分度,
// 不同键不会同名互相覆盖。
// 修批追加:#985 追加小修。尾码不用 crypto.subtle(SHA-256)——crypto.subtle
// 只在安全上下文(HTTPS 或 localhost)存在,本项目支持局域网 http 自托管
// (同文件 copyText 就为此做过降级),http://192.168.x.x 下 crypto.subtle
// 是 undefined,await 会抛 TypeError,非 IP 行导出永远失败。改用纯 JS 同步
// FNV-1a 32 位:尾码只为区分截断后同名的前 64 个字符,不需要密码学强度。
function stixKeyFilename(key: string): string {
  const slug = key
    .replaceAll(/[^A-Za-z0-9._-]/g, "-")
    .replaceAll(/-{2,}/g, "-")
    .slice(0, 64);
  let hash = 0x811c9dc5;   // FNV-1a 32 位偏移基
  for (let i = 0; i < key.length; i++) {
    hash ^= key.charCodeAt(i);
    hash = Math.imul(hash, 0x01000193) >>> 0;   // FNV 质数,无符号乘
  }
  return `stix-${slug}-${hash.toString(16).padStart(8, "0")}`;
}
async function exportStixKey(key: string, filename?: string): Promise<{ ok: true } | { ok: false; status?: number }> {
  try {
    const res = await apiFetch(`/api/stix/bundle?q=${encodeURIComponent(key)}`);
    if (!res.ok) return { ok: false, status: res.status };
    const url = URL.createObjectURL(await res.blob());
    const a = document.createElement("a");
    a.href = url;
    a.download = filename ?? `${stixKeyFilename(key)}.json`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
    return { ok: true };
  } catch (err) {
    console.warn("STIX export failed", err);
    return { ok: false };
  }
}

// #678 F1a:混合批汇总按 RowResult 计 —— 分类/置信面对两种行同构,ISP/保留地址
// 两个旗标只有 IP 行有(非 IP 行不计入)。
export function SummaryBar({ results }: { results: RowResult[] }) {
  const { t } = useI18n();
  const stats = useMemo(() => {
    const classTotals: Record<string, number> = {};
    let ispCount = 0;
    let lowConf = 0;
    let medConf = 0;
    let highConf = 0;
    let reservedCount = 0;
    let noScore = 0;

    for (const r of results) {
      if (r.is_reserved) {
        reservedCount++;
        continue;
      }
      // #869:有意不走 classificationCoveredByService,数真实分类(含被 service
      // 芯片覆盖的 dns)——汇总条要能与后端分类数对账
      for (const type of Object.keys(r.classifications)) {
        classTotals[type] = (classTotals[type] || 0) + 1;
      }
      if (!isObservableResult(r) && r.is_isp) ispCount++;
      const c = lowestConfidence(r);
      if (c === null) noScore++;   // #1041:哈希行不打分,单列一项
      else if (c < 30) lowConf++;
      else if (c < 70) medConf++;
      else highConf++;
    }

    return { classTotals, ispCount, lowConf, medConf, highConf, reservedCount, noScore };
  }, [results]);

  const activeClasses = Object.keys(stats.classTotals);
  if (activeClasses.length === 0 && stats.ispCount === 0 && stats.lowConf === 0 && stats.medConf === 0 && stats.reservedCount === 0 && stats.noScore === 0) {
    // U6:绿点=geo/ASN 字段置信面(中性语义,勿写成「全部安全」;
    // 口径对照 GLOSSARY benign 两层词条;title 说明统计面
    return (
      <div className="flex items-center gap-3 text-xs text-muted-foreground">
        <span
          className="flex items-center gap-1.5"
          title={t("summary.allHighTitle", { n: results.length.toLocaleString() })}
        >
          <span className="inline-block h-1.5 w-1.5 rounded-full bg-emerald-500" />
          {t("summary.allHigh", { n: results.length.toLocaleString() })}
        </span>
      </div>
    );
  }

  return (
    <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-xs text-zinc-400">
      {stats.lowConf > 0 && (
        <span className="flex items-center gap-1.5">
          <span className="inline-block h-1.5 w-1.5 rounded-full bg-red-500" />
          {t("summary.lowConf", { n: stats.lowConf.toLocaleString() })}
        </span>
      )}
      {stats.medConf > 0 && (
        <span className="flex items-center gap-1.5">
          <span className="inline-block h-1.5 w-1.5 rounded-full bg-amber-500" />
          {t("summary.medConf", { n: stats.medConf.toLocaleString() })}
        </span>
      )}
      {stats.highConf > 0 && (
        <span className="flex items-center gap-1.5">
          <span className="inline-block h-1.5 w-1.5 rounded-full bg-emerald-500" />
          {t("summary.highConf", { n: stats.highConf.toLocaleString() })}
        </span>
      )}
      {/* #1041:不打分只出结论的文件哈希行,单列灰点一项 */}
      {stats.noScore > 0 && (
        <span className="flex items-center gap-1.5">
          <span className="inline-block h-1.5 w-1.5 rounded-full bg-zinc-500" />
          {t("summary.noScore", { n: stats.noScore.toLocaleString() })}
        </span>
      )}
      {activeClasses.length > 0 && <span className="text-muted-foreground/70">|</span>}
      {activeClasses.map((type) => (
        <span key={type} className="flex items-center gap-1">
          <span className={`rounded px-1 py-0.5 text-xs font-medium ${classPalette(type)}`}>
            {classLabel(type, t)}
          </span>
          <span className="text-muted-foreground">{stats.classTotals[type]}</span>
        </span>
      ))}
      {stats.ispCount > 0 && (
        <>
          <span className="text-muted-foreground/70">|</span>
          <span className="flex items-center gap-1">
            <span className="rounded bg-emerald-500/15 px-1 py-0.5 text-xs font-medium text-emerald-400 ring-1 ring-emerald-500/25">
              ISP
            </span>
            <span className="text-muted-foreground">{stats.ispCount}</span>
          </span>
        </>
      )}
      {stats.reservedCount > 0 && (
        <>
          <span className="text-muted-foreground/70">|</span>
          <span className="flex items-center gap-1">
            <span className="rounded bg-zinc-600/40 px-1 py-0.5 text-xs font-medium text-zinc-400 ring-1 ring-zinc-500/30">
              {t("verdict.reserved")}
            </span>
            <span className="text-muted-foreground">{stats.reservedCount}</span>
          </span>
        </>
      )}
    </div>
  );
}

function ScoredCell({
  value,
  confidence,
  valueClass = "text-zinc-300",
  // #887 C2:值文本的最大宽度可按列收窄——冻结带(sm–lg)里城市/运营商文本
  // 12/16rem 的省略号落在冻结面下方(实测 768 截图「Mountain Vie」硬切),
  // 收到 8rem 让省略号回到可视窗内;<640 不冻结均维持原宽;lg–xl(1024–1279)
  // 表仍可能溢出(实测 1226 阈值附近),窄档暂只在 sm–lg 生效(修批 P2-1:
  // 宽档收窄不动,避免影响 ≥1024 布局,残留写 CHANGELOG)。
  // 修批 P2-2:置信度后缀收进同一个截断单元——长名整体截断,省略号在前、
  // (置信度) 保持完整可见,不再被冻结面切掉(审计原例「Brisbane (10(」)。
  maxClass = "max-w-[12rem]",
}: {
  value: React.ReactNode;
  confidence: number;
  valueClass?: string;
  maxClass?: string;
}) {
  return (
    <td className="px-3 py-2 whitespace-nowrap">
      {/* 修批 P2-2:外层是截断单元(maxClass 在外层),值与 (置信度) 都在
          单元内;截断单元变宽的代价只在长名场景提前一个后缀宽度出省略号 */}
      <span
        title={typeof value === "string" ? value : String(value)}
        className={`inline-block truncate align-bottom ${maxClass}`}
      >
        <span className={valueClass}>{value}</span>
        <span className={`ml-1 text-xs ${confTextColor(confidence)}`}>({confidence})</span>
      </span>
    </td>
  );
}

const PAGE_SIZE_OPTIONS = [20, 50, 100, 200];

// #1018:结果表 tabpanel 的 id(标签 aria-controls / 表格容器 id 同一值)
const PANEL_ID = "result-kind-panel";

// #854:图例展开态持久化键(与 SourcesPage 组展开同习惯,ipradar.* 前缀);
// 缺省(无键/存储不可用)= 收起。
const LEGEND_LS_KEY = "ipradar.legend.open";

// C1: one compact line explaining what each algorithm's conf number means.
// Static — legend-grade entries (plain sentence), never icon-only.
// #846 M3:原 badge 是几何符号/emoji 混排(σ P / ▮ share / ★ r / ◇ fixed),换人话句子。
// #852 评审修批 P2-3:色点退役(emerald/amber 不作装饰,面板里无对应标记)。
// #854 M3:默认收起(#846 审计遗留),只留「? 算法说明」一个 aria-expanded 按钮,
// 展开后才是上面的文字说明;收起态说明文字不在 DOM。
export function ScoreLegend() {
  const { t } = useI18n();
  const [open, setOpen] = useState(() => {
    try { return localStorage.getItem(LEGEND_LS_KEY) === "1"; } catch { return false; }
  });
  // #854 评审修批 S-5:setState updater 必须是纯函数(StrictMode 开发态会调两次),
  // localStorage.setItem 挪到 toggle 主体。
  const toggle = () => {
    const next = !open;
    setOpen(next);
    try { localStorage.setItem(LEGEND_LS_KEY, next ? "1" : "0"); } catch { /* ignore */ }
  };
  return (
    <div className="mb-1 text-xs text-muted-foreground">
      <button
        type="button"
        onClick={toggle}
        aria-expanded={open}
        aria-controls="score-legend"
        // #854 评审修批 P1-1:text-xs 行高 16px + py-0.5×2 只到 20px,低于规范的
        // 24px 点击目标地板(§四 D-16);min-h-6 撕到 24,-my-1 抵回行高不撑图例行
        // (浏览器实测见 scripts/measure_legend_btn_854.py)。
        className="inline-flex min-h-6 -my-1 items-center gap-1 rounded px-1 py-0.5 transition-colors hover:text-zinc-300 focus-visible:outline-2 focus-visible:-outline-offset-2 focus-visible:outline-ring"
      >
        <CircleHelp size={12} aria-hidden />
        {t("resultTable.legendToggle")}
      </button>
      {open && (
        <div id="score-legend" className="mt-1 flex flex-wrap gap-3">
          {/* #854 评审修批 P2-2:展开后每条 = 图标 + 算法名 — 语义句(旧只出语义句,
             与 hover 面板的算法名对不上号;title 与可见文字同串,去掉)。 */}
          {Object.entries(SCORE_SEMANTICS).map(([algo, s]) => {
            const marker = Object.hasOwn(ALGORITHMS, algo) ? ALGORITHMS[algo] : undefined;
            return (
              <span key={algo} className="inline-flex items-center gap-1">
                <AlgorithmIcon algo={algo} />
                <span>{marker ? `${t(marker.nameKey)} — ${t(s.key)}` : t(s.key)}</span>
              </span>
            );
          })}
        </div>
      )}
    </div>
  );
}

function Pagination({
  page,
  pageCount,
  pageSize,
  total,
  onPage,
  onPageSize,
}: {
  page: number;
  pageCount: number;
  pageSize: number;
  total: number;
  onPage: (p: number) => void;
  onPageSize: (s: number) => void;
}) {
  const { t } = useI18n();
  if (total === 0) return null;
  const from = page * pageSize + 1;
  const to = Math.min((page + 1) * pageSize, total);
  return (
    <div className="flex flex-wrap items-center justify-between gap-3 text-xs text-zinc-400">
      <div className="flex items-center gap-2">
        <span className="text-muted-foreground">{t("pagination.perPage")}</span>
        <select
          value={pageSize}
          onChange={(e) => onPageSize(Number(e.target.value))}
          aria-label={t("pagination.perPage")}
          className="rounded-md border border-zinc-800 bg-zinc-900 px-2 py-1 text-xs text-zinc-300 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
        >
          {PAGE_SIZE_OPTIONS.map((s) => (
            <option key={s} value={s}>{s}</option>
          ))}
        </select>
        <span className="text-muted-foreground tabular-nums">
          {from.toLocaleString()}–{to.toLocaleString()} / {total.toLocaleString()}
        </span>
      </div>
      {pageCount > 1 && (
        <div className="flex items-center gap-1">
          <button
            onClick={() => onPage(page - 1)}
            disabled={page === 0}
            aria-label={t("pagination.prevPage")}
            className="rounded-md bg-zinc-800 px-2.5 py-1 text-zinc-300 transition-colors hover:text-emerald-400 disabled:opacity-30 disabled:cursor-not-allowed"
          >
            ‹
          </button>
          <span className="px-2 text-zinc-400 tabular-nums">
            {page + 1} / {pageCount}
          </span>
          <button
            onClick={() => onPage(page + 1)}
            disabled={page >= pageCount - 1}
            aria-label={t("pagination.nextPage")}
            className="rounded-md bg-zinc-800 px-2.5 py-1 text-zinc-300 transition-colors hover:text-emerald-400 disabled:opacity-30 disabled:cursor-not-allowed"
          >
            ›
          </button>
        </div>
      )}
    </div>
  );
}

// U3 键盘路径共用件:Enter/Space 触发激活(排序表头/行展开);Space preventDefault 防页面滚动。
// th/tr 保持原 DOM(不动视觉硬约束),不挂 role=button 以免覆盖 th 的 columnheader 语义。
function activateOnKey(e: React.KeyboardEvent, activate: () => void): void {
  if (e.key === "Enter" || e.key === " ") {
    e.preventDefault();
    activate();
  }
}

// #844 冻结列类(与 IP 表同画法;#1018 域名 · URL / 文件哈希视图的行沿用同一套
// 冻结、悬停、行内焦点环,不再逐格重写):
const STICKY_LEFT_TD =
  "sm:sticky sm:left-0 sm:bg-zinc-950 sm:border-r sm:border-zinc-800 sm:group-hover:bg-zinc-900 sm:group-focus-visible:outline-2 sm:group-focus-visible:-outline-offset-2 sm:group-focus-visible:outline-ring";
const STICKY_VERDICT_TD =
  "px-3 py-2 text-center sm:sticky sm:right-(--frozen-tag) sm:border-l sm:border-zinc-800 sm:bg-zinc-950 sm:group-hover:bg-zinc-900 sm:group-focus-visible:outline-2 sm:group-focus-visible:-outline-offset-2 sm:group-focus-visible:outline-ring sm:max-xl:before:absolute sm:max-xl:before:inset-y-0 sm:max-xl:before:-left-3 sm:max-xl:before:w-3 sm:max-xl:before:content-[''] sm:max-xl:before:bg-gradient-to-l sm:max-xl:before:from-black/45 sm:max-xl:before:to-transparent sm:max-xl:before:pointer-events-none";
const STICKY_THREAT_TD =
  "px-3 py-2 w-(--frozen-tag) max-w-(--frozen-tag) whitespace-normal sm:sticky sm:right-0 sm:bg-zinc-950 sm:group-hover:bg-zinc-900 sm:group-focus-visible:outline-2 sm:group-focus-visible:-outline-offset-2 sm:group-focus-visible:outline-ring";

// #1019 行展开处的错误兜底(与结果区同一个兜底形态;错误详情只在控制台)。
// 行级边界不带 resetKey(修批 P2-3):面板只在展开时挂载——收起时整行卸载、
// 再展开重新挂载,边界自动复位,行级传恒真的钥匙是冗余。
const rowPanelFallback = (error: Error, reset: () => void) => (
  <RegionErrorFallback error={error} reset={reset} />
);

// #1018(#678 刀 B):域名 · URL / 文件哈希视图的行渲染(非 IP 行只出现在这两个视图,
// 首列/判定/标签的画法照 IP 表同款单元格)。新列不入排序(先例:「类型」列,
// ColDef 不进 SortKey);类型徽章样式串唯一出口 kindBadge(detailBlockStyles.ts,
// 修批:面板顶部徽章同用一份)——底 --kind-domain-soft、文字 --kind-domain、
// 描边同色 40%。
// P1(#2195 步骤4):包 memo;props 改成稳定形态(onToggle(rowKey) / onExportStix(row)),
// 调用处不再传行内箭头函数。
const ObservableRow = memo(function ObservableRow({ r, view, isExpanded, colCount, onToggle, onExportStix, onRelatedKeyQuery }: {
  r: ObservableResult;
  view: ResultKind;
  isExpanded: boolean;
  colCount: number;
  onToggle: (rowKey: string) => void;
  onExportStix: (row: RowResult) => void;
  onRelatedKeyQuery?: (key: string) => void;
}) {
  const { t } = useI18n();
  const summary = threatSummary(r);
  const badges = assetChips(r, t);
  const parts = r.key_type === "url" ? urlParts(r.key) : null;
  const seen = firstLastSeen(r);
  return (
    <Fragment>
      <tr
        // 同 IP 行:#843 行内焦点环 + #844 悬停底;行标识 = 规范键(#678 F1a)
        className={`row-in group cursor-pointer border-b border-zinc-800/40 font-mono text-xs transition-colors hover:bg-zinc-800/60 focus-visible:outline-2 focus-visible:-outline-offset-2 focus-visible:outline-ring ${
          isExpanded ? "bg-zinc-800/40" : ""
        }`}
        onClick={() => onToggle(r.key)}
        onKeyDown={(e) => activateOnKey(e, () => onToggle(r.key))}
        tabIndex={0}
        aria-expanded={isExpanded}
      >
        <td className={`px-3 py-2 font-semibold text-zinc-100 ${STICKY_LEFT_TD}`}>
          {/* 修批(主会话看图项):哈希视图首列预算放宽到 ~72 字、xl 及以上
              断点上限 34rem(窄断点保持 16rem/32 字截断,#853 P1-1 的冻结列
              不动);title 给完整规范键——带前缀的规范键不再被无谓截断 */}
          <span
            title={view === "hash" ? r.key : r.raw}
            className={`inline-block whitespace-nowrap align-middle ${
              view === "hash" ? "max-w-[16rem] xl:max-w-[34rem]" : "max-w-[16rem]"
            }`}
          >
            {truncateMiddle(r.key, view === "hash" ? 72 : 32)}
          </span>
        </td>
        {view === "domainUrl" && (
          <td className="px-3 py-2">
            {/* 类型徽章:借鉴 OpenCTI dataTableUtils.tsx entity_type 列的呈现;
                样式串唯一出口 kindBadge(修批:面板顶部徽章同用一份,防漂移) */}
            <span className={`inline-flex min-h-6 items-center whitespace-nowrap rounded px-1.5 py-0.5 text-xs font-medium ${kindBadge("domainUrl")}`}>
              {t(KEY_TYPE_LABEL_KEYS[r.key_type])}
            </span>
          </td>
        )}
        {view === "domainUrl" && (
          // URL 三列从规范键解析(urlParts);解析不了三格都写 -,域名行也写 -。
          // 修批(主会话看图项):三列不折行,7rem 上限截断,完整值进 title
          // (证据不灭失);窄断点列宽不变,1440 档不出横向滚动条
          <>
            <td className="px-3 py-2 text-muted-foreground">
              <span title={parts?.host || undefined} className="inline-block max-w-[7rem] truncate whitespace-nowrap text-xs">{parts?.host ?? "-"}</span>
            </td>
            <td className="px-3 py-2 text-muted-foreground">
              <span title={parts?.path || undefined} className="inline-block max-w-[7rem] truncate whitespace-nowrap text-xs">{parts?.path ?? "-"}</span>
            </td>
            <td className="px-3 py-2 text-muted-foreground">
              <span title={parts?.query || undefined} className="inline-block max-w-[7rem] truncate whitespace-nowrap text-xs">{parts?.query || "-"}</span>
            </td>
          </>
        )}
        {view === "hash" && (
          <td className="px-3 py-2 text-muted-foreground"><span className="text-xs">{hashAlgo(r.key) || "-"}</span></td>
        )}
        <td className={STICKY_VERDICT_TD}>
          {r.error ? (
            <span title={r.error} className="inline-flex items-center rounded px-1.5 py-0.5 text-xs font-semibold bg-zinc-700/40 text-muted-foreground ring-1 ring-zinc-600/40">
              {t("verdict.invalid")}
            </span>
          ) : (
            <VerdictCell summary={summary} />
          )}
        </td>
        <td className={STICKY_THREAT_TD}>
          <ThreatTags r={r} summary={summary} badges={badges} />
        </td>
        <td className="px-3 py-2 text-muted-foreground"><span className="text-xs">{seen.first ?? "-"}</span></td>
        <td className="px-3 py-2 text-muted-foreground"><span className="text-xs">{seen.last ?? "-"}</span></td>
      </tr>
      {isExpanded && (
        <tr className="fade-in">
          <td colSpan={colCount} className="px-5 py-3 bg-zinc-900/60 border-b border-zinc-800/40">
            {/* #1019:行级错误边界——这一行显示出错只坏这一行,表格和其它行照常。 */}
            <ErrorBoundary fallback={rowPanelFallback}>
              <ObservableDetailPanel
                r={r}
                onExportStix={() => { void onExportStix(r); }}
                onRelatedKeyQuery={onRelatedKeyQuery}
              />
            </ErrorBoundary>
          </td>
        </tr>
      )}
    </Fragment>
  );
});

// P1 行记忆化原型(#2195):IP 视图的行(含展开面板那行)从 ResultTable 的
// pageRows.map 原样搬出;行对象在流式期间 identity 不变,props 稳定时整行
// 跳过渲染。JSX 除 expanded.has(rowId)→isExpanded、toggleRow/exportRowStix
// 改走 props 外无改动。
const IpRow = memo(function IpRow({ r, indexInPage, hasTypeColumn, colCount, isExpanded, onToggle, onExportStix, onRelatedKeyQuery }: {
  r: RowResult;
  indexInPage: number;
  hasTypeColumn: boolean;
  colCount: number;
  isExpanded: boolean;
  onToggle: (rowId: string) => void;
  onExportStix: (row: RowResult) => void;
  onRelatedKeyQuery?: (key: string) => void;
}) {
  const { t } = useI18n();
  const summary = threatSummary(r);
  const badges = assetChips(r, t);
  const obs = isObservableResult(r);
  // #678 F1a:非 IP 行以规范键为行标识/展开键(canonical key 全批唯一)
  const rowId = obs ? r.key : r.ip;
  return (
                <Fragment>
                  <tr
                    // #843:行可聚焦(tabIndex=0)却无焦点样式,键盘用户看不到
                    // 焦点在哪——同本文件 th 的 overflow-auto 内画轮廓解法
                    // (#817 S-8),色走语义令牌 outline-ring(D-13 统一词汇)
                    className={`row-in group cursor-pointer border-b border-zinc-800/40 font-mono text-xs transition-colors hover:bg-zinc-800/60 focus-visible:outline-2 focus-visible:-outline-offset-2 focus-visible:outline-ring ${
                      isExpanded ? "bg-zinc-800/40" : ""
                    }`}
                    style={{ animationDelay: `${Math.min(indexInPage * 0.02, 0.4)}s` }}
                    onClick={() => onToggle(rowId)}
                    onKeyDown={(e) => activateOnKey(e, () => onToggle(rowId))}
                    tabIndex={0}
                    aria-expanded={isExpanded}
                  >
                    {/* #844:三处粘住单元格,不透明底 + group-hover 悬停同步;
                        P1-1:冻结类带 sm:(<640px = master 无底无冻结),
                        悬停底也带 sm: 同步;S-5:IP 格补右侧分隔线;
                        #853b 追加修批(S-8 裁决「冻结格自己画焦点态」):
                        行聚焦(group-focus-visible)时三块冻结格各画与 tr
                        同款内画轮廓,把被不透明底盖住的行环补完整;带 sm:
                        ——<640px 不冻结时 tr 环本来可见,td 再画会双线 */}
                    {obs ? (
                      // #678 F1a(契约 §2):非 IP 行首列显规范键。评审 F1a P2:
                      // 中间省略(保留头尾——域名/URL/哈希的区分部分常在末尾),
                      // 不用 CSS truncate 的尾部省略;title = 用户原串完整回看
                      // (证据不灭失)。max = 32 字:md5 全长、sha256 头 16+尾 15。
                      <td className="px-3 py-2 font-semibold text-zinc-100 sm:sticky sm:left-0 sm:bg-zinc-950 sm:border-r sm:border-zinc-800 sm:group-hover:bg-zinc-900 sm:group-focus-visible:outline-2 sm:group-focus-visible:-outline-offset-2 sm:group-focus-visible:outline-ring">
                        {/* F1b:whitespace-nowrap 钉住首列不换行(评审 F1a:目视验收
                            truncateMiddle + max-w 是否会折行;键里无空格,双保险) */}
                        <span title={r.raw} className="inline-block max-w-[16rem] whitespace-nowrap align-middle">{truncateMiddle(r.key, 32)}</span>
                      </td>
                    ) : (
                      <td className={`px-3 py-2 font-semibold sm:sticky sm:left-0 sm:bg-zinc-950 sm:border-r sm:border-zinc-800 sm:group-hover:bg-zinc-900 sm:group-focus-visible:outline-2 sm:group-focus-visible:-outline-offset-2 sm:group-focus-visible:outline-ring ${r.is_reserved ? "text-muted-foreground" : "text-zinc-100"}`}>{r.ip}</td>
                    )}
                    {hasTypeColumn && (obs ? (
                      // 类型徽章:借鉴 OpenCTI dataTableUtils.tsx entity_type 列
                      // (ItemEntityType 行首类型徽章)的呈现;视觉走本项目芯片样式
                      <td className="px-3 py-2">
                        <span className="inline-flex min-h-6 items-center whitespace-nowrap rounded bg-zinc-700/40 px-1.5 py-0.5 text-xs font-medium text-zinc-400 ring-1 ring-zinc-600/40">
                          {t(KEY_TYPE_LABEL_KEYS[r.key_type])}
                        </span>
                      </td>
                    ) : (
                      <td className="px-3 py-2 text-muted-foreground">-</td>
                    ))}
                    {obs ? (
                      // #678 F1a:IP 专属列(ASN/国家/城市/运营方/网段)留空
                      <td className="px-3 py-2 text-muted-foreground">-</td>
                    ) : (
                      <ScoredCell value={r.asn.value} confidence={r.asn.confidence} />
                    )}
                    {obs ? (
                      <td className="px-3 py-2 text-muted-foreground">-</td>
                    ) : (
                      <ScoredCell value={r.country.value} confidence={r.country.confidence} />
                    )}
                    {obs ? (
                      <td className="px-3 py-2 text-muted-foreground">-</td>
                    ) : r.city && r.city.value !== null && r.city.value !== "" && r.city.value !== "N/A" ? (
                      <ScoredCell value={r.city.value} confidence={r.city.confidence} maxClass="max-w-[12rem] sm:max-lg:max-w-[8rem]" />
                    ) : (
                      <td className="px-3 py-2 text-muted-foreground">-</td>
                    )}
                    {obs ? (
                      <td className="px-3 py-2 text-muted-foreground">-</td>
                    ) : (
                    <td className="px-3 py-2">
                      <div className="whitespace-nowrap">
                        {/* #887 C2:冻结带(640–1023)运营商文本收到 8rem,
                            省略号不再滑进判定冻结面下方(评审 768 硬切证据);
                            其余宽度维持 16rem 原样。修批 P2-2:(置信度) 后缀
                            收进同一个截断单元,长名整体出省略号、后缀保持完整 */}
                        <span title={r.as_name.value} className="inline-block max-w-[16rem] truncate align-middle sm:max-lg:max-w-[8rem]">
                          <span className="text-zinc-300">{r.as_name.value}</span>
                          <span className={`ml-1 text-xs ${confTextColor(r.as_name.confidence)}`}>({r.as_name.confidence})</span>
                        </span>
                        {r.is_isp && <span className="ml-1.5 rounded bg-emerald-500/15 px-1 py-0.5 text-xs text-emerald-400 ring-1 ring-emerald-500/25">ISP</span>}
                        {r.attributes?.as_domain?.[0]?.value && (
                          <span title={String(r.attributes.as_domain[0].value)}
                            className="block max-w-[16rem] truncate text-xs text-muted-foreground sm:max-lg:max-w-[8rem]">
                            {String(r.attributes.as_domain[0].value)}
                          </span>
                        )}
                      </div>
                    </td>
                    )}
                    {/* #887 C2:判定冻结面左缘加向左渐隐阴影,横滚内容被盖时
                        给「右边还有内容」的提示(评审 C2 后半)。修批 P2-1:
                        生效带从 sm–lg 放宽到 sm–xl(<1280)——lg–xl 段表仍会
                        溢出(实测 1440 自然宽约 1216px,与正文残留②的 1226
                        阈值吻合),旧带子在这段不提示;代价是 1226–1279 表已
                        不溢出的 53px 多出一条提示,只盖运营商格右内边距,与
                        滚到底同形,无害。修批 S-4:before:pointer-events-none
                        ——渐变条向左伸 12px,不吃相邻运营商表头的点击。
                        Tailwind preflight 对表格置 border-collapse:collapse,
                        Chrome 下折叠边框模式的 td 盒阴影不渲染(#887 实测),
                        故用 td(::before 渐变条,sticky td 自带定位锚)实现。
                        黑色渐变不改文本 computed color,对比度门不受影响 */}
                    <td className={`px-3 py-2 text-center sm:sticky sm:right-(--frozen-tag) sm:border-l sm:border-zinc-800 sm:bg-zinc-950 sm:group-hover:bg-zinc-900 sm:group-focus-visible:outline-2 sm:group-focus-visible:-outline-offset-2 sm:group-focus-visible:outline-ring sm:max-xl:before:absolute sm:max-xl:before:inset-y-0 sm:max-xl:before:-left-3 sm:max-xl:before:w-3 sm:max-xl:before:content-[''] sm:max-xl:before:bg-gradient-to-l sm:max-xl:before:from-black/45 sm:max-xl:before:to-transparent sm:max-xl:before:pointer-events-none`}>
                      {r.error ? (
                        <span title={r.error} className="inline-flex items-center rounded px-1.5 py-0.5 text-xs font-semibold bg-zinc-700/40 text-muted-foreground ring-1 ring-zinc-600/40">
                          {t("verdict.invalid")}
                        </span>
                      ) : (
                        <VerdictCell summary={summary} />
                      )}
                    </td>
                    <td className="px-3 py-2 w-(--frozen-tag) max-w-(--frozen-tag) whitespace-normal sm:sticky sm:right-0 sm:bg-zinc-950 sm:group-hover:bg-zinc-900 sm:group-focus-visible:outline-2 sm:group-focus-visible:-outline-offset-2 sm:group-focus-visible:outline-ring">
                      <ThreatTags r={r} summary={summary} badges={badges} />
                    </td>
                    {obs ? (
                      <td className="px-3 py-2 text-muted-foreground">-</td>
                    ) : (
                      <ScoredCell value={r.ip_range.value} confidence={r.ip_range.confidence} valueClass="text-muted-foreground" />
                    )}
                  </tr>
                  {isExpanded && (
                    <tr className="fade-in">
                      <td colSpan={colCount} className="px-5 py-3 bg-zinc-900/60 border-b border-zinc-800/40">
                        {obs ? (
                          // #678 F1b:非 IP 行详情面板(键信息 + 情报证据 + 解析记录
                          // 空态 + 相关键;STIX 导出按钮在面板顶部,导的是本行)
                          // #1019:两处展开面板各包一层行级错误边界(见上方
                          // rowPanelFallback 注释)——一行出错不拖垮整张表。
                          <ErrorBoundary fallback={rowPanelFallback}>
                            <ObservableDetailPanel
                              r={r}
                              onExportStix={() => { void onExportStix(r); }}
                              onRelatedKeyQuery={onRelatedKeyQuery}
                            />
                          </ErrorBoundary>
                        ) : r.is_reserved ? (
                          <div className="text-xs text-muted-foreground">{t("reserved.notice")}</div>
                        ) : (
                          <ErrorBoundary fallback={rowPanelFallback}>
                            <IpDetailPanel r={r} onRelatedKeyQuery={onRelatedKeyQuery} />
                          </ErrorBoundary>
                        )}
                      </td>
                    </tr>
                  )}
                </Fragment>
  );
});

// P1 行记忆化原型(#2195):整个表包 memo——只来 progress 事件、行数组引用没变时
// 整个跳过渲染(handleStreamProgress 在数组够长时返回同一个 prev)。
export const ResultTable = memo(function ResultTable({ results, placeholderIps, streaming, onRelatedKeyQuery, querySeq }: ResultTableProps) {
  const { t } = useI18n();
  const [sortKey, setSortKey] = useState<SortKey | null>(null);
  const [sortAsc, setSortAsc] = useState(true);
  const [expanded, setExpanded] = useState<Set<string>>(new Set());
  const [disagreementsFirst, setDisagreementsFirst] = useState(false);
  const [filter, setFilter] = useState("");
  const [page, setPage] = useState(0);
  const [pageSize, setPageSize] = useState(50);
  // #846 M1:STIX 导出失败就地提示条(结果区上方),手动 ✕ 关闭;
  // #852 评审修批 P2-1:3 秒自隐计时器退役——自动消失是用户无法延长的时间限,
  // 且与同批其余三条错误行(都不自隐)不一致、true→true 重试读屏不重播
  const [stixFailed, setStixFailed] = useState<{ status?: number } | null>(null);

  // 换了查询代次就回第 1 页(render-time adjust,React 官方「prop 变化时调 state」
  // 模式,替代 reset effect——后者触发 react-hooks/set-state-in-effect)。判据只有
  // 一条:屏上这批行的代次 querySeq 变了。同代次流式期间上屏的新数组不回,用户
  // 翻到的页保留;新查询的等待期屏上还是上一代的行,LookupView 这段传的是上一代
  // 的代次,所以等待期在旧表上翻的页也保留,新代次第一批上屏那一刻才归零
  // (#2195 P3,评审 R1-1 + N2-1 裁 (a) 2026-12-30:等待期翻的页靠 LookupView
  // 等待期仍传上一代代次保住;已上屏过行的查询失败、屏上换回上一批结果时回第
  // 1 页,是 N2-1 裁 (a) 接受的行为)。不传 querySeq 的调用方按数组 identity
  // 重置(直接渲染本组件的既有行为)。view config(filter/sort/分页大小)的复位在
  // 各自事件处理器里就地 setPage(0)。
  const [prevResults, setPrevResults] = useState(results); // 仅不传 querySeq 的调用方用;传了时是死状态,hook 不能条件调用故保留
  const [prevSeq, setPrevSeq] = useState(querySeq);
  if (querySeq !== undefined) {
    if (prevSeq !== querySeq) {
      setPrevSeq(querySeq);
      setPage(0);
    }
  } else if (prevResults !== results) {
    setPrevResults(results);
    setPage(0);
  }

  // #827:真实行(null 占位除外)——汇总/筛选/排序/展开/导出只看已回来的行。
  const real = useMemo(
    () => results.filter((r): r is RowResult => r !== null),
    [results],
  );

  // #1018(#678 刀 B):按种类分流三视图。修批 P2-3:视图改渲染期派生——
  // picked 只有标签点击会改;有效视图 = 「点过且仍有行 → 用它;否则第一个
  // 有行的种类」(顺序 IP → 域名 · URL → 文件哈希)。旧实现把回退直接写进
  // view(render-time setState),分不清「用户点的」和「自动落的」:先查纯
  // 域名批再查混合批会停在域名 · URL。流式上屏非 IP 行先到、IP 行后到时
  // 视图会从域名 · URL 翻回 IP,这是规则的直接后果,接受(评审修批定)。
  const [picked, setPicked] = useState<ResultKind>("ip");
  // 评审备注 4:splitByKind / groupDomainUrl 在生产代码用起来(不再是只有单测
  // 引用的死定义)
  const byKind = useMemo(() => splitByKind(real), [real]);
  const kinds = useMemo(
    () => (["ip", "domainUrl", "hash"] as const)
      .filter((k) => byKind[k].length > 0)
      .map((k) => ({ kind: k as ResultKind, count: byKind[k].length })),
    [byKind],
  );
  const view = kinds.some((k) => k.kind === picked) ? picked : (kinds[0]?.kind ?? "ip");

  // 当前视图的行(种类内部保持原顺序);筛选、排序、展开都只在这批行上做
  const viewRows = useMemo(() => real.filter((r) => kindOf(r) === view), [real, view]);

  // #1018:「类型」列只在域名 · URL 视图出现(hash 视图以「算法」列代之,
  // IP 视图只有 IP 行)。原 hasObservable 按整批混合行算,现随视图走
  // (2026-12-10 主会话裁:IP 视图永远不出「类型」列)。
  const hasTypeColumn = view === "domainUrl";

  const filtered = useMemo(() => {
    if (!filter.trim()) return viewRows;
    const q = filter.trim().toLowerCase();
    return viewRows.filter((r) =>
      isObservableResult(r)
        // #678 F1a:非 IP 行按规范键与用户原串匹配
        ? r.key.toLowerCase().includes(q) || r.raw.toLowerCase().includes(q)
        : r.ip.toLowerCase().includes(q) ||
          r.as_name.value.toLowerCase().includes(q) ||
          r.country.value.toLowerCase().includes(q) ||
          r.ip_range.value.toLowerCase().includes(q)
    );
  }, [viewRows, filter]);

  const handleSort = (key: SortKey) => {
    setPage(0);
    if (sortKey === key) {
      setSortAsc(!sortAsc);
    } else {
      setSortKey(key);
      setSortAsc(true);
    }
  };

  const fieldValue = (r: RowResult, key: SortKey): string | number => {
    switch (key) {
      // #678 F1a:非 IP 行只有规范键与证据面,IP 专属字段的排序值取空/0
      case "ip": return isObservableResult(r) ? r.key : r.ip;
      case "asn": return isObservableResult(r) ? 0 : typeof r.asn.value === "number" ? r.asn.value : 0;
      case "country": return isObservableResult(r) ? "" : r.country.value;
      case "city": return isObservableResult(r) ? "" : r.city?.value ?? "";
      case "as_name": return isObservableResult(r) ? "" : r.as_name.value;
      case "verdict": return VERDICT_RANK[threatSummary(r).verdict] ?? 0;
      case "threat": {
        // #869:有意不走 classificationCoveredByService,数真实分类——排序要与
        // 汇总条/后端分类数对账(变异常误伤这里,见 #869 首轮 work-log)
        // #1041:筛组走 isThreatChip(哈希组不打分,检出就算)
        return Object.keys(r.classifications).filter((t) => {
          const ca = r.classifications[t];
          return isThreatChip(ca);
        }).length;
      }
      case "ip_range": return isObservableResult(r) ? "" : r.ip_range.value;
    }
  };

  // #1308:排序键是行自身属性,比较器只比较预计算好的键(decorate-sort-undecorate),
  // 不再逐对现场调 fieldValue / threatSummary / lowestConfidence;排序结果与逐对
  // 计算完全一致(Array.prototype.sort 稳定)。
  const sorted = useMemo(() => {
    const arr = [...filtered];
    if (disagreementsFirst) {
      // #1041:null(哈希行不打分)排在所有有数字的行后面(null → ∞)
      const keys = new Map<RowResult, number>(
        arr.map((r) => [r, lowestConfidence(r) ?? Infinity]),
      );
      arr.sort((a, b) => keys.get(a)! - keys.get(b)!);
      return arr;
    }
    if (!sortKey) return arr;
    const keys = new Map<RowResult, string | number>(
      arr.map((r) => [r, fieldValue(r, sortKey)]),
    );
    return arr.sort((a, b) => {
      const va = keys.get(a)!;
      const vb = keys.get(b)!;
      if (typeof va === "number" && typeof vb === "number") {
        return sortAsc ? va - vb : vb - va;
      }
      return sortAsc
        ? String(va).localeCompare(String(vb))
        : String(vb).localeCompare(String(va));
    });
  }, [filtered, sortKey, sortAsc, disagreementsFirst]);

  // Pagination: render only the current page slice. Sorting/filtering still
  // run on the full set above (correct order); this just caps the DOM count.
  // #827:占位行(null)在无筛选/排序/分歧优先时保持输入顺序原位(不乱跳,
  // 用户可对照输入清单);任一视图态激活时退到已回来行的后面(无字段可排序)。
  const hasView = filter.trim() !== "" || sortKey !== null || disagreementsFirst;
  // IP 视图的展示行(含占位行,口径不变)
  const ipDisplayRows = useMemo<DisplayRow[]>(() => {
    const placeholder = (idx: number): DisplayRow => ({
      kind: "placeholder",
      idx,
      label: placeholderIps?.[idx] ?? `#${idx + 1}`,
    });
    if (!hasView) {
      // #1018:IP 视图只放 IP 行(占位行仍按输入顺序原位;非 IP 行属其它视图)
      return results.flatMap((r, idx) => {
        if (r === null) return [placeholder(idx)];
        return kindOf(r) === "ip" ? [{ kind: "result" as const, r }] : [];
      });
    }
    const q = filter.trim().toLowerCase();
    const tail: DisplayRow[] = [];
    results.forEach((r, idx) => {
      if (r !== null) return;
      const label = placeholderIps?.[idx] ?? `#${idx + 1}`;
      if (q && !label.toLowerCase().includes(q)) return;   // 筛选态:不匹配的占位行隐藏
      tail.push(placeholder(idx));
    });
    return [...sorted.map((r) => ({ kind: "result" as const, r })), ...tail];
  }, [results, sorted, hasView, placeholderIps, filter]);
  // 非 IP 视图:纯数据行(修批 P2-5:分页按数据行算,组标题不占页容量、
  // 不计进 total;标题改在页内插入,见 pageRows)。域名 · URL 视图仍按
  // 「先域名后 URL,不混排」拼接(组序不随排序变,原 displayRows 同口径)
  const domUrlGroups = useMemo(
    () => groupDomainUrl(sorted.filter((r): r is ObservableResult => isObservableResult(r))),
    [sorted],
  );
  const obsDisplayRows = useMemo<DisplayRow[]>(() => {
    if (view === "ip") return [];
    if (view === "domainUrl") {
      return [...domUrlGroups.domains, ...domUrlGroups.urls].map((r) => ({ kind: "result" as const, r }));
    }
    return sorted.map((r) => ({ kind: "result" as const, r }));
  }, [sorted, view, domUrlGroups]);

  const pagerTotal = view === "ip" ? ipDisplayRows.length : obsDisplayRows.length;
  const pageCount = Math.max(1, Math.ceil(pagerTotal / pageSize));
  const safePage = Math.min(page, pageCount - 1);
  // #2195 P3 / OCR-2204-1:代次模式下页码状态跨 flush 保留,行数缩水(流被截
  // 断或还有地址没回来时 done 把占位槽退役)时状态页会停在末页之后——上屏后
  // 夹回末页。函数式更新:与归零 setPage(0) 同一次渲染入队时,函数算在已归零
  // 的值上仍是 0,归零不被覆盖(评审 R2-1);筛选/排序在各自事件处理器里已就
  // 就地归零,不经过这里。
  if (querySeq !== undefined && page !== safePage) {
    setPage((p) => Math.min(p, pageCount - 1));
  }
  const pageStart = safePage * pageSize;
  // 页内行:非 IP 视图先切数据行,再在页内插组标题(两组都有行才插;标题
  // 出现在该组首行所在页,计数 = 该组在当前视图的总行数)
  const pageRows = useMemo<DisplayRow[]>(() => {
    const base = (view === "ip" ? ipDisplayRows : obsDisplayRows).slice(pageStart, pageStart + pageSize);
    if (view !== "domainUrl" || domUrlGroups.domains.length === 0 || domUrlGroups.urls.length === 0) return base;
    const rows: DisplayRow[] = [];
    let domInserted = false;
    let urlInserted = false;
    for (const row of base) {
      if (row.kind === "result") {
        const kt = (row.r as ObservableResult).key_type;
        if (kt === "domain" && !domInserted) {
          rows.push({ kind: "group", which: "domain", count: domUrlGroups.domains.length });
          domInserted = true;
        }
        if (kt === "url" && !urlInserted) {
          rows.push({ kind: "group", which: "url", count: domUrlGroups.urls.length });
          urlInserted = true;
        }
      }
      rows.push(row);
    }
    return rows;
  }, [view, ipDisplayRows, obsDisplayRows, pageStart, pageSize, domUrlGroups]);

  // #2195 P1:包 useCallback([])(只用 setter),传给 memo(IpRow) 的引用才稳定
  const toggleRow = useCallback((ip: string) => {
    setExpanded((prev) => {
      const next = new Set(prev);
      if (next.has(ip)) next.delete(ip);
      else next.add(ip);
      return next;
    });
  }, []);

  const disagreementIps = useMemo(
    () => filtered
      .filter((r) => !r.is_reserved && lowestConfidence(r) !== null && lowestConfidence(r)! < 70)
      // #678 F1a:非 IP 行以规范键为展开键(canonical key 全批唯一)
      .map((r) => (isObservableResult(r) ? r.key : r.ip)),
    [filtered],
  );
  const allDisagreementsExpanded =
    disagreementIps.length > 0 && disagreementIps.every((ip) => expanded.has(ip));

  const toggleDisagreements = () => {
    setExpanded((prev) => {
      const next = new Set(prev);
      if (allDisagreementsExpanded) disagreementIps.forEach((ip) => next.delete(ip));
      else disagreementIps.forEach((ip) => next.add(ip));
      return next;
    });
  };

  // #844:窄容器(768)首屏判定/标签不可见(表 1194px vs 容器 736px)——IP 列
  // sticky 左、判定/标签 sticky 右,其余列随容器 overflow-auto 横滚。选 sticky
  // 而非挪列序/媒体查询:纯 CSS 无列序分支,宽屏(表不溢出)sticky 自然失效,
  // 同一 DOM 宽窄两态通用;列一列不删(网段列横滚可达,证据不灭失)。粘住
  // 单元格自带不透明底(横滚时下方内容不许透出),行悬停经 group-hover 同步。
  // #853 评审修批 P1-1:冻结只从 sm(≥640px)起——390 手机上冻结列合计
  // 382px > 容器 358px,中间五列可视窗口为负,IP 尾部被判定格盖住
  // (PR #853 截图实证);<640px 全列横滚可达 = master 行为。不用 max-md:
  // 验收宽度 768 ≥ 640 仍冻结。

  // #846 M1:置于 memo 之后定义(闭包读 real;React Compiler 对先定义后
  // memo 的引用保不了 manual memoization,lint 既往同律)
  const dismissStixFailed = () => setStixFailed(null);
  // #678 F1b:导出当前行的 STIX;#1017 裁定 ③:所有行都走统一端点
  // GET /api/stix/bundle?q=<键>(IP 行导出的 bundle 也要带团伙对象和署名链接),
  // 文件名 IP 行维持 stix-<ip>.json、非 IP 行用 stixKeyFilename;顶栏按钮导
  // 首行,详情面板按钮导所在行(同一下口)。
  const exportRowStix = useCallback(async (row: RowResult) => {
    const r = isObservableResult(row)
      ? await exportStixKey(row.key)
      : await exportStixKey(row.ip, `stix-${row.ip}.json`);
    setStixFailed(r.ok ? null : { status: r.status });
  }, []);
  const handleExportStix = () => {
    const first = real[0];
    if (first) void exportRowStix(first);
  };
  // #1018:列按视图取——IP 视图 = 现有列一个不动;域名 · URL / 文件哈希
  // 视图各自的列(新列不入排序,先例:「类型」列不进 SortKey)。
  // #844+#853 修批 P1-1:冻结类全带 sm:(<640px 不冻结 = master 行为);
  // S-5:首列补右侧分隔线(否则左滚时右邻列文字贴着冻结格)。
  const stickyKeyCol = "sm:sticky sm:left-0 sm:bg-zinc-900 sm:border-r sm:border-zinc-800";
  const stickyVerdictTh = "w-20 text-center sm:sticky sm:right-(--frozen-tag) sm:border-l sm:border-zinc-800 sm:bg-zinc-900 sm:max-xl:before:absolute sm:max-xl:before:inset-y-0 sm:max-xl:before:-left-3 sm:max-xl:before:w-3 sm:max-xl:before:content-[''] sm:max-xl:before:bg-gradient-to-l sm:max-xl:before:from-black/45 sm:max-xl:before:to-transparent sm:max-xl:before:pointer-events-none";
  const stickyThreatTh = "w-(--frozen-tag) sm:sticky sm:right-0 sm:bg-zinc-900";
  const cols: ColDef[] = view === "domainUrl" ? [
    { key: "ip", label: t("column.key"), className: stickyKeyCol },
    // 「类型」列只在本视图出现(#1018;借鉴 OpenCTI dataTableUtils.tsx 的
    // entity_type 列呈现,视觉走本项目芯片样式)
    { key: "type", label: t("column.type"), className: "w-20" },
    { key: "host", label: t("column.host"), className: "w-28" },
    { key: "path", label: t("column.path"), className: "w-28" },
    { key: "query", label: t("column.query"), className: "w-28" },
    { key: "verdict", label: t("column.verdict"), className: stickyVerdictTh },
    { key: "threat", label: t("column.tags"), className: stickyThreatTh },
    { key: "firstSeen", label: t("column.firstSeen"), className: "w-24" },
    { key: "lastSeen", label: t("column.lastSeen"), className: "w-24" },
  ] : view === "hash" ? [
    { key: "ip", label: t("column.key"), className: stickyKeyCol },
    { key: "algo", label: t("column.algo"), className: "w-24" },
    { key: "verdict", label: t("column.verdict"), className: stickyVerdictTh },
    { key: "threat", label: t("column.tags"), className: stickyThreatTh },
    { key: "firstSeen", label: t("column.firstSeen"), className: "w-24" },
    { key: "lastSeen", label: t("column.lastSeen"), className: "w-24" },
  ] : [
    { key: "ip", label: "IP", className: stickyKeyCol },
    { key: "asn", label: "ASN", className: "w-24" },
    { key: "country", label: t("column.country"), className: "w-24" },
    { key: "city", label: t("column.city"), className: "w-28" },
    { key: "as_name", label: t("column.operator") },
    // #844:标签列定宽 180px(变量 --frozen-tag,#853 修批 P1-2①:两个 180
    // 收成一个)——sticky 冻结列叠加法要求右侧邻列宽度确定,判定列才能钉在
    // right-(--frozen-tag) 不与标签重叠(两列同时常驻首屏右缘);芯片在
    // 180px 内折行吸收(#853 修批 P1-2②:max-w + whitespace-normal)
    { key: "verdict", label: t("column.verdict"), className: stickyVerdictTh },
    { key: "threat", label: t("column.tags"), className: stickyThreatTh },
    { key: "ip_range", label: t("ipDetail.range"), className: "w-44" },
  ];

  // 表列数(纯 IP 批 = 8,与 master 一致;混合批多一列「类型」)。
  // 占位行 colSpan = colCount - 1,展开/空态 = colCount。
  const colCount = cols.length;

  return (
    <TooltipProvider>
      <div className="space-y-3">
        <SummaryBar results={real} />

        <div className="flex flex-wrap items-center gap-2">
          {/* #1018:视图标签与筛选框同行(窄屏折行);标签交互照本页输入方式
              标签(frontend/src/LookupView.tsx:285-330),只有一种内容时不出现 */}
          <ResultKindTabs
            kinds={kinds}
            value={view}
            onChange={(k) => { setPicked(k); setPage(0); }}
            panelId={PANEL_ID}
          />
          <input
            type="text"
            placeholder={
              // #1018:筛选框占位文案随视图走(筛选只作用于当前视图的行)
              view === "ip" ? t("resultTable.filterPlaceholder")
                : view === "domainUrl" ? t("resultTable.filterPlaceholderDomainUrl")
                : t("resultTable.filterPlaceholderHash")
            }
            value={filter}
            onChange={(e) => {
              setFilter(e.target.value);
              setPage(0);
            }}
            className="flex-1 min-w-48 rounded-md border border-zinc-800 bg-zinc-900 px-3 py-1.5 text-xs text-zinc-300 placeholder:text-muted-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
          />
          <button
            onClick={() => {
              setDisagreementsFirst(!disagreementsFirst);
              setPage(0);
            }}
            // #854 评审修批 P2-1:模式态可读出口——激活/未激活读屏可辨
            aria-pressed={disagreementsFirst}
            className={`rounded-md px-2.5 py-1.5 text-xs transition-colors ${
              disagreementsFirst
                ? "bg-amber-500/15 text-amber-400 ring-1 ring-amber-500/25"
                : "bg-zinc-800 text-muted-foreground hover:text-zinc-300"
            }`}
          >
            {t("resultTable.disagreementsFirst")}
          </button>
          <button
            onClick={toggleDisagreements}
            className={`rounded-md px-2.5 py-1.5 text-xs transition-colors ${
              allDisagreementsExpanded
                ? "bg-amber-500/15 text-amber-400 ring-1 ring-amber-500/25"
                : "bg-zinc-800 text-muted-foreground hover:text-zinc-300"
            }`}
          >
            {allDisagreementsExpanded ? t("resultTable.collapseAll") : t("resultTable.expandAll")}
          </button>
          <button
            onClick={handleExportStix}
            disabled={real.length !== 1}
            className="rounded-md bg-zinc-800 px-2.5 py-1.5 text-xs text-muted-foreground hover:text-zinc-300 transition-colors disabled:opacity-40 disabled:cursor-not-allowed"
            title={real.length !== 1 ? t("resultTable.stixDisabledTitle") : t("resultTable.stixTitle")}
          >
            {t("resultTable.exportStix")}
          </button>
          {filter && (
            <span className="text-xs text-muted-foreground">
              {/* 修批 P2-6:非 IP 视图分母 = 当前视图行数(旧写整批,「2 of 11」
                  会被读成 11 行里只有 2 行匹配);IP 视图维持整批口径不变 */}
              {filtered.length.toLocaleString()} of {(view === "ip" ? results.length : viewRows.length).toLocaleString()}
            </span>
          )}
        </div>

        {/* #846 M1:STIX 导出失败提示条(样式同 OpsPage/SettingsPage),✕ 关闭
            (#852 评审修批 P2-1 去自隐计时器);role=alert 挪到文字 span(P2-1 小点:
            挂在含按钮的容器会连「关闭,按钮」一起播报);状态码留 title(P2-2);
            401 走会话过期专属文案(P2-2) */}
        {stixFailed && (
          <div
            className="flex items-center justify-between gap-2 rounded-md border border-red-400/30 bg-red-400/10 px-3 py-2 text-xs text-red-400"
          >
            <span
              role="alert"
              title={stixFailed.status != null ? `HTTP ${stixFailed.status}` : undefined}
            >
              {/* 401 判定走 api.ts isUnauthorized 唯一入口(#486 巡检门禁手抄) */}
              {t(isUnauthorized(stixFailed) ? "resultTable.stixAuthExpired" : "resultTable.stixFailed")}
            </span>
            <button
              type="button"
              onClick={dismissStixFailed}
              aria-label={t("common.close")}
              className="inline-flex min-h-6 min-w-6 items-center justify-center text-red-300 transition-colors hover:text-red-200"
            >
              ✕
            </button>
          </div>
        )}

        <ScoreLegend />

        <div
          className="overflow-auto rounded-lg border border-zinc-800"
          aria-busy={streaming || undefined}
          // #1018:表格容器即视图标签的 tabpanel(role/aria-labelledby 照
          // LookupView.tsx:334 的 tab/tabpanel 配对写法)。修批 P2-8:多视图
          // (kinds≥2)才挂 role/id/labelledby——单视图无标签,悬空的 tabpanel
          // 读屏会报「标签面板」
          {...(kinds.length >= 2
            ? { role: "tabpanel" as const, id: PANEL_ID, "aria-labelledby": `result-kind-tab-${view}` }
            : {})}
        >
          <table className="[--frozen-tag:180px] min-w-full w-max text-left text-sm">
            <thead>
              {/* #844:表头行底改全不透明(bg-zinc-900/80 → bg-zinc-900):
                  sticky th 自带不透明底,行底同步防第一列色差 */}
              {/* #853 修批 S-3:修齐 thead tr 缩进 */}
              <tr className="border-b border-zinc-800 bg-zinc-900">
                {cols.map((col) => {
                  const sortCol: SortKey | null = isSortCol(col.key) ? col.key : null;
                  return (
                  <th
                    key={col.key}
                    // #678 F1a:非排序列(不进 SortKey)不挂排序交互;
                    // #1018 起含 type/host/path/query/algo/firstSeen/lastSeen
                    onClick={sortCol ? () => handleSort(sortCol) : undefined}
                    onKeyDown={sortCol ? (e) => activateOnKey(e, () => handleSort(sortCol)) : undefined}
                    // #678 F1a 评审 P2:非排序列无动作,不可聚焦(不挂 tabIndex);
                    // 其余列头可聚焦、回车/空格触发排序(activateOnKey)。
                    tabIndex={sortCol ? 0 : undefined}
                    // #854(评审 #852 范围外观察,报告 :108):「低置信优先」激活时实际
                    // 排序绕过 sortKey(上方 sorted 的 lowestConfidence 升序),与任何
                    // 单列的排序值都不同。评审修批 P2-1(取代初版的「钉判定列」裁:
                    // VERDICT_RANK 与 lowestConfidence 不是一回事,钉上去读屏仍听到
                    // 「判定列升序」的假话):激活时全列 none、可见箭头同隐——不说假话;
                    // 模式态出口在按钮的 aria-pressed 上。取消后恢复排序键视图。
                    aria-sort={
                      !disagreementsFirst && sortKey === col.key
                        ? (sortAsc ? "ascending" : "descending")
                        : "none"
                    }
                    // 规范 §四 D-13(#836):本 th 贴在 overflow-auto 滚动容器
                    // (本文件 :703 附近)顶/左缘,外画焦点环会被裁——同
                    // #817 评审 S-8 的 SubNav 解法,改内画轮廓不被裁。
                    // #843:焦点色统一走语义令牌 outline-ring(禁色板色),
                    // 巡检门 focus_vocabulary.test.ts 钉焦点色板类 = 0
                    className={`${isSortCol(col.key) ? "cursor-pointer hover:text-emerald-400" : ""} px-3 py-2.5 text-xs font-medium uppercase tracking-wider text-muted-foreground transition-colors select-none focus-visible:outline-2 focus-visible:-outline-offset-2 focus-visible:outline-ring ${col.className ?? ""}`}
                  >
                    {col.label}
                    {/* 评审修批 P2-1:低置信优先激活时箭头同隐(与 aria-sort=none 一致) */}
                    {!disagreementsFirst && sortKey === col.key && (
                      <span className="ml-1 text-emerald-500">{sortAsc ? "↑" : "↓"}</span>
                    )}
                  </th>
                  );
                })}
              </tr>
            </thead>
            <tbody>
              {pageRows.map((row, i) => {
                if (row.kind === "placeholder") {
                  // #827 占位行:只放 IP 文本(或序号)+「查询中」,与现有行等高;
                  // aria-busy 标注进行中(键盘/无障碍验收项)。
                  return (
                    <tr key={`ph-${row.idx}`}
                      aria-busy="true"
                      className="border-b border-zinc-800/40 font-mono text-xs"
                    >
                      {/* #844:首列同 IP 列 sticky 左(占位行不例外);P1-1 带 sm: */}
                      <td className="px-3 py-2 font-semibold text-muted-foreground sm:sticky sm:left-0 sm:bg-zinc-950">{row.label}</td>
                      <td colSpan={colCount - 1} className="px-3 py-2 text-muted-foreground">
                        <span className="inline-flex items-center gap-2">
                          <svg className="h-3 w-3 animate-spin" viewBox="0 0 24 24" fill="none">
                            <circle className="opacity-25" cx="12" cy="12" r="10" stroke="currentColor" strokeWidth="3" />
                            <path className="opacity-75" fill="currentColor" d="M4 12a8 8 0 018-8V0C5.373 0 0 5.373 0 12h4z" />
                          </svg>
                          {t("resultTable.querying")}
                        </span>
                      </td>
                    </tr>
                  );
                }
                if (row.kind === "group") {
                  // #1018:域名 · URL 视图的组标题行(整行 colSpan,带个数)
                  return (
                    <tr key={`group-${row.which}`} className="border-b border-zinc-800/40 bg-zinc-900 text-xs">
                      <td colSpan={colCount} className="px-3 py-1.5 font-medium text-muted-foreground">
                        {t(row.which === "domain" ? "resultTable.group.domain" : "resultTable.group.url", { n: row.count })}
                      </td>
                    </tr>
                  );
                }
                const r = row.r;
                // #1018:非 IP 视图的行走 ObservableRow(域名 · URL / 文件哈希各自的列)
                if (view !== "ip") {
                  const obsRow = row.r as ObservableResult;
                  return (
                    <ObservableRow
                      key={obsRow.key}
                      r={obsRow}
                      view={view}
                      isExpanded={expanded.has(obsRow.key)}
                      colCount={colCount}
                      onToggle={toggleRow}
                      onExportStix={exportRowStix}
                      onRelatedKeyQuery={onRelatedKeyQuery}
                    />
                  );
                }
                const obs = isObservableResult(r);
                // #678 F1a:非 IP 行以规范键为行标识/展开键(canonical key 全批唯一)
                const rowId = obs ? r.key : r.ip;
                return (
                // P1 行记忆化原型(#2195):IP 行抽成 memo 组件;key 保持 rowId + i
                <IpRow
                  key={rowId + i}
                  r={r}
                  indexInPage={i}
                  hasTypeColumn={hasTypeColumn}
                  colCount={colCount}
                  isExpanded={expanded.has(rowId)}
                  onToggle={toggleRow}
                  onExportStix={exportRowStix}
                  onRelatedKeyQuery={onRelatedKeyQuery}
                />
                );
              })}
              {/* #827 修批 S-4:按含占位的全表判空——筛选词只匹配占位 label 时,
                  占位行还在屏上,不该同时出「没有匹配」;修批 P2-5:非 IP 视图
                  按数据行算(pagerTotal 同口径) */}
              {pagerTotal === 0 && filter && (
                <tr>
                  <td colSpan={colCount} className="px-4 py-8 text-center text-xs text-muted-foreground">
                    {t("resultTable.noMatch", { filter })}
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>

        <Pagination
          page={safePage}
          pageCount={pageCount}
          pageSize={pageSize}
          // #827 修批 P2-1:口径与 pageCount/pageRows 一致——流进行中分页器
          // 数含占位槽的全表(「1–3 / 5」),而不是只数已回来行。
          // 修批 P2-5:非 IP 视图按数据行算(组标题不计数)
          total={pagerTotal}
          onPage={setPage}
          onPageSize={(n) => {
            setPageSize(n);
            setPage(0);
          }}
        />
      </div>
    </TooltipProvider>
  );
});
